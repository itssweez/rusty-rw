use std::collections::{HashMap, HashSet};

use anyhow::{Context, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::BoxInstance;
use crate::inbound::proxy::UserTable;

pub(super) struct ManagedListener {
    pub index: usize,
    pub table: Option<UserTable>,
    pub running: crate::managed::Running,
    pub(super) slots: HashMap<String, usize>,
}

impl ManagedListener {
    pub fn reindex(&mut self, root: &Value, index: usize) {
        if self.table.is_none() {
            return;
        }
        self.slots.clear();
        if let Some(users) = root["inbounds"][index]["users"].as_array() {
            for (slot, user) in users.iter().enumerate() {
                if let Some(name) = user["email"].as_str().filter(|s| !s.is_empty()) {
                    self.slots.insert(name.to_owned(), slot);
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    inbounds: Vec<Change>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    tag: String,
    remove: Vec<String>,
    clients: Vec<Value>,
}

/// The panel replaces all memberships of each named account in one command.
pub struct UserChange {
    pub username: String,
    /// Inbound tag, panel protocol and client settings.
    pub inbounds: Vec<(String, String, Value)>,
}

impl BoxInstance {
    pub async fn update_users(&mut self, changes: Vec<UserChange>) -> anyhow::Result<()> {
        let mut names = HashSet::with_capacity(changes.len());
        let mut revoked = HashSet::new();
        let mut additions = HashMap::<String, HashMap<String, (String, Value)>>::new();
        for change in changes {
            let name = change.username;
            ensure!(!name.is_empty(), "empty username");
            if change.inbounds.is_empty() {
                revoked.insert(name.clone());
            }
            for (tag, protocol, client) in change.inbounds {
                ensure!(client["email"] == name, "mismatched username");
                let previous = additions
                    .entry(tag)
                    .or_default()
                    .insert(name.clone(), (protocol, client));
                ensure!(previous.is_none(), "duplicate inbound");
            }
            ensure!(names.insert(name), "duplicate username");
        }

        let mut inbounds = Vec::new();
        let active = self
            .listeners
            .iter()
            .filter(|l| l.table.is_some())
            .map(|l| (&self.root["inbounds"][l.index], Some(&l.slots)));
        let inactive = self.root["_node"]["inactive"]
            .as_object()
            .into_iter()
            .flat_map(|entries| entries.values().map(|entry| (entry, None)));
        for (entry, slots) in active.chain(inactive) {
            let tag = entry["tag"].as_str().context("missing inbound tag")?;
            let protocol = match entry["type"].as_str() {
                Some("hysteria2") => "hysteria",
                Some("shadowsocks")
                    if entry["method"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("2022-")) =>
                {
                    "shadowsocks22"
                }
                Some(kind) => kind,
                None => anyhow::bail!("missing protocol"),
            };
            let mut added = additions.remove(tag).unwrap_or_default();
            if slots.is_none() && added.is_empty() {
                continue;
            }
            let mut clients = Vec::with_capacity(added.len());
            let mut remove = Vec::new();
            for name in &names {
                let old = slots
                    .and_then(|index| index.get(name))
                    .map(|&i| &entry["users"][i]);
                if let Some((kind, mut client)) = added.remove(name) {
                    ensure!(kind == protocol, "mismatched protocol");
                    if let Some(level) = old.and_then(|v| v.get("level")) {
                        client["level"] = level.clone();
                    }
                    if old != Some(&client) {
                        clients.push(client);
                    }
                } else if old.is_some() {
                    remove.push(name.clone());
                }
            }
            if !clients.is_empty() || !remove.is_empty() {
                inbounds.push(Change {
                    tag: tag.to_owned(),
                    remove,
                    clients,
                });
            }
        }
        ensure!(additions.is_empty(), "unknown inbound");
        if inbounds.is_empty() {
            return Ok(());
        }
        apply_batch(self, Batch { inbounds }).await?;
        // A rapid re-add can coalesce watch notifications. Signal existing
        // sessions on a complete revoke, regardless of Connection Drop exclusions.
        crate::clash_state::kick_users(&revoked, &[]);
        Ok(())
    }
}

// Runs on the same queue as full reloads. No listener is modified until every
// changed credential is validated, including collisions with unchanged users.
pub(super) async fn apply(instance: &mut BoxInstance, data: Value) -> anyhow::Result<()> {
    apply_batch(instance, serde_json::from_value(data)?).await
}

async fn apply_batch(instance: &mut BoxInstance, batch: Batch) -> anyhow::Result<()> {
    ensure!(!batch.inbounds.is_empty(), "empty batch");
    ensure!(instance.root["inbounds"].is_array(), "missing inbounds");
    let mut tags = HashSet::new();
    let mut updates = Vec::new();
    let mut opens = Vec::new();
    let mut closes = HashSet::new();
    for (index, mut change) in batch.inbounds.into_iter().enumerate() {
        ensure!(
            !change.tag.is_empty() && tags.insert(change.tag.clone()),
            "invalid tag"
        );
        let listener = instance
            .listeners
            .iter()
            .enumerate()
            .find(|(_, l)| instance.root["inbounds"][l.index]["tag"] == change.tag);
        let Some((i, listener)) = listener else {
            // The profile, never a membership request, supplies all bind options.
            let mut entry = instance.root["_node"]["inactive"]
                .get(&change.tag)
                .context("unknown user table")?
                .clone();
            ensure!(
                change.remove.is_empty() && !change.clients.is_empty(),
                "invalid listener addition"
            );
            crate::panel::clients(&entry, &change.clients, &format!("inbounds[{index}]"))?;
            entry["users"] = Value::Array(change.clients);
            opens.push(entry);
            continue;
        };
        let table = listener
            .table
            .as_ref()
            .context("listener does not support user patches")?;
        let inbound = &instance.root["inbounds"][listener.index];
        let users = inbound["users"].as_array().context("missing users")?;
        ensure!(
            listener.slots.len() == users.len(),
            "ambiguous account names"
        );
        let mut names = HashSet::new();
        let close = users.len() == change.remove.len()
            && change.clients.is_empty()
            && !crate::managed::serves_local_reality(inbound);
        let mut old = Vec::new();
        for name in &change.remove {
            ensure!(names.insert(name.as_str()), "duplicate removal");
            let slot = listener.slots.get(name).context("unknown user")?;
            if !close {
                old.push(users[*slot].clone());
            }
        }
        for entry in &change.clients {
            let name = entry["email"].as_str().context("missing user name")?;
            ensure!(!name.is_empty() && names.insert(name), "invalid user name");
            if let Some(slot) = listener.slots.get(name) {
                old.push(users[*slot].clone());
            }
        }
        ensure!(!names.is_empty(), "empty change");
        if close {
            closes.insert(listener.index);
            continue;
        }
        let update = table
            .prepare_patch(inbound, old, &mut change.clients)
            .with_context(|| format!("inbounds[{index}].settings.clients"))?;
        updates.push((i, change, update));
    }

    // Reserve all new sockets before publishing any change to existing users.
    let mut pending = Vec::new();
    for entry in opens {
        let bound =
            crate::managed::Bound::bind(&entry, instance.router.clone(), Default::default())
                .await?;
        pending.push((entry, bound));
    }

    for (i, change, update) in updates {
        crate::clash_state::policy::patch(&change.tag, Some(&change.remove), &change.clients);
        let listener = &mut instance.listeners[i];
        let slots = &mut listener.slots;
        let users = instance.root["inbounds"][listener.index]["users"]
            .as_array_mut()
            .unwrap();
        for name in change.remove {
            let slot = slots.remove(&name).unwrap();
            users.swap_remove(slot);
            if let Some(moved) = users.get(slot) {
                *slots.get_mut(moved["email"].as_str().unwrap()).unwrap() = slot;
            }
        }
        for entry in change.clients {
            let name = entry["email"].as_str().unwrap();
            if let Some(&slot) = slots.get(name) {
                users[slot] = entry;
            } else {
                slots.insert(name.to_owned(), users.len());
                users.push(entry);
            }
        }
        update();
    }
    if closes.is_empty() && pending.is_empty() {
        return Ok(());
    }

    // Move the existing entries and their account indexes, never clone a profile.
    let mut root = std::mem::take(&mut instance.root);
    for (entry, _) in &pending {
        crate::clash_state::policy::patch(
            entry["tag"].as_str().unwrap(),
            None,
            entry["users"].as_array().unwrap(),
        );
        root["_node"]["inactive"]
            .as_object_mut()
            .unwrap()
            .remove(entry["tag"].as_str().unwrap());
    }
    for &index in &closes {
        let entry = &mut root["inbounds"][index];
        entry["users"] = Value::Array(Vec::new());
        let tag = entry["tag"].as_str().unwrap().to_owned();
        crate::clash_state::policy::patch(&tag, None, &[]);
        let empty = entry.take();
        root["_node"]["inactive"][&tag] = empty;
    }
    let entries = root["inbounds"].as_array_mut().unwrap();
    let mut next = vec![None; entries.len()];
    let mut addresses = Vec::with_capacity(entries.len() - closes.len() + pending.len());
    let old = std::mem::take(entries);
    for (i, (entry, addr)) in old.into_iter().zip(instance.inbounds.drain(..)).enumerate() {
        if !closes.contains(&i) {
            next[i] = Some(entries.len());
            entries.push(entry);
            addresses.push(addr);
        }
    }
    let mut ready = Vec::with_capacity(pending.len());
    for (entry, bound) in pending {
        addresses.push((entry["tag"].as_str().unwrap().to_owned(), bound.addr));
        ready.push((entries.len(), bound));
        entries.push(entry);
    }
    instance
        .install_inbounds(root, addresses, next, ready)
        .await;
    Ok(())
}
