mod dat;
pub mod schedule;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use core_runtime::http_client::HttpClient;
use core_runtime::route::{Router, archive_url, asset_tag, set_name};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq)]
pub struct Plan {
    pub schedule: Option<schedule::Schedule>,
    pub outbound: Option<String>,
    proxy: Option<Arc<(Value, Value)>>,
    directory: PathBuf,
    archives: Arc<BTreeMap<String, Archive>>,
}

#[derive(PartialEq)]
struct Archive {
    local: PathBuf,
    url: Option<String>,
    categories: BTreeMap<String, (&'static str, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset<'a> {
    file: &'a str,
    url: &'a str,
}

fn entries(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    entries(value)
        .iter()
        .filter_map(Value::as_str)
        .chain(value.as_str().into_iter().flat_map(|s| s.split(',')))
}

fn direct(out: &Value) -> bool {
    out["protocol"]
        .as_str()
        .is_some_and(|p| p.eq_ignore_ascii_case("freedom") || p.eq_ignore_ascii_case("direct"))
}

fn is_dat(file: &str) -> bool {
    file.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("dat"))
}

pub fn plan(profile: &Value) -> Result<Plan> {
    let root = std::env::var_os("TACHYON_DATA_DIR").unwrap_or_else(|| "/var/lib/rw-node".into());
    plan_in(
        profile,
        std::path::absolute(root)?.join("geodata"),
        Path::new("/usr/local/share/tachyon"),
    )
}

fn scratch_dir() -> Result<PathBuf> {
    let temp = std::process::Command::new("mktemp")
        .args(["-d", "/tmp/rusty-geo.XXXXXXXX"])
        .output()?;
    ensure!(temp.status.success(), "geodata: mktemp failed");
    let path = std::str::from_utf8(&temp.stdout)?.trim();
    ensure!(
        path.strip_prefix("/tmp/rusty-geo.")
            .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric())),
        "geodata: invalid temporary directory"
    );
    Ok(path.into())
}

fn private_dir(path: &Path) -> Result<()> {
    let info = path.symlink_metadata()?;
    ensure!(
        info.is_dir() && info.mode() & 0o077 == 0,
        "geodata: expected private directory"
    );
    Ok(())
}

// CLI checks never download assets or publish changes to the node's cache.
pub fn check(path: &Path) -> Result<()> {
    let mut prepared = Prepared::reuse(json!({}));
    let root = core_runtime::panel::load_with_geodata(path, |profile| {
        let mut plan = plan(profile)?;
        if !plan.archives.is_empty() {
            if plan.archives.values().any(|a| a.url.is_some()) && plan.directory.try_exists()? {
                private_dir(&plan.directory)?;
            }
            let cache = std::mem::replace(&mut plan.directory, scratch_dir()?);
            prepared.staged = Some(plan.directory.clone());
            for (file, archive) in plan.archives.iter() {
                let (source, cached) = archive_cache(&cache, archive.url.as_deref());
                plan.extract(
                    std::slice::from_ref(file),
                    source.as_deref(),
                    &cached,
                    None,
                    plan.outbound.is_some(),
                    &mut prepared,
                )?;
            }
        }
        Ok(prepared.paths.take())
    })?;
    core_runtime::panel::check(&root)
}

fn plan_in(profile: &Value, directory: PathBuf, share: &Path) -> Result<Plan> {
    let rules = share.join("rules");
    let inbounds = entries(&profile["inbounds"]);
    let outbounds = entries(&profile["outbounds"]);
    let mut files = HashMap::new();
    let mut outbound = None;
    let mut schedule = None;
    if let Some(geo) = profile.get("geodata") {
        ensure!(
            geo.as_object().is_some_and(|obj| obj
                .keys()
                .all(|k| matches!(k.as_str(), "assets" | "cron" | "outbound"))),
            "geodata: invalid settings"
        );
        let assets = geo
            .get("assets")
            .map(|v| v.as_array().context("geodata.assets: expected array"))
            .transpose()?;
        let assets = assets.map_or(&[][..], Vec::as_slice);
        let tag = geo
            .get("outbound")
            .map(|v| v.as_str().context("geodata.outbound: expected string"))
            .transpose()?;
        if let Some(cron) = geo.get("cron") {
            let expression = cron.as_str().context("geodata.cron: invalid schedule")?;
            schedule = Some(schedule::Schedule::parse(expression)?);
            ensure!(
                assets.len() <= 100,
                "geodata.assets: at most 100 scheduled assets"
            );
            if let Some(tag) = tag.filter(|tag| !tag.is_empty() && !assets.is_empty()) {
                let out = outbounds
                    .iter()
                    .find(|out| out["tag"] == tag)
                    .context("geodata.outbound: unknown tag")?;
                if !direct(out)
                    || out["sendThrough"].as_str().is_some_and(|s| !s.is_empty())
                    || !out["proxySettings"].is_null()
                    || !out["streamSettings"].is_null()
                    || out["settings"].as_object().is_some_and(|v| !v.is_empty())
                {
                    outbound = Some(tag.to_owned());
                }
            }
        }
        for (i, asset) in assets.iter().enumerate() {
            let Asset { file, url } =
                Asset::deserialize(asset).with_context(|| format!("geodata.assets[{i}]"))?;
            let key = asset_tag(file, url, schedule.is_some())
                .with_context(|| format!("geodata.assets[{i}]: invalid asset"))?;
            ensure!(
                files.insert(key, url).is_none(),
                "geodata.assets[{i}].file: duplicate asset"
            );
        }
    }

    let mut archives = BTreeMap::<String, Archive>::new();
    let mut scan = |kind: &'static str, values: &Value, udp: bool| -> Result<()> {
        if udp && !values.is_array() {
            return Ok(());
        }
        for value in strings(values) {
            let name = if kind == "geoip" {
                let value = value.trim_start_matches('!');
                if let Some(code) = value.strip_prefix("geoip:") {
                    let prefix = if udp { "ext:geoip.dat" } else { "geoip" };
                    format!("{prefix}:{}", code.trim_start_matches('!'))
                } else if let Some((file, code)) = value
                    .strip_prefix("ext-ip:")
                    .or_else(|| value.strip_prefix("ext:"))
                    .and_then(|s| s.split_once(':'))
                {
                    format!("ext:{file}:{}", code.trim_start_matches('!'))
                } else {
                    continue;
                }
            } else if let Some(rest) = value
                .strip_prefix("ext-site:")
                .or_else(|| value.strip_prefix("ext-domain:"))
            {
                format!("ext:{rest}")
            } else if value.starts_with("ext:") || value.starts_with("geosite:") {
                value.to_owned()
            } else {
                continue;
            };
            let Ok((tag, explicit)) = set_name(kind, &name) else {
                continue;
            };
            if explicit.is_some_and(|file| !is_dat(file)) || tag == "geoip-private" {
                continue;
            }
            let file = explicit.unwrap_or(if kind == "geoip" {
                "geoip.dat"
            } else {
                "geosite.dat"
            });
            let url = files.get(&format!("ext:{file}")).copied();
            let mut local = rules.join(file);
            if url.is_none() && !local.exists() {
                local = share.join("defaults").join(file);
            }
            if explicit.is_none()
                && (files.contains_key(&tag)
                    || (url.is_none()
                        && (!local.exists() || rules.join(format!("{tag}.srs")).exists())))
            {
                continue;
            }
            let category = name.rsplit(':').next().unwrap().to_lowercase();
            let archive = archives.entry(file.to_owned()).or_insert_with(|| Archive {
                local,
                url: url.map(str::to_owned),
                categories: BTreeMap::new(),
            });
            let old = archive.categories.insert(name, (kind, category));
            ensure!(
                old.is_none_or(|(prev, _)| prev == kind),
                "geodata: conflicting categories"
            );
        }
        Ok(())
    };

    let mut tags: HashSet<_> = inbounds
        .iter()
        .chain(entries(&profile["reverse"]["bridges"]))
        .filter_map(|v| v["tag"].as_str())
        .collect();
    for out in outbounds {
        let settings = &out["settings"];
        match out["protocol"].as_str() {
            Some("loopback") => tags.extend(settings["inboundTag"].as_str()),
            Some("vless")
                if settings.get("reverse").is_some() && profile["routing"]["rules"].is_array() =>
            {
                let reverse = &settings["reverse"];
                let id = settings["id"].as_str().unwrap_or("").replace('-', "");
                let tag = reverse["tag"].as_str().unwrap_or("");
                ensure!(
                    settings.get("vnext").is_none()
                        && settings["address"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && !s.contains(char::is_whitespace))
                        && matches!(settings["port"].as_u64(), Some(1..=65535))
                        && id.len() == 32
                        && id.bytes().all(|b| b.is_ascii_hexdigit())
                        && reverse.as_object().is_some_and(|v| v
                            .keys()
                            .all(|k| matches!(k.as_str(), "tag" | "sniffing")))
                        && reverse.get("sniffing").is_none_or(Value::is_object)
                        && !tag.is_empty()
                        && tags.insert(tag),
                    "outbounds.settings.reverse: invalid VLESS reverse inbound"
                );
            }
            Some("dns") => {
                for rule in entries(&settings["rules"]) {
                    scan("geosite", &rule["domain"], false)?;
                }
            }
            _ if direct(out)
                && out["streamSettings"]["sockopt"]["dialerProxy"]
                    .as_str()
                    .unwrap_or("")
                    .is_empty()
                && out["proxySettings"]["tag"]
                    .as_str()
                    .unwrap_or("")
                    .is_empty() =>
            {
                for rule in entries(&settings["finalRules"]) {
                    scan("geoip", &rule["ip"], false)?;
                }
            }
            _ => {}
        }
    }
    for endpoint in inbounds.iter().chain(outbounds) {
        for layer in entries(&endpoint["streamSettings"]["finalmask"]["udp"]) {
            if layer["type"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("filter"))
            {
                for key in ["blockedSourceIPs", "allowedSourceIPs"] {
                    scan("geoip", &layer["settings"][key], true)?;
                }
            }
        }
    }
    let dns = &profile["dns"];
    tags.extend(dns["tag"].as_str());
    tags.extend(
        entries(&dns["servers"])
            .iter()
            .filter_map(|s| s["tag"].as_str()),
    );
    for rule in entries(&profile["routing"]["rules"]) {
        let scope = &rule["inboundTag"];
        if (scope.is_string() || scope.is_array()) && !strings(scope).any(|s| tags.contains(s)) {
            continue;
        }
        let field = |key: &str, alias: &str| {
            rule.get(key)
                .filter(|v| !v.is_null())
                .unwrap_or(&rule[alias])
        };
        scan("geosite", field("domain", "domains"), false)?;
        for v in [&rule["ip"], field("source", "sourceIP"), &rule["localIP"]] {
            scan("geoip", v, false)?;
        }
    }
    for server in entries(&dns["servers"]) {
        scan("geosite", &server["domains"], false)?;
        let expected = server
            .get("expectedIPs")
            .filter(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
            .unwrap_or(&server["expectIPs"]);
        scan("geoip", expected, false)?;
        scan("geoip", &server["unexpectedIPs"], false)?;
    }
    if archives.is_empty() {
        schedule = None;
    }
    let proxy = outbound
        .as_ref()
        .map(|_| Arc::new((profile["geodata"].clone(), profile["outbounds"].clone())));
    Ok(Plan {
        proxy,
        schedule,
        outbound,
        directory,
        archives: Arc::new(archives),
    })
}

fn digest(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() <= limit as u64,
        "geodata: invalid archive size"
    );
    let mut bytes = Vec::with_capacity(info.len() as usize + 1);
    file.take(info.len() + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == info.len(),
        "geodata: archive size changed"
    );
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}

fn cache_extension(name: &std::ffi::OsStr) -> Option<&str> {
    let (hash, ext) = name.to_str()?.split_once('.')?;
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(ext)
}

fn remove_archive(path: &Path) -> std::io::Result<()> {
    match path.symlink_metadata() {
        Ok(stat) if stat.is_file() => fs::remove_file(path)?,
        Ok(_) => return Ok(()),
        // A crash between unlinks may have left only the validator.
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::remove_file(path.with_added_extension("meta"))
}

// Renaming the directory commits all archives and validators together. Finish
// an interrupted publication before reading any cache entry after a restart.
fn publish(directory: &Path) -> std::io::Result<()> {
    let ready = directory.join("archives.ready");
    if !ready.try_exists()? {
        return Ok(());
    }
    if !ready.symlink_metadata()?.is_dir() {
        return Err(std::io::Error::other("expected pending archive directory"));
    }
    for entry in fs::read_dir(&ready)? {
        let entry = entry?;
        let name = entry.file_name();
        if !entry.file_type()?.is_file()
            || !matches!(cache_extension(&name), Some("dat" | "dat.meta"))
        {
            return Err(std::io::Error::other("invalid pending archive"));
        }
        fs::rename(entry.path(), directory.join(name))?;
    }
    fs::remove_dir(ready)
}

fn etag(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.is_empty() && v.len() <= 4096 && v.bytes().all(|b| (32..=126).contains(&b)))
}

fn archive_cache(directory: &Path, url: Option<&str>) -> (Option<PathBuf>, Value) {
    let source = url.map(|u| directory.join(format!("{}.dat", digest(u))));
    // A surviving validator alone must not trigger a 304.
    let cached = source
        .as_ref()
        .filter(|path| {
            path.metadata()
                .is_ok_and(|info| info.is_file() && info.len() <= dat::MAX_ARCHIVE as u64)
        })
        .and_then(|path| read_limited(&path.with_added_extension("meta"), 16 * 1024).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    (source, cached)
}

struct Download {
    bytes: Vec<u8>,
    etag: Option<String>,
}

async fn download(
    url: &str,
    router: Option<&Router>,
    outbound: Option<&str>,
    validator: Option<&str>,
    cold_cache: bool,
) -> Result<Option<Download>> {
    let client = HttpClient {
        detour: outbound.map(str::to_owned),
        headers: validator
            .into_iter()
            .map(|v| ("If-None-Match".into(), v.to_owned()))
            .collect(),
        ..Default::default()
    };
    let url = archive_url(url.to_owned());
    let timeout = Duration::from_secs(if outbound.is_some() { 60 } else { 15 });
    let response =
        match tokio::time::timeout(timeout, client.archive(router, &url, dat::MAX_ARCHIVE)).await {
            Ok(Ok(response)) => response,
            Err(_) if cold_cache => return Ok(None),
            Ok(Err(e))
                if cold_cache
                    && matches!(
                        e.kind(),
                        ErrorKind::NotConnected
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::NetworkDown
                            | ErrorKind::NetworkUnreachable
                            | ErrorKind::HostUnreachable
                            | ErrorKind::TimedOut
                    ) =>
            {
                return Ok(None);
            }
            _ => anyhow::bail!("geodata: archive download failed"),
        };
    if (response.status == 304 && validator.is_some())
        || (cold_cache && (500..600).contains(&response.status))
    {
        return Ok(None);
    }
    ensure!(
        response.status == 200 && !response.body.is_empty(),
        "geodata: invalid archive response"
    );
    ensure!(
        response
            .header("content-encoding")
            .is_none_or(|v| v.eq_ignore_ascii_case("identity")
                || (v.eq_ignore_ascii_case("gzip") && response.body.starts_with(&[31, 139]))),
        "geodata: invalid archive encoding"
    );
    Ok(Some(Download {
        etag: etag(response.header("etag")).map(str::to_owned),
        bytes: response.body,
    }))
}

// Only reuse categories written by this process and unchanged since then.
// On restart the checked archive is the source of truth, even for valid JSON.
type CategoryStamp = (u64, u64, i64, i64);
type Categories = BTreeMap<PathBuf, CategoryStamp>;

fn category_stamp(path: &Path) -> Option<CategoryStamp> {
    let stat = path.symlink_metadata().ok()?;
    stat.is_file()
        .then(|| (stat.ino(), stat.len(), stat.ctime(), stat.ctime_nsec()))
}

// A cancelled async caller cannot stop spawn_blocking. Move the guard with
// the worker so the next refresh only starts after its files are settled.
pub struct Prepared {
    categories: Option<tokio::sync::MutexGuard<'static, Categories>>,
    active: HashSet<PathBuf>,
    paths: Value,
    created: Vec<PathBuf>,
    staged: Option<PathBuf>,
    retired: Vec<PathBuf>,
}

impl Prepared {
    pub fn reuse(paths: Value) -> Self {
        Self {
            categories: None,
            active: HashSet::new(),
            paths,
            created: Vec::new(),
            staged: None,
            retired: Vec::new(),
        }
    }

    async fn new(active: &Value) -> Self {
        static CACHE: tokio::sync::Mutex<Categories> =
            tokio::sync::Mutex::const_new(BTreeMap::new());
        let mut prepared = Self::reuse(json!({}));
        prepared.active = active
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(Value::as_str)
            .map(PathBuf::from)
            .collect();
        let mut categories = CACHE.lock().await;
        categories.retain(|path, _| prepared.active.contains(path));
        prepared.categories = Some(categories);
        prepared
    }

    pub fn paths(&self) -> &Value {
        &self.paths
    }

    fn stage(&mut self, source: &Path, data: &[u8], meta: &Value) -> Result<()> {
        if self.staged.is_none() {
            let dir = source.parent().unwrap().join("archives.next");
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            self.staged = Some(dir);
        }
        let path = self
            .staged
            .as_ref()
            .unwrap()
            .join(source.file_name().unwrap());
        write_new(&path, data)?;
        write_new(
            &path.with_added_extension("meta"),
            &serde_json::to_vec(meta)?,
        )?;
        Ok(())
    }

    pub fn commit(mut self) -> Value {
        self.created.clear();
        if let Some(staged) = &self.staged {
            let directory = staged.parent().unwrap();
            if let Err(e) = fs::rename(staged, directory.join("archives.ready"))
                .and_then(|_| publish(directory))
            {
                // The live router already accepted these rules.
                eprintln!("geodata: failed to publish archive cache: {e:#}");
                return self.paths.take();
            }
        }
        for path in &self.retired {
            if let Err(e) = remove_archive(path) {
                eprintln!("geodata: failed to remove obsolete archive: {e}");
            }
        }
        self.paths.take()
    }

    fn prune(&mut self, directory: &Path, sources: &HashSet<PathBuf>) -> std::io::Result<()> {
        let keep: HashSet<_> = self
            .paths
            .as_object()
            .unwrap()
            .values()
            .filter_map(Value::as_str)
            .map(Path::new)
            .collect();
        for file in fs::read_dir(directory)? {
            let file = file?;
            let path = file.path();
            match cache_extension(&file.file_name()) {
                // A rejected candidate must leave the current generation readable.
                Some("json")
                    if !self.created.is_empty()
                        && !keep.contains(path.as_path())
                        && !self.active.contains(&path) =>
                {
                    fs::remove_file(path)?;
                }
                // A standalone .dat may belong to the operator. Require a cache marker.
                Some("dat.meta") if file.file_type()?.is_file() => {
                    let source = path.with_extension("");
                    if !sources.contains(&source) {
                        self.retired.push(source);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(staged) = &self.staged {
            let _ = fs::remove_dir_all(staged);
        }
        for file in &self.created {
            if !self.active.contains(file) {
                let _ = fs::remove_file(file);
            }
        }
    }
}

impl Plan {
    // Match ActiveProfile.canFetchGeodata even if the category selectors changed.
    pub fn can_fetch(&self, next: &Self) -> bool {
        self.proxy.is_some() && self.proxy == next.proxy
    }

    pub async fn prepare(&self, router: Option<Arc<Router>>, active: &Value) -> Result<Prepared> {
        if self.archives.is_empty() {
            if active.as_object().is_some_and(|paths| paths.is_empty())
                || private_dir(&self.directory).is_err()
            {
                return Ok(Prepared::reuse(json!({})));
            }
            // Removing the last archive must work even if its cache is unusable.
            let mut prepared = Prepared::new(active).await;
            if let Err(e) = publish(&self.directory)
                .and_then(|_| prepared.prune(&self.directory, &HashSet::new()))
            {
                eprintln!("geodata: failed to clean archive cache: {e:#}");
            }
            return Ok(prepared);
        }
        let mut prepared = Prepared::new(active).await;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        private_dir(&self.directory)?;
        publish(&self.directory)?;
        // An unconfirmed download left by a killed process cannot be used.
        let stale = self.directory.join("archives.next");
        if stale.try_exists()? {
            fs::remove_dir_all(stale)?;
        }
        let bootstrap = self.outbound.is_some() && router.is_none();
        let mut groups = BTreeMap::<&str, Vec<String>>::new();
        for (file, archive) in self.archives.iter() {
            // Different files sharing a URL can still have distinct local bootstrap archives.
            let key = if bootstrap {
                file
            } else {
                archive.url.as_deref().unwrap_or(file)
            };
            groups.entry(key).or_default().push(file.clone());
        }
        let mut sources = HashSet::new();
        for group in groups.into_values() {
            let url = self.archives[&group[0]].url.as_deref();
            let (source, cached) = archive_cache(&self.directory, url);
            let mut incoming = None;
            if let Some(url) = url
                && !bootstrap
            {
                let router = router.as_deref().filter(|_| self.outbound.is_some());
                incoming = download(
                    url,
                    router,
                    self.outbound.as_deref(),
                    cached["sha256"]
                        .as_str()
                        .and_then(|_| etag(cached["etag"].as_str())),
                    active.is_null() && self.outbound.is_none() && cached["sha256"].is_string(),
                )
                .await?;
            }
            let plan = self.clone();
            let (next, source) = tokio::task::spawn_blocking(move || {
                plan.extract(
                    &group,
                    source.as_deref(),
                    &cached,
                    incoming,
                    bootstrap,
                    &mut prepared,
                )?;
                Ok::<_, anyhow::Error>((prepared, source))
            })
            .await??;
            prepared = next;
            sources.extend(source);
        }
        prepared.prune(&self.directory, &sources)?;
        Ok(prepared)
    }

    fn extract(
        &self,
        group: &[String],
        source: Option<&Path>,
        cached: &Value,
        incoming: Option<Download>,
        bootstrap: bool,
        prepared: &mut Prepared,
    ) -> Result<()> {
        let local = &self.archives[&group[0]].local;
        let mut bytes = None;
        let mut identity = None;
        if let Some(source) = source {
            if let Some(incoming) = incoming {
                let hash = digest(&incoming.bytes);
                let meta = json!({"etag":incoming.etag,"sha256":hash,"size":incoming.bytes.len()});
                prepared.stage(source, &incoming.bytes, &meta)?;
                bytes = Some(incoming.bytes);
                identity = Some(hash);
            } else if let Some(hash) = cached["sha256"].as_str()
                && let Ok(data) = read_limited(source, dat::MAX_ARCHIVE)
            {
                if digest(&data) == hash {
                    identity = Some(hash.to_owned());
                    bytes = Some(data);
                } else if source.parent() == Some(&self.directory) {
                    let _ = fs::remove_file(source.with_added_extension("meta"));
                }
            }
            ensure!(
                bootstrap || bytes.is_some(),
                "geodata: invalid cached archive"
            );
        }
        let identity = match identity {
            Some(hash) => hash,
            None => {
                let stat = local.metadata().with_context(|| {
                    format!("geodata: missing local archive {}", local.display())
                })?;
                ensure!(
                    stat.is_file() && stat.len() <= dat::MAX_ARCHIVE as u64,
                    "geodata: invalid archive size"
                );
                let nanos = |s: i64, ns: i64| i128::from(s) * 1_000_000_000 + i128::from(ns);
                format!(
                    "{}:{}:{}:{}:{}",
                    local.display(),
                    stat.ino(),
                    stat.len(),
                    nanos(stat.mtime(), stat.mtime_nsec()),
                    nanos(stat.ctime(), stat.ctime_nsec())
                )
            }
        };
        let mut decoded = None;
        for file in group {
            for (name, (kind, category)) in &self.archives[file].categories {
                let key = if category.contains('@') {
                    json!(category.split('@').collect::<Vec<_>>())
                } else {
                    json!(category.to_uppercase())
                };
                let hash = digest(serde_json::to_vec(&(kind, key, &identity))?);
                let path = self.directory.join(format!("{hash}.json"));
                prepared.paths[name.as_str()] =
                    Value::String(path.to_str().context("geodata: invalid path")?.to_owned());
                if let Some(stamp) = prepared.categories.as_ref().and_then(|c| c.get(&path))
                    && category_stamp(&path) == Some(*stamp)
                {
                    continue;
                }
                if decoded.is_none() {
                    let data = match bytes.take() {
                        Some(data) => data,
                        None => read_limited(local, dat::MAX_ARCHIVE)?,
                    };
                    decoded = Some(dat::decode(data)?);
                }
                let rules = dat::extract(decoded.as_deref().unwrap(), kind, category)?;
                let next = path.with_added_extension("next");
                if next.try_exists()? {
                    fs::remove_file(&next)?;
                }
                if let Err(e) = write_new(&next, &serde_json::to_vec(&rules)?)
                    .and_then(|_| fs::rename(&next, &path))
                {
                    let _ = fs::remove_file(next);
                    return Err(e.into());
                }
                if let Some(categories) = &mut prepared.categories
                    && let Some(stamp) = category_stamp(&path)
                {
                    categories.insert(path.clone(), stamp);
                }
                prepared.created.push(path);
            }
        }
        Ok(())
    }
}
