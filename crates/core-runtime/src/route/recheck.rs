use std::sync::Arc;
use tokio::{net::TcpStream, task::JoinSet, time::Instant};

use super::{Decision, Outbound, Router, RouterInner};
use crate::clash_state;

impl Router {
    pub(crate) fn recheck_routes(self: &Arc<Self>) -> impl Future<Output = ()> + Send + 'static {
        // Connections admitted after this snapshot already use the new rules.
        self.clone()
            .recheck_sessions(self.inner(), clash_state::sessions())
    }

    async fn recheck_sessions(
        self: Arc<Self>,
        inner: Arc<RouterInner>,
        sessions: Vec<Arc<clash_state::Shared>>,
    ) {
        // Release the registry entries and journal writers before any asynchronous lookups.
        let checks: Vec<_> = sessions
            .into_iter()
            .filter_map(|entry| {
                let ctx = entry.meta.context.as_ref()?;
                let expected = match entry.meta.chains.first() {
                    Some(tag) if ctx.dns_outbound.is_none() => {
                        inner.index_of(tag).and_then(|index| {
                            // Keep the member that actually handled this connection.
                            // Re-selecting a balancer here would advance its cursor.
                            let mut hops = entry.meta.chains.iter().skip(1);
                            let mut exit = match &inner.outbounds[index] {
                                Outbound::Urltest(group) => {
                                    let member = inner.index_of(hops.next()?)?;
                                    group.contains_index(member).then_some(member)?
                                }
                                _ => index,
                            };
                            if inner.freedom_redirect(exit, &ctx.destination)
                                != ctx.freedom_redirect
                            {
                                return None;
                            }
                            // Only consecutive Freedom hops carry the original destination.
                            // Revoke stale paths rather than checking a different final hop.
                            while matches!(
                                &inner.outbounds[exit],
                                Outbound::Direct(_) | Outbound::Freedom(_)
                            ) {
                                match (inner.detour_index(&inner.outbounds[exit]), hops.next()) {
                                    (None, None) => break,
                                    (Some(next), Some(tag))
                                        if inner.tag_of(next) == Some(tag.as_str()) =>
                                    {
                                        exit = next
                                    }
                                    _ => return None,
                                }
                            }
                            match &inner.outbounds[exit] {
                                Outbound::Block(_) => None,
                                Outbound::Freedom(f) if !f.permits(ctx, entry.meta.peer) => None,
                                _ => Some(Decision::Outbound(index)),
                            }
                        })
                    }
                    _ => Some(Decision::HijackDns),
                };
                Some((entry.id, Arc::clone(ctx), expected))
            })
            .collect();
        // A single DNS timeout budget for the generation. With both IP families,
        // 32 walkers can have up to 64 primary queries in flight, even for 50k users.
        let deadline = Instant::now() + crate::dns::RESOLVE_TIMEOUT_GUARD;
        let checks = Arc::new(checks);
        let mut workers = JoinSet::new();
        let stride = checks.len().min(32);
        for start in 0..stride {
            let checks = checks.clone();
            let inner = inner.clone();
            let router = self.clone();
            workers.spawn(async move {
                for (id, context, expected) in checks.iter().skip(start).step_by(stride) {
                    if router.check_route(&inner).is_err() {
                        return;
                    }
                    let mut ctx = (**context).clone();
                    ctx.dns_outbound = None;
                    if let Ok(decision) = inner
                        .walk::<TcpStream>(None, None, &mut ctx, Some(deadline))
                        .await
                        && Some(decision) == *expected
                        && ctx.dns_outbound == context.dns_outbound
                    {
                        continue;
                    }
                    // A later reload must not let an obsolete check close a valid session.
                    let Ok(_current) = router.guard_route(&inner) else {
                        return;
                    };
                    clash_state::close(*id);
                }
            });
        }
        workers.join_all().await;
    }
}
