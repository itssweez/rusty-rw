use std::sync::Arc;
use tokio::net::TcpStream;

use super::{Decision, Outbound, Router};
use crate::clash_state;

impl Router {
    pub(crate) async fn recheck_routes(&self) -> (bool, usize) {
        let inner = self.inner();

        // Release the registry entries and journal writers before any asynchronous lookups.
        let checks: Vec<_> = clash_state::sessions()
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
        let mut closed = 0;
        for (id, context, expected) in checks {
            let mut ctx = (*context).clone();
            ctx.dns_outbound = None;
            if let Ok(decision) = inner.route_walk::<TcpStream>(None, &mut ctx).await
                && Some(decision) == expected
                && ctx.dns_outbound == context.dns_outbound
            {
                continue;
            }
            // A later reload must not let an obsolete check close a valid session.
            let Ok(_current) = self.guard_route(&inner) else {
                break;
            };
            if clash_state::close(id) {
                closed += 1;
            }
        }
        let stale = self.check_route(&inner).is_err();
        (stale, closed)
    }
}
