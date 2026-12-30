use std::io;

use crate::inbound::{AnyStream, Target};
use crate::route::{TrackedDial, UdpDial};

/// direct outbound: dial the target from the local host with the dialer
/// options the reference's `AbstractDialerOptions` carries (`routing_mark`,
/// `bind_interface` / `route.default_interface`, and the rest).
#[derive(Default, Clone)]
pub struct Direct {
    pub dial: crate::outbound::dial::DialOptions,
}

impl Direct {
    /// An option this platform cannot carry is an error, like every other
    /// outbound: the reference refuses to start rather than dial without it.
    pub fn build(
        obj: &serde_json::Map<String, serde_json::Value>,
        at: &str,
    ) -> anyhow::Result<Self> {
        crate::outbound::dial::DialOptions::parse(obj)
            .map(|dial| Self { dial })
            .map_err(|err| anyhow::anyhow!("{at}: {err}"))
    }

    pub(crate) async fn connect(
        &self,
        target: &Target,
        tracked: Option<TrackedDial<'_>>,
    ) -> io::Result<AnyStream> {
        let stream: AnyStream = if let Some(hop) = &self.dial.hop {
            match target {
                Target::Domain(host, port) => {
                    hop.connect(&self.dial.proxy_target(host, *port).await?, tracked)
                        .await?
                }
                Target::Ip(_) => hop.connect(target, tracked).await?,
            }
        } else {
            let tcp = match target {
                Target::Domain(host, port) => {
                    super::dial::connect_tcp(host, *port, &self.dial).await?
                }
                Target::Ip(addr) => super::dial::connect_tcp_addr(*addr, &self.dial).await?,
            };
            if let Some((ctx, info)) = tracked
                && (matches!(target, Target::Domain(..))
                    || matches!(ctx.destination, Target::Domain(..)))
            {
                info.peer = tcp.peer_addr().ok();
            }
            Box::new(tcp)
        };
        self.dial.frame_tcp(stream).await
    }

    pub(crate) async fn connect_udp(
        &self,
        target: &Target,
        inbound: Option<&str>,
    ) -> io::Result<UdpDial> {
        self.dial.connect_udp_flow(target, inbound).await
    }
}
