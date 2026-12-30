//! A managed WireGuard listener owns its UDP socket for the lifetime of serve.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;
use tokio::net::UdpSocket;

use super::{Sockets, parse_listen};
use crate::outbound::wireguard::WireGuard as Device;
use crate::route::Router;

pub(crate) struct WireGuard {
    device: Device,
    socket: Arc<UdpSocket>,
    router: Arc<Router>,
}

pub(crate) fn check(entry: &Value, at: &str) -> Result<Device> {
    Device::build(entry.as_object().unwrap(), at)
        .map_err(|_| anyhow::anyhow!("{at}.settings: invalid WireGuard address or peer"))
}

impl WireGuard {
    pub(crate) fn bind_with(
        entry: &Value,
        router: Arc<Router>,
        sockets: &mut Sockets,
    ) -> Result<Self> {
        let tag = entry["tag"].as_str().unwrap_or("wireguard");
        let device = check(entry, tag)?;
        let obj = entry.as_object().unwrap();
        let addr = parse_listen(obj, tag)?;
        let socket = sockets.udp(addr.into(), obj)?;
        Ok(Self {
            device,
            socket,
            router,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(self) {
        self.device.serve(self.socket, self.router).await;
    }
}
