//! Xray stream listeners on Linux abstract sockets. The profile never creates
//! or removes filesystem entries.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener as StdListener};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use serde_json::Value;
use tokio::net::UnixListener;
use tokio::sync::watch;

use super::{AnyStream, ClientConn, Connections, Sockets, Target, direct, mixed, proxy::Settings};
use crate::route::Router;

// UnixConnWrapper in Xray reports an unspecified TCP address without PROXY.
pub(super) const ADDRESS: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

pub(super) fn bind(name: &str, sockets: &mut Sockets) -> io::Result<Arc<UnixListener>> {
    if let Some(listener) = sockets.unix.upgrade() {
        return Ok(listener);
    }
    let socket = StdListener::bind_addr(&UnixAddr::from_abstract_name(name)?)?;
    socket.set_nonblocking(true)?;
    let listener = Arc::new(UnixListener::from_std(socket)?);
    sockets.unix = Arc::downgrade(&listener);
    Ok(listener)
}

pub(super) async fn serve<F, Fut>(
    listener: Arc<UnixListener>,
    tasks: Connections,
    settings: watch::Sender<Settings>,
    handle: F,
) where
    F: Fn(AnyStream, SocketAddr, Settings) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let handle = Arc::new(handle);
    let mut tasks = tasks.lock().await;
    loop {
        let mut stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                super::serve_stalled("Unix accept", &error).await;
                continue;
            }
        };
        let handle = handle.clone();
        let settings = settings.borrow().clone();
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let peer = if settings.proxy_protocol {
                let read = super::proxy_protocol::unix_source(&mut stream);
                let Ok(Ok(addr)) = tokio::time::timeout(Duration::from_secs(5), read).await else {
                    return;
                };
                addr
            } else {
                ADDRESS
            };
            let result = async {
                let mut stream: AnyStream = Box::new(stream);
                if let Some(mask) = &settings.mask {
                    stream = mask.wrap(stream, true).await?;
                }
                if let Some(tls) = &settings.tls {
                    stream = Box::new(tls.accept_from(stream, Some((peer, ADDRESS))).await?);
                }
                handle(stream, peer, settings).await
            }
            .await;
            if let Err(error) = result {
                crate::logging::debug(format_args!("Unix connection: {error}"));
            }
        });
    }
}

// HTTP and tunnel are the two Unix-capable inbounds without a managed account table.
pub(crate) struct Local {
    listener: Arc<UnixListener>,
    tasks: Connections,
    settings: watch::Sender<Settings>,
    target: Option<Target>,
    users: Arc<Vec<(String, String)>>,
    tag: Arc<str>,
    router: Arc<Router>,
}

impl Local {
    pub(crate) fn bind(
        entry: &Value,
        router: Arc<Router>,
        sockets: &mut Sockets,
    ) -> anyhow::Result<Self> {
        let obj = entry.as_object().context("inbound")?;
        let target = if entry["type"] == "direct" {
            Some(direct::parse_override_addr(
                entry["override_address"].as_str().context("inbound")?,
                super::require_u16(obj, "override_port", "inbound")?,
                "inbound",
            )?)
        } else {
            None
        };
        Ok(Self {
            listener: bind(entry["listen_unix"].as_str().context("inbound")?, sockets)?,
            tasks: sockets.sessions.connections(),
            settings: sockets.settings(entry, "inbound")?,
            target,
            users: Arc::new(mixed::accounts(obj)),
            tag: entry["tag"].as_str().context("inbound")?.into(),
            router,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(ADDRESS)
    }

    pub(crate) async fn serve(self) {
        serve(
            self.listener,
            self.tasks,
            self.settings,
            move |stream, peer, _| {
                let router = self.router.clone();
                let tag = self.tag.clone();
                let users = self.users.clone();
                let target = self.target.clone();
                async move {
                    let client = ClientConn::framed(stream, ADDRESS);
                    if let Some(target) = target {
                        return super::drive_framed(client, peer, target, &tag, &router).await;
                    }
                    mixed::http(client, None, peer, &tag, &users, &router).await
                }
            },
        )
        .await;
    }
}
