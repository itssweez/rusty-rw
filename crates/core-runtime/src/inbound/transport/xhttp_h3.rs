//! XHTTP over QUIC. The HTTP request owns its H3 stream, while a split
//! session belongs to the listener and can span several QUIC connections.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{AnyStream, Route, Xhttp, XhttpSession, xhttp_bridge};
use crate::inbound::tls::ServerTls;
use crate::{QuicEndpoint, logging};

type Request = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Sessions = mpsc::Sender<(AnyStream, SocketAddr)>;

pub(in crate::inbound) struct H3Listener {
    endpoint: QuicEndpoint,
}

impl H3Listener {
    pub(in crate::inbound) fn bind(
        obj: &Value,
        addr: SocketAddr,
        at: &str,
    ) -> anyhow::Result<Self> {
        let server = ServerTls::build_quic_server_config(&obj["tls"], &[b"h3"], at)?;
        let runtime =
            quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("{at}: no quinn runtime"))?;
        let socket = crate::inbound::listen_socket(addr, obj.as_object().unwrap(), true)?;
        let socket = runtime.wrap_udp_socket(socket.into())?;
        let weak = Arc::downgrade(&socket);
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::new(Arc::new(core_tls::quic::HmacSha256Key::new(&key))),
            Some(server),
            socket,
            runtime,
        )?;
        Ok(H3Listener {
            endpoint: (endpoint, weak),
        })
    }

    pub(in crate::inbound) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.0.local_addr()
    }

    pub(in crate::inbound) fn shutdown_endpoint(&self) -> QuicEndpoint {
        self.endpoint.clone()
    }

    pub(in crate::inbound) async fn serve<F, Fut>(
        self,
        settings: &tokio::sync::watch::Sender<crate::inbound::proxy::Settings>,
        process: F,
    ) where
        F: Fn(AnyStream, SocketAddr, SocketAddr) -> Fut + Send,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let Ok(local) = self.local_addr() else { return };
        let (sessions, mut next) = mpsc::channel(64);
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                incoming = self.endpoint.0.accept() => {
                    let Some(incoming) = incoming else { break };
                    let config = settings.borrow().h3_transport().xhttp.clone().unwrap();
                    let sessions = sessions.clone();
                    tasks.spawn(async move {
                        if let Err(e) = connection(incoming, config, sessions).await {
                            logging::debug(format_args!("xhttp h3: {e}"));
                        }
                    });
                }
                Some((stream, peer)) = next.recv() => {
                    let process = process(stream, peer, local);
                    tasks.spawn(async move {
                        if let Err(e) = process.await {
                            logging::debug(format_args!("xhttp h3 {peer}: {e}"));
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

async fn connection(
    incoming: quinn::Incoming,
    config: Arc<Xhttp>,
    sessions: Sessions,
) -> anyhow::Result<()> {
    let conn = incoming.await?;
    let peer = conn.remote_address();
    let mut h3 = h3::server::builder()
        .max_field_section_size(config.max_head as u64)
        .build(h3_quinn::Connection::new(conn))
        .await?;
    let mut requests = JoinSet::new();
    while let Some(resolver) = h3.accept().await? {
        while requests.try_join_next().is_some() {}
        let config = config.clone();
        let sessions = sessions.clone();
        // Resolve inside the task so a delayed request head cannot block others.
        requests.spawn(async move {
            let Ok((head, stream)) = resolver.resolve_request().await else {
                return;
            };
            if let Err(err) = request(&config, &sessions, peer, head, stream).await {
                logging::debug(format_args!("xhttp h3 {peer}: {err}"));
            }
        });
    }
    Ok(())
}

// Cancellation of a streaming request ends the session even when other
// requests still own references to it.
struct CloseUpload(Arc<XhttpSession>);

impl Drop for CloseUpload {
    fn drop(&mut self) {
        self.0.close_up();
    }
}

async fn request(
    config: &Xhttp,
    sessions: &Sessions,
    peer: SocketAddr,
    head: http::Request<()>,
    mut req: Request,
) -> anyhow::Result<()> {
    let Ok((route, forwarded)) = config.request_route(&head) else {
        req.send_response(http::Response::builder().status(404).body(())?)
            .await?;
        req.finish().await?;
        return Ok(());
    };
    let (session, stream) = match &route {
        Route::One => {
            let (session, up, down) = XhttpSession::new();
            (session, Some(Box::new(xhttp_bridge(up, down)) as AnyStream))
        }
        Route::Down(sid) => config.attach(sid, true),
        Route::Up(sid, _) => config.attach(sid, false),
    };
    let first = stream.is_some();
    if let Some(stream) = stream {
        sessions
            .send((stream, forwarded.unwrap_or(peer)))
            .await
            .map_err(|_| io::Error::other("listener closed"))?;
    }
    match route {
        Route::Up(_, Some(mut packet)) => {
            let result = async {
                while let Some(mut buf) = req.recv_data().await? {
                    while buf.has_remaining() {
                        packet.extend(buf.chunk())?;
                        buf.advance(buf.chunk().len());
                    }
                }
                session.enqueue(packet, config.buffered).await?;
                anyhow::Ok(())
            }
            .await;
            let mut response = config.response(false);
            if result.is_err() {
                *response.status_mut() = http::StatusCode::BAD_REQUEST;
            }
            req.send_response(response).await?;
            req.finish().await?;
        }
        Route::Up(_, None) => {
            let _guard = CloseUpload(session.clone());
            req.send_response(config.response(false)).await?;
            let mut timer = config.timer();
            loop {
                tokio::select! {
                    data = req.recv_data() => {
                        let Some(mut buf) = data? else { break };
                        session.push(buf.copy_to_bytes(buf.remaining()).to_vec()).await?;
                    }
                    _ = timer.tick() => req.send_data(config.keepalive()).await?,
                }
            }
            req.finish().await?;
        }
        Route::Down(_) | Route::One => {
            let Some(mut rx) = first.then(|| session.take_down()).flatten() else {
                req.send_response(http::Response::builder().status(409).body(())?)
                    .await?;
                req.finish().await?;
                return Ok(());
            };
            let _guard = CloseUpload(session.clone());
            req.send_response(config.response(true)).await?;
            let (mut send, mut recv) = req.split();
            let upload = async {
                while let Some(mut buf) = recv.recv_data().await? {
                    session
                        .push(buf.copy_to_bytes(buf.remaining()).to_vec())
                        .await?;
                }
                session.close_up();
                anyhow::Ok(())
            };
            let download = async {
                while let Some(buf) = rx.recv().await {
                    send.send_data(Bytes::from(buf)).await?;
                }
                send.finish().await?;
                anyhow::Ok(())
            };
            tokio::select! {
                result = upload, if matches!(route, Route::One) => result?,
                result = download => result?,
            }
        }
    }
    Ok(())
}
