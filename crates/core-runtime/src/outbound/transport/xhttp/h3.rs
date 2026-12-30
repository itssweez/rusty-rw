//! XHTTP requests over QUIC. The response head can depend on the first
//! VLESS/Trojan bytes, so a streamed POST never waits for it during dial.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ::h3::client::{RequestStream, SendRequest};
use bytes::{Buf, Bytes};
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;

use crate::outbound::dial::{self, DialOptions};
use crate::tls_client::TlsOptions;

type SendHalf = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(super) type Recv = RequestStream<h3_quinn::RecvStream, Bytes>;

pub(super) struct Client {
    connection: quinn::Connection,
    sender: SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Client {
    pub(super) async fn dial(
        tls: &TlsOptions,
        host: &str,
        port: u16,
        options: &DialOptions,
        keep_alive: Option<Duration>,
    ) -> io::Result<Self> {
        if tls.reality().is_some() {
            return Err(io::Error::other("xhttp: HTTP/3 requires QUIC TLS"));
        }
        if tls.fingerprint().is_some() {
            crate::logging::warn(format_args!(
                "xhttp: uTLS fingerprints do not apply to HTTP/3"
            ));
        }
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(keep_alive);
        transport.max_idle_timeout(Some(quinn::VarInt::from_u32(300_000).into()));
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        let mut config = quinn::ClientConfig::new(Arc::new(tls.quic_config(&[b"h3"])?));
        config.transport_config(Arc::new(transport));
        let open = async |direct| {
            let connect = async {
                let socket = match direct {
                    Some(addr) => dial::connect_udp(addr, options).await?,
                    None => {
                        let hop = options
                            .hop
                            .as_ref()
                            .ok_or_else(|| io::Error::other("xhttp: unresolved HTTP/3 proxy"))?;
                        hop.connect_udp(&options.proxy_target(host, port).await?)
                            .await?
                    }
                };
                // A UDP proxy returns a socket connected to its local relay.
                let addr = socket.peer_addr()?;
                let sock = socket.into_std()?;
                let mut reset = [0; 32];
                getrandom::fill(&mut reset)
                    .map_err(|_| io::Error::other("xhttp: QUIC reset key"))?;
                let endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::new(Arc::new(core_tls::quic::HmacSha256Key::new(
                        &reset,
                    ))),
                    None,
                    sock,
                    quinn::default_runtime()
                        .ok_or_else(|| io::Error::other("xhttp: no QUIC runtime"))?,
                )?;
                let connection = endpoint
                    .connect_with(config.clone(), addr, tls.server_name())
                    .map_err(io::Error::other)?
                    .await
                    .map_err(io::Error::other)?;
                let (mut driver, sender) =
                    ::h3::client::new(h3_quinn::Connection::new(connection.clone()))
                        .await
                        .map_err(io::Error::other)?;
                tokio::spawn(async move {
                    let _ = driver.wait_idle().await;
                });
                Ok(Self { connection, sender })
            };
            tokio::time::timeout(options.connect_timeout(), connect)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "xhttp: QUIC timeout"))?
        };
        if options.detour.is_some() {
            return open(None).await;
        }
        let mut error = io::Error::other("xhttp: no address for QUIC");
        for addr in dial::resolve_with(host, port, options.domain_strategy).await? {
            match open(Some(addr)).await {
                Ok(client) => return Ok(client),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    pub(super) fn closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub(super) async fn download(&self, req: http::Request<()>) -> io::Result<Recv> {
        let mut stream = self
            .sender
            .clone()
            .send_request(req)
            .await
            .map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        Ok(stream.split().1)
    }

    pub(super) async fn stream(&self, req: http::Request<()>) -> io::Result<(Writer, Recv)> {
        let (send, recv) = self
            .sender
            .clone()
            .send_request(req)
            .await
            .map_err(io::Error::other)?
            .split();
        Ok((
            Writer {
                send: Some(send),
                pending: None,
                written: 0,
            },
            recv,
        ))
    }

    pub(super) async fn packet(&self, req: http::Request<()>, body: Bytes) -> io::Result<()> {
        let mut stream = self
            .sender
            .clone()
            .send_request(req)
            .await
            .map_err(io::Error::other)?;
        if !body.is_empty() {
            stream.send_data(body).await.map_err(io::Error::other)?;
        }
        stream.finish().await.map_err(io::Error::other)?;
        response(stream.split().1, None).await
    }
}

pub(super) async fn response(
    mut recv: Recv,
    output: Option<&mpsc::Sender<io::Result<Bytes>>>,
) -> io::Result<()> {
    let resp = recv.recv_response().await.map_err(io::Error::other)?;
    if resp.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "xhttp: h3 status: {}",
            resp.status()
        )));
    }
    while let Some(mut buf) = recv.recv_data().await.map_err(io::Error::other)? {
        if let Some(tx) = output
            && buf.has_remaining()
            && tx
                .send(Ok(buf.copy_to_bytes(buf.remaining())))
                .await
                .is_err()
        {
            break;
        }
    }
    Ok(())
}

// Keep the in-flight send across Pending polls. A suspended h3 send may have
// already written the frame header, so restarting it would corrupt the stream.
type Pending = Pin<Box<dyn Future<Output = io::Result<Option<SendHalf>>> + Send>>;

pub(super) struct Writer {
    send: Option<SendHalf>,
    pending: Option<Pending>,
    written: usize,
}

impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.written;
        ready!(self.as_mut().poll_flush(cx))?;
        if written != 0 {
            return Poll::Ready(Ok(written));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut send) = self.send.take() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = buf.len().min(64 * 1024);
        let chunk = Bytes::copy_from_slice(&buf[..n]);
        self.pending = Some(Box::pin(async move {
            send.send_data(chunk).await.map_err(io::Error::other)?;
            Ok(Some(send))
        }));
        self.written = n;
        ready!(self.as_mut().poll_flush(cx))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(future) = &mut self.pending {
            let result = ready!(future.as_mut().poll(cx));
            self.pending = None;
            self.written = 0;
            self.send = result?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if let Some(mut send) = self.send.take() {
            self.pending = Some(Box::pin(async move {
                send.finish().await.map_err(io::Error::other)?;
                Ok(None)
            }));
        }
        self.poll_flush(cx)
    }
}
