use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::{Sleep, sleep};

use crate::inbound::AnyStream;

const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\
    Content-Length: 0\r\n\
    Cache-Control: max-age=3600, public\r\n\
    Connection: close\r\n\r\n";
const RESPONSE_DELAY: Duration = Duration::from_secs(1);

#[derive(Default)]
pub enum Block {
    #[default]
    Silent,
    Http,
    Custom(Bytes),
}

impl Block {
    fn response(&self) -> io::Result<Bytes> {
        match self {
            Self::Silent => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "blocked by outbound",
            )),
            Self::Http => Ok(Bytes::from_static(FORBIDDEN)),
            Self::Custom(data) => Ok(data.clone()),
        }
    }

    pub fn connect(&self) -> io::Result<AnyStream> {
        Ok(delayed_close(RESPONSE_DELAY, self.response()?))
    }

    pub async fn connect_udp(&self) -> io::Result<UdpSocket> {
        let response = self.response()?;
        let (local, peer) = super::quic::udp_loopback_pair().await?;
        // Xray writes a MultiBuffer of 8192-byte packets once per flow.
        for packet in response.chunks(8192) {
            peer.send(packet).await?;
        }
        tokio::spawn(async move {
            sleep(RESPONSE_DELAY).await;
            let idle = idle();
            let mut discard = [0];
            while let Ok(Ok(_)) = tokio::time::timeout(idle, peer.recv(&mut discard)).await {}
        });
        Ok(local)
    }
}

pub(crate) fn idle() -> Duration {
    Duration::from_secs(30 + getrandom::u64().unwrap_or_default() % 61)
}

// Absorb writes until the deadline without allocating a socket or spawning a timer task.
pub(super) fn delayed_close(delay: Duration, response: Bytes) -> AnyStream {
    struct ClosedAfter(Pin<Box<Sleep>>);
    impl AsyncRead for ClosedAfter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            // An EOF would leave the upload half open after the deadline.
            ready!(self.0.as_mut().poll(cx));
            Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
        }
    }
    let reply = io::Cursor::new(response).chain(ClosedAfter(Box::pin(sleep(delay))));
    Box::new(tokio::io::join(reply, tokio::io::sink()))
}
