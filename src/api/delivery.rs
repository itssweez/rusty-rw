use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

struct Pending {
    confirm: Box<dyn FnOnce() + Send>,
    deadline: Pin<Box<Sleep>>,
}

#[derive(Default, Clone)]
pub(super) struct Delivery(Arc<Mutex<Option<Pending>>>);

impl Delivery {
    pub fn after_flush(&self, confirm: impl FnOnce() + Send + 'static) {
        // Match the JS stats response timeout. A stalled reader must not
        // monopolize the inactive journal bank indefinitely.
        *self.0.lock().unwrap() = Some(Pending {
            confirm: Box::new(confirm),
            deadline: Box::pin(sleep(Duration::from_secs(120))),
        });
    }

    fn check(&self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(pending) = self.0.lock().unwrap().as_mut()
            && pending.deadline.as_mut().poll(cx).is_ready()
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

// Hyper HTTP/1 writes a Full body in one frame and drains its buffer before
// flushing TLS. Dropping this connection on an error abandons the snapshot.
pub(super) struct Stream<T>(pub T, pub Delivery);

impl<T: AsyncRead + Unpin> AsyncRead for Stream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.1.check(cx)?;
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.1.check(cx)?;
        std::task::ready!(Pin::new(&mut self.0).poll_flush(cx))?;
        let pending = self.1.0.lock().unwrap().take();
        if let Some(pending) = pending {
            (pending.confirm)();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
