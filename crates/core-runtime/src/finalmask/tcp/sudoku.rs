use crate::finalmask::sudoku::{Decoder, Encoder, Sudoku};
use crate::inbound::AnyStream;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

pub(super) fn wrap(stream: AnyStream, config: &Sudoku, server: bool) -> AnyStream {
    // Xray packs only the server-to-client direction.
    Box::new(Stream {
        inner: BufReader::new(stream),
        decoder: config.decoder(!server),
        encoder: config.encoder(server),
        decoded: Vec::new(),
        read_pos: 0,
        encoded: Vec::new(),
        write_pos: 0,
        drain_on_read: false,
    })
}

struct Stream {
    inner: BufReader<AnyStream>,
    decoder: Decoder,
    encoder: Encoder,
    decoded: Vec<u8>,
    read_pos: usize,
    encoded: Vec<u8>,
    write_pos: usize,
    drain_on_read: bool,
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if s.drain_on_read {
            s.drain_on_read = s.poll_drain(cx)?.is_pending();
        }
        while s.decoded.is_empty() {
            let raw = ready!(Pin::new(&mut s.inner).poll_fill_buf(cx))?;
            if raw.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let len = raw.len();
            let result = s.decoder.decode(raw, &mut s.decoded);
            Pin::new(&mut s.inner).consume(len);
            if let Err(err) = result {
                s.decoded.clear();
                return Poll::Ready(Err(err));
            }
        }
        let pending = &s.decoded[s.read_pos..];
        let n = buf.remaining().min(pending.len());
        buf.put_slice(&pending[..n]);
        s.read_pos += n;
        if s.read_pos == s.decoded.len() {
            s.decoded.clear();
            s.read_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A waiting writer must keep its waker when the stream is split.
        self.drain_on_read = false;
        while self.write_pos < self.encoded.len() {
            let pending = &self.encoded[self.write_pos..];
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.encoded.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(s.poll_drain(cx))?;
        // Accept one bounded chunk. A request may be followed directly by a read.
        let n = buf.len().min(4096);
        s.encoder.encode(&buf[..n], &mut s.encoded);
        s.drain_on_read = s.poll_drain(cx)?.is_pending();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_drain(cx))?;
        Pin::new(&mut s.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_drain(cx))?;
        Pin::new(&mut s.inner).poll_shutdown(cx)
    }
}
