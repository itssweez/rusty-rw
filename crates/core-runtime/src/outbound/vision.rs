//! VLESS `flow: xtls-rprx-vision` (Xray's Vision).
//!
//! Vision frames the payload instead of encrypting it: every write is wrapped as
//! `[command:u8, content_len:u16, padding_len:u16, content, padding]`, and strips
//! the same framing on the way back. Padding keeps the small writes of a TLS
//! handshake looking like record traffic, which is the point of the flow.
//! Note that the user UUID belongs strictly to the VLESS protocol request header,
//! not the Vision stream framing.
//!
//! The framing is *transient*, and getting that wrong breaks the flow in both
//! directions. `CommandPaddingEnd` does not mean "this frame is the last one",
//! it means "the framing stops here, treat the rest of the stream as raw"; the
//! sender only sends it once, on the way out of the padding phase, and writes
//! nothing but payload after that. So the writer here sends
//! `CommandPaddingContinue` on every frame of the phase and exactly one
//! `CommandPaddingEnd` on the transition, and the phase ends either at the
//! first TLS 1.3 application-data record or, for traffic that never looked
//! like TLS, after `PACKETS_TO_FILTER` writes. `XtlsUnpadding` in the
//! reference is the other half: `Continue` keeps parsing frames, anything else
//! hands the rest through untouched.
//!
//! Ported from `sing-vmess/vless/vision.go`. The XTLS "direct" mode (writing
//! through the TLS layer without re-encrypting, chosen once a TLS 1.3 handshake
//! is seen) is deliberately not implemented: it needs a handle to the raw
//! connection below the cipher. Receiving `CommandPaddingDirect` switches the
//! peer's read direction to raw transport after its final padded frame.

use std::io;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::inbound::AnyStream;

/// The three commands of the reference (`proxy.go`). Only Continue and End are
/// ever sent; Direct would need the raw connection underneath.
const PADDING_CONTINUE: u8 = 0x00;
const PADDING_END: u8 = 0x01;
const PADDING_DIRECT: u8 = 0x02;

/// Keep small writes padded to roughly a TLS record, as the reference does.
const TLS_PADDING_FLOOR: usize = 900;
const TLS_PADDING_SPREAD: usize = 500;
const PLAIN_PADDING_SPREAD: usize = 256;

/// The reference's `numberOfPacketToFilter`: how many writes of traffic that
/// never looked like TLS stay in the padding phase before the compatibility
/// escape hatch ends it.
const PACKETS_TO_FILTER: usize = 8;

/// Content is a `u16` on the wire, so a bigger write is more than one frame.
const MAX_CONTENT: usize = u16::MAX as usize;

/// How much is asked of the inner stream per read. It lands straight in the
/// framing buffer, so there is nothing to copy it out of.
const READ_CHUNK: usize = 32 * 1024;

/// TLS 1.3 application data, `TlsApplicationDataStart` in the reference. Its
/// arrival is what takes the padding phase out.
const TLS_APP_DATA: [u8; 3] = [0x17, 0x03, 0x03];

pub struct VisionStream {
    inner: AnyStream,
    /// the reference's `isPadding`: framing covers the first packets only, and
    /// every write after the transition is the payload itself
    padding: bool,
    /// once a TLS handshake has passed through, padding grows to record size
    saw_tls: bool,
    /// the reference's `numberOfPacketToFilter`
    packets_to_filter: usize,
    /// a frame handed to the inner stream that it has not taken whole yet
    framed: Vec<u8>,
    /// how much of `framed` is already on the wire
    framed_at: usize,
    /// bytes of the caller's buffer the frame in flight stands for
    pending: usize,
    /// user UUID sent on the very first frame (reference XtlsPadding)
    uuid: Option<[u8; 16]>,
    /// expected user UUID on the first incoming frame (reference XtlsUnpadding)
    expected_uuid: Option<[u8; 16]>,
    // inbound framing state, straight from the reference field names
    remaining_content: i64,
    remaining_padding: i64,
    current_command: u8,
    /// bytes read from `inner` but not framed yet
    raw: BytesMut,
    /// framed payload waiting for the caller
    payload: BytesMut,
    eof: bool,
    direct_read: bool,
}

impl VisionStream {
    pub fn new(inner: AnyStream, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            padding: true,
            saw_tls: false,
            packets_to_filter: PACKETS_TO_FILTER,
            framed: Vec::new(),
            framed_at: 0,
            pending: 0,
            uuid: Some(uuid),
            expected_uuid: Some(uuid),
            remaining_content: 0,
            remaining_padding: 0,
            current_command: PADDING_CONTINUE,
            raw: BytesMut::new(),
            payload: BytesMut::new(),
            eof: false,
            direct_read: false,
        }
    }

    fn random_below(limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        let mut byte = [0u8; 8];
        getrandom::fill(&mut byte).unwrap_or_default();
        (u64::from_le_bytes(byte) % limit as u64) as usize
    }

    /// `VisionConn.padding`, built into `self.framed` so the phase costs no
    /// allocation per write.
    fn build_frame(&mut self, content: &[u8], command: u8) {
        let padding_len = if content.len() < TLS_PADDING_FLOOR && self.saw_tls {
            Self::random_below(TLS_PADDING_SPREAD) + TLS_PADDING_FLOOR - content.len()
        } else {
            Self::random_below(PLAIN_PADDING_SPREAD)
        };
        self.framed.clear();
        let uuid_len = if self.uuid.is_some() { 16 } else { 0 };
        self.framed
            .reserve(uuid_len + 5 + content.len() + padding_len);
        if let Some(uuid) = self.uuid.take() {
            self.framed.extend_from_slice(&uuid);
        }
        self.framed.push(command);
        self.framed
            .extend_from_slice(&(content.len() as u16).to_be_bytes());
        self.framed
            .extend_from_slice(&(padding_len as u16).to_be_bytes());
        self.framed.extend_from_slice(content);
        self.framed.resize(self.framed.len() + padding_len, 0);
    }

    /// The reference filters the first packets to tell TLS 1.3 from TLS 1.2;
    /// we only need the coarse "is TLS involved" answer for the padding profile.
    fn looks_like_tls(buffer: &[u8]) -> bool {
        buffer.len() > 5 && (buffer[0] == 0x16 || (buffer[0] == 0x01 && buffer[5] == 0x01))
    }

    /// One complete TLS record, `IsCompleteRecord` in the reference: a partial
    /// record must not be what takes the padding phase out.
    fn is_tls_app_data(buffer: &[u8]) -> bool {
        if buffer.len() < 5 || buffer[..3] != TLS_APP_DATA {
            return false;
        }
        let body = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
        buffer.len() >= 5 + body
    }

    /// `VisionConn.Write`'s choice of command for the frame it is about to
    /// build, and the decision to leave the padding phase for good.
    fn next_command(&mut self, content: &[u8]) -> u8 {
        let command = if self.saw_tls && Self::is_tls_app_data(content) {
            PADDING_END
        } else if !self.saw_tls && self.packets_to_filter <= 1 {
            // traffic that never turned out to be TLS leaves the phase early, for
            // compatibility with receivers that gave up waiting
            PADDING_END
        } else {
            PADDING_CONTINUE
        };
        if command != PADDING_CONTINUE {
            self.padding = false;
        }
        command
    }

    /// `VisionConn.filterTLS`, run once per write on the way out.
    fn filter(&mut self, buffer: &[u8]) {
        if !self.saw_tls {
            self.saw_tls = Self::looks_like_tls(buffer);
        }
        if self.packets_to_filter > 0 {
            self.packets_to_filter -= 1;
        }
    }

    /// `VisionConn.unPadding` over `raw`, moving payload into `self.payload`.
    fn unpad(&mut self) {
        let mut index = 0usize;
        while index < self.raw.len() {
            if self.remaining_content <= 0 && self.remaining_padding <= 0 {
                if let Some(expected) = self.expected_uuid {
                    if self.raw.len() < index + 21 {
                        if self.eof {
                            self.payload.extend_from_slice(&self.raw[index..]);
                            index = self.raw.len();
                        }
                        break;
                    }
                    if self.raw[index..index + 16] == expected {
                        index += 16;
                        self.expected_uuid = None;
                    } else if self.raw[index] <= PADDING_DIRECT {
                        // Peer omitted UUID (e.g. tests or older peer)
                        self.expected_uuid = None;
                    } else {
                        // Peer is not framing vision; fallback to raw stream
                        self.expected_uuid = None;
                        self.current_command = 0xFF;
                        self.payload.extend_from_slice(&self.raw[index..]);
                        index = self.raw.len();
                        break;
                    }
                }
                // any command but Continue ends the framing, and whatever
                // follows it is payload
                if self.current_command != PADDING_CONTINUE {
                    self.payload.extend_from_slice(&self.raw[index..]);
                    index = self.raw.len();
                    break;
                }
                if self.raw.len() < index + 5 {
                    if self.eof {
                        self.payload.extend_from_slice(&self.raw[index..]);
                        index = self.raw.len();
                    }
                    break;
                }
                let header = &self.raw[index..index + 5];
                // Non-vision fallback: if the command byte is unknown (> 2),
                // the peer is not framing; pass remaining raw bytes through.
                if header[0] > PADDING_DIRECT {
                    self.current_command = 0xFF;
                    self.payload.extend_from_slice(&self.raw[index..]);
                    index = self.raw.len();
                    break;
                }
                self.current_command = header[0];
                self.remaining_content = i64::from(u16::from_be_bytes([header[1], header[2]]));
                self.remaining_padding = i64::from(u16::from_be_bytes([header[3], header[4]]));
                index += 5;
            } else if self.remaining_content > 0 {
                let end = (self.remaining_content as usize).min(self.raw.len() - index);
                self.payload
                    .extend_from_slice(&self.raw[index..index + end]);
                self.remaining_content -= end as i64;
                index += end;
            } else {
                let end = (self.remaining_padding as usize).min(self.raw.len() - index);
                self.remaining_padding -= end as i64;
                index += end;
            }
        }
        // split_to moves the consumption point instead of memmoving the
        // remainder to the front of the buffer on every unpad
        if index > 0 {
            let _ = self.raw.split_to(index);
        }
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            this.unpad();
            if !this.direct_read
                && this.current_command == PADDING_DIRECT
                && this.remaining_content == 0
                && this.remaining_padding == 0
            {
                if !crate::inbound::enable_vision_direct_read(&mut this.inner) {
                    return std::task::Poll::Ready(Err(io::Error::other(
                        "Vision Direct requires a raw-capable TLS stream",
                    )));
                }
                this.direct_read = true;
            }
            if !this.payload.is_empty() {
                let take = this.payload.len().min(out.remaining());
                out.put_slice(&this.payload[..take]);
                let _ = this.payload.split_to(take);
                return std::task::Poll::Ready(Ok(()));
            }
            if this.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            if this.raw.capacity() - this.raw.len() < READ_CHUNK {
                this.raw.reserve(READ_CHUNK);
            }
            // read straight into the framing buffer: a staging array and a copy
            // out of it per read is what the server TLS path stopped doing
            let base = this.raw.len();
            let got = {
                let spare = this.raw.spare_capacity_mut();
                let mut buf = ReadBuf::uninit(&mut spare[..READ_CHUNK]);
                match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut buf) {
                    std::task::Poll::Ready(Ok(())) => buf.filled().len(),
                    std::task::Poll::Ready(Err(error)) => {
                        return std::task::Poll::Ready(Err(error));
                    }
                    std::task::Poll::Pending => {
                        // a partial frame stays in `raw` for the next poll
                        return std::task::Poll::Pending;
                    }
                }
            };
            if got == 0 {
                this.eof = true;
                // a closed peer may still leave a tail in the framing
                this.unpad();
            } else {
                // SAFETY: `got` bytes past `base` were just initialised by the
                // read above, inside the buffer `spare` pointed into
                unsafe { this.raw.set_len(base + got) };
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            // a frame the inner stream has only taken part of: the rest of it
            // still has to go out before anything else may be framed
            if this.framed_at < this.framed.len() {
                match std::pin::Pin::new(&mut this.inner)
                    .poll_write(cx, &this.framed[this.framed_at..])
                {
                    std::task::Poll::Ready(Ok(0)) => {
                        return std::task::Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    std::task::Poll::Ready(Ok(n)) => {
                        this.framed_at += n;
                        if this.framed_at == this.framed.len() {
                            this.framed.clear();
                            this.framed_at = 0;
                            let done = this.pending;
                            this.pending = 0;
                            return std::task::Poll::Ready(Ok(done));
                        }
                        // the frame is still going out: reporting the payload
                        // written now would drop the tail of the frame
                        continue;
                    }
                    std::task::Poll::Ready(Err(error)) => {
                        return std::task::Poll::Ready(Err(error));
                    }
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            if this.pending > 0 {
                let done = this.pending;
                this.pending = 0;
                return std::task::Poll::Ready(Ok(done));
            }
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            if !this.padding {
                // the phase is over: the payload goes out as it is, with no
                // header, no padding and no copy
                return std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            // one frame per `u16` of content
            let take = buf.len().min(MAX_CONTENT);
            this.filter(&buf[..take]);
            let command = this.next_command(&buf[..take]);
            this.build_frame(&buf[..take], command);
            this.pending = take;
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
