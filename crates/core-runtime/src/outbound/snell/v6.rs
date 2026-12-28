//! snell v6 record layer (reference sing-snell `snellv6/{mode,handshake,
//! record,shaped,packet}.go`): three framing modes over the shared request
//! protocol — `unsafe-raw` (plain headers), `unshaped` (v4-style salt+AEAD
//! with zero padding) and `default` (profile-shaped records with salt block,
//! record prefixes, seeded padding and payload mixing). Poll-based, mirroring
//! the v4 record layer so the stream/pool plumbing stays mode-agnostic.

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll};

use aes_gcm::Aes128Gcm;
use tokio::io::{AsyncRead, AsyncWrite};

use super::crypto::{
    AEAD_TAG_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, NONCE_LEN, SALT_LEN, derive_key,
    increase_nonce, new_aead, open_in_place, open_region_aad, random_bytes, seal_region,
    seal_region_aad,
};
use super::profile::Profile;
use super::record::{Fill, ReadAhead, poll_flush};

pub(crate) const MAX_PAYLOAD_V6: usize = 0xffff;
const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;

// ------------------------------------------------------------------ mode ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

/// Reference `ParseMode`: case-sensitive, empty means default.
pub(crate) fn parse_mode(name: &str) -> Option<Mode> {
    match name {
        "" | "default" => Some(Mode::Default),
        "unshaped" => Some(Mode::Unshaped),
        "unsafe-raw" => Some(Mode::UnsafeRaw),
        _ => None,
    }
}

// --------------------------------------------------------------- helpers ----

fn put_header(header: &mut [u8], padding_len: usize, payload_len: usize) {
    header[0] = HEADER_VERSION;
    header[1] = 0;
    header[2] = 0;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
}

/// Parsed plaintext header: version and reserved bytes are checked per mode.
fn parse_header_lengths(header: &[u8]) -> io::Result<(usize, usize)> {
    if header[0] != HEADER_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snell: bad header version {}", header[0]),
        ));
    }
    Ok((
        usize::from(u16::from_be_bytes([header[3], header[4]])),
        usize::from(u16::from_be_bytes([header[5], header[6]])),
    ))
}

// --------------------------------------------------------------- writer ----

pub(crate) struct V6Writer<W> {
    inner: W,
    mode: Mode,
    psk: Vec<u8>,
    profile: Option<Arc<Profile>>,
    initialized: bool,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    seq: u32,
    chunk_size: i64,
    last_write_unix: i64,
}

impl<W> V6Writer<W> {
    pub(crate) fn new(inner: W, mode: Mode, psk: &[u8], profile: Option<Arc<Profile>>) -> Self {
        Self {
            inner,
            mode,
            psk: psk.to_vec(),
            profile,
            initialized: false,
            cipher: None,
            nonce: [0; NONCE_LEN],
            salt: [0; SALT_LEN],
            salt_sent: false,
            seq: 0,
            chunk_size: 0,
            last_write_unix: 0,
        }
    }

    fn initialize(&mut self) -> io::Result<()> {
        if self.initialized {
            return Ok(());
        }
        self.initialized = true;
        if self.mode == Mode::UnsafeRaw {
            return Ok(());
        }
        random_bytes(&mut self.salt)?;
        let key = derive_key(&self.psk, &self.salt)?;
        self.cipher = Some(new_aead(&key));
        self.nonce = [0; NONCE_LEN];
        Ok(())
    }

    fn cipher(&self) -> io::Result<&Aes128Gcm> {
        self.cipher
            .as_ref()
            .ok_or_else(|| io::Error::other("snell: v6 writer not initialized"))
    }

    fn profile(&self) -> io::Result<&Arc<Profile>> {
        self.profile
            .as_ref()
            .ok_or_else(|| io::Error::other("snell: v6 profile missing"))
    }

    /// Reference `shapedWriter.payloadLimitFor`: dynamic chunk window with
    /// second-granular idle reset; advances state per record.
    fn payload_limit_for(&mut self, now_unix: i64) -> io::Result<i64> {
        let profile = Arc::clone(self.profile()?);
        if self.last_write_unix == 0 || now_unix - self.last_write_unix > profile.idle_reset_sec {
            self.chunk_size = profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = profile.chunk_initial;
        }
        let mut payload_limit = profile.chunk_payload_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            payload_limit = go_min(payload_limit, profile.first_record_cap);
        }
        self.chunk_size = profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now_unix;
        Ok(go_max(1, go_min(payload_limit, MAX_PAYLOAD_V6 as i64)))
    }

    /// `unsafe-raw` record: `[plain header][payload]` appended into `out`.
    fn raw_record_into(&self, payload: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + HEADER_PLAIN_LEN, 0u8);
        put_header(&mut out[start..], 0, payload.len());
        out.extend_from_slice(payload);
    }

    fn raw_record(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_PLAIN_LEN + payload.len());
        self.raw_record_into(payload, &mut out);
        out
    }

    /// `unshaped` record: `[salt?][sealed header][sealed payload]` — the zero
    /// chunk stops after the header (reference `WriteZeroChunk`). Appended
    /// into `out`; the steady state allocates nothing per record.
    fn unshaped_record_into(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let cipher = self.cipher()?.clone();
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        let header_start = out.len();
        out.resize(header_start + HEADER_PLAIN_LEN, 0u8);
        put_header(&mut out[header_start..], 0, payload.len());
        let mut tag = [0u8; AEAD_TAG_LEN];
        seal_region(&cipher, &self.nonce, &mut out[header_start..], &mut tag)?;
        increase_nonce(&mut self.nonce);
        out.extend_from_slice(&tag);
        if !payload.is_empty() {
            let payload_start = out.len();
            out.extend_from_slice(payload);
            seal_region(&cipher, &self.nonce, &mut out[payload_start..], &mut tag)?;
            increase_nonce(&mut self.nonce);
            out.extend_from_slice(&tag);
        }
        Ok(())
    }

    fn unshaped_record(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut out =
            Vec::with_capacity(SALT_LEN + HEADER_CIPHER_LEN + payload.len() + AEAD_TAG_LEN);
        self.unshaped_record_into(payload, &mut out)?;
        Ok(out)
    }

    /// `default` shaped record (reference `shapedWriter.makeSliceRecord`):
    /// `[salt block?][prefix][sealed header AAD=prefix][padding][sealed
    /// payload AAD=padding mixed with padding]`. Appended into `out` — the
    /// hot path never builds a per-record Vec.
    fn shaped_record_into(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let profile = Arc::clone(self.profile()?);
        let cipher = self.cipher()?.clone();
        let prefix_len = profile.record_prefix_len(self.seq) as usize;
        let mut salt_block_len = 0usize;
        let mut salt_prefix_len = 0i64;
        if !self.salt_sent {
            salt_block_len = profile.salt_block_len as usize;
            salt_prefix_len = profile.salt_block_len - SALT_LEN as i64;
        }
        let padding_len = profile.padding_len(
            self.seq,
            payload.len() as i64,
            prefix_len as i64,
            salt_prefix_len,
            salt_block_len as i64,
        ) as usize;

        if salt_block_len > 0 {
            let salt_start = out.len();
            out.resize(salt_start + salt_block_len, 0u8);
            profile.fill_padding(u32::MAX, &mut out[salt_start..salt_start + salt_block_len]);
            profile.write_salt_block(
                &self.salt,
                &mut out[salt_start..salt_start + salt_block_len],
            );
            self.salt_sent = true;
        }
        let prefix_start = out.len();
        out.resize(prefix_start + prefix_len, 0u8);
        profile.fill_padding(self.seq, &mut out[prefix_start..prefix_start + prefix_len]);

        let mut header = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut header, padding_len, payload.len());
        let mut tag = [0u8; AEAD_TAG_LEN];
        seal_region_aad(
            &cipher,
            &self.nonce,
            &mut header,
            &out[prefix_start..prefix_start + prefix_len],
            &mut tag,
        )?;
        increase_nonce(&mut self.nonce);
        out.extend_from_slice(&header);
        out.extend_from_slice(&tag);

        let padding_start = out.len();
        out.resize(padding_start + padding_len, 0u8);
        profile.fill_padding(
            self.seq,
            &mut out[padding_start..padding_start + padding_len],
        );

        if !payload.is_empty() {
            let payload_start = out.len();
            out.extend_from_slice(payload);
            let (before, after) = out.split_at_mut(payload_start);
            seal_region_aad(
                &cipher,
                &self.nonce,
                after,
                &before[padding_start..padding_start + padding_len],
                &mut tag,
            )?;
            increase_nonce(&mut self.nonce);
            out.extend_from_slice(&tag);
            let (before, after) = out.split_at_mut(payload_start);
            profile.mix_padding_payload(
                self.seq,
                &mut before[padding_start..padding_start + padding_len],
                after,
            );
        }
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }

    fn shaped_record(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.shaped_record_into(payload, &mut out)?;
        Ok(out)
    }

    /// Split `data` into records for one caller write (reference `Write`): the
    /// shaped limit is computed per record; raw/unshaped split at 0xffff. An
    /// empty write emits the zero-length EOF record.
    pub(crate) fn emit(&mut self, now_unix: i64, data: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.initialize()?;
        match self.mode {
            Mode::UnsafeRaw => {
                if data.is_empty() {
                    return Ok(vec![self.raw_record(&[])]);
                }
                let mut records = Vec::new();
                let mut rest = data;
                while !rest.is_empty() {
                    let len = rest.len().min(MAX_PAYLOAD_V6);
                    records.push(self.raw_record(&rest[..len]));
                    rest = &rest[len..];
                }
                Ok(records)
            }
            Mode::Unshaped => {
                if data.is_empty() {
                    return Ok(vec![self.unshaped_record(&[])?]);
                }
                let mut records = Vec::new();
                let mut rest = data;
                while !rest.is_empty() {
                    let len = rest.len().min(MAX_PAYLOAD_V6);
                    records.push(self.unshaped_record(&rest[..len])?);
                    rest = &rest[len..];
                }
                Ok(records)
            }
            Mode::Default => {
                if data.is_empty() {
                    // Reference `WriteZeroChunk`: advance the chunk window,
                    // then emit a payload-less record.
                    self.payload_limit_for(now_unix)?;
                    return Ok(vec![self.shaped_record(&[])?]);
                }
                let mut records = Vec::new();
                let mut rest = data;
                while !rest.is_empty() {
                    let limit = self.payload_limit_for(now_unix)?;
                    let len = rest.len().min(limit as usize);
                    records.push(self.shaped_record(&rest[..len])?);
                    rest = &rest[len..];
                }
                Ok(records)
            }
        }
    }

    /// One datagram = one record, erroring instead of splitting (reference
    /// `WritePacketBuffer`; the shaped window still advances).
    pub(crate) fn emit_packet(&mut self, now_unix: i64, data: &[u8]) -> io::Result<Vec<u8>> {
        self.initialize()?;
        if data.len() > MAX_PAYLOAD_V6 {
            return Err(io::Error::other("snell: payload length exceeds maximum"));
        }
        if self.mode == Mode::Default {
            self.payload_limit_for(now_unix)?;
            return self.shaped_record(data);
        }
        let mut records = self.emit(now_unix, data)?;
        records
            .pop()
            .ok_or_else(|| io::Error::other("snell: empty v6 packet record"))
    }

    /// Hot-path twin of `emit`: the records are appended straight into the
    /// caller's reused buffer — no per-record Vecs, no intermediate Vec of
    /// records.
    pub(crate) fn emit_into(
        &mut self,
        out: &mut Vec<u8>,
        now_unix: i64,
        data: &[u8],
    ) -> io::Result<()> {
        self.initialize()?;
        match self.mode {
            Mode::UnsafeRaw => {
                if data.is_empty() {
                    self.raw_record_into(&[], out);
                    return Ok(());
                }
                let mut rest = data;
                while !rest.is_empty() {
                    let len = rest.len().min(MAX_PAYLOAD_V6);
                    self.raw_record_into(&rest[..len], out);
                    rest = &rest[len..];
                }
                Ok(())
            }
            Mode::Unshaped => {
                if data.is_empty() {
                    return self.unshaped_record_into(&[], out);
                }
                let mut rest = data;
                while !rest.is_empty() {
                    let len = rest.len().min(MAX_PAYLOAD_V6);
                    self.unshaped_record_into(&rest[..len], out)?;
                    rest = &rest[len..];
                }
                Ok(())
            }
            Mode::Default => {
                if data.is_empty() {
                    // Reference `WriteZeroChunk`: advance the chunk window,
                    // then emit a payload-less record.
                    self.payload_limit_for(now_unix)?;
                    return self.shaped_record_into(&[], out);
                }
                let mut rest = data;
                while !rest.is_empty() {
                    let limit = self.payload_limit_for(now_unix)?;
                    let len = rest.len().min(limit as usize);
                    self.shaped_record_into(&rest[..len], out)?;
                    rest = &rest[len..];
                }
                Ok(())
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> V6Writer<W> {
    pub(crate) async fn write_all(&mut self, records: Vec<Vec<u8>>) -> io::Result<()> {
        let mut pending: std::collections::VecDeque<(Vec<u8>, usize)> =
            records.into_iter().map(|r| (r, 0)).collect();
        std::future::poll_fn(|cx| poll_flush(cx, &mut self.inner, &mut pending)).await
    }

    pub(crate) fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

// --------------------------------------------------------------- reader ----

enum Stage {
    Header,
    Body,
}

pub(crate) struct V6Reader<R> {
    cache: ReadAhead<R>,
    mode: Mode,
    psk: Vec<u8>,
    profile: Option<Arc<Profile>>,
    initialized: bool,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    seq: u32,
    record_seq: u32,
    stage: Stage,
    head: Vec<u8>,
    head_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
    padding_len: usize,
    payload_len: usize,
    zero_chunk: bool,
    eof: bool,
    fatal: Option<(io::ErrorKind, String)>,
}

impl<R> V6Reader<R> {
    pub(crate) fn new(inner: R, mode: Mode, psk: &[u8], profile: Option<Arc<Profile>>) -> Self {
        Self {
            cache: ReadAhead::new(inner),
            mode,
            psk: psk.to_vec(),
            profile,
            initialized: false,
            cipher: None,
            nonce: [0; NONCE_LEN],
            seq: 0,
            record_seq: 0,
            stage: Stage::Header,
            head: Vec::new(),
            head_filled: 0,
            body: Vec::new(),
            body_filled: 0,
            padding_len: 0,
            payload_len: 0,
            zero_chunk: false,
            eof: false,
            fatal: None,
        }
    }

    fn fail(&mut self, kind: io::ErrorKind, msg: String) -> io::Error {
        self.fatal = Some((kind, msg.clone()));
        io::Error::new(kind, msg)
    }

    fn profile(&self) -> io::Result<&Arc<Profile>> {
        self.profile
            .as_ref()
            .ok_or_else(|| io::Error::other("snell: v6 profile missing"))
    }

    fn header_len(&self) -> io::Result<usize> {
        Ok(match self.mode {
            Mode::UnsafeRaw => HEADER_PLAIN_LEN,
            Mode::Unshaped => HEADER_CIPHER_LEN,
            Mode::Default => {
                self.profile()?.record_prefix_len(self.seq) as usize + HEADER_CIPHER_LEN
            }
        })
    }

    fn rearm_header(&mut self) -> io::Result<()> {
        let needed = self.header_len()?;
        self.head.resize(needed, 0u8);
        self.head_filled = 0;
        self.zero_chunk = false;
        self.stage = Stage::Header;
        Ok(())
    }
}

impl<R: AsyncRead + Unpin> V6Reader<R> {
    /// Per-mode first-read setup (reference `readFirstRecord`): raw starts
    /// immediately, unshaped consumes the 16-byte salt, default consumes the
    /// profile salt block.
    fn initialize(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.initialized {
            return Poll::Ready(Ok(()));
        }
        let salt_len = match self.mode {
            Mode::UnsafeRaw => {
                self.initialized = true;
                return Poll::Ready(Ok(()));
            }
            Mode::Unshaped => SALT_LEN,
            Mode::Default => self
                .profile
                .as_ref()
                .map(|p| p.salt_block_len as usize)
                .unwrap_or(SALT_LEN),
        };
        if self.head.len() != salt_len {
            self.head.resize(salt_len, 0u8);
            self.head_filled = 0;
        }
        match self
            .cache
            .poll_fill(cx, &mut self.head, &mut self.head_filled)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                let e = self.fail(e.kind(), e.to_string());
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(Fill::Eof)) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(Fill::Done)) => {
                let salt = match self.mode {
                    Mode::Unshaped => {
                        let mut salt = [0u8; SALT_LEN];
                        salt.copy_from_slice(&self.head[..SALT_LEN]);
                        salt
                    }
                    _ => self.profile()?.extract_salt(&self.head[..salt_len]),
                };
                let key = derive_key(&self.psk, &salt)?;
                self.cipher = Some(new_aead(&key));
                self.nonce = [0; NONCE_LEN];
                self.initialized = true;
                self.rearm_header()?;
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Read the next decrypted record payload into `out` (cleared first);
    /// `Ok(None)` is the zero-chunk EOF (or a clean close at a record
    /// boundary). The reader keeps its body buffer across records, so the
    /// steady state allocates nothing per record.
    pub(crate) fn poll_read_record(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut Vec<u8>,
    ) -> Poll<io::Result<Option<()>>> {
        self.poll_read_record_inner(cx, out)
    }

    /// Read the next decrypted record payload into `out`; `Ok(None)` is the
    /// zero-chunk EOF (or a clean close at a record boundary).
    fn poll_read_record_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut Vec<u8>,
    ) -> Poll<io::Result<Option<()>>> {
        loop {
            if let Some((kind, msg)) = &self.fatal {
                return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
            }
            if self.eof {
                return Poll::Ready(Ok(None));
            }
            match self.initialize(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    let e = self.fail(e.kind(), e.to_string());
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    if self.eof {
                        return Poll::Ready(Ok(None));
                    }
                }
            }
            match self.stage {
                Stage::Header => match self.poll_read_header(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        let e = self.fail(e.kind(), e.to_string());
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(None)) => return Poll::Ready(Ok(None)),
                    Poll::Ready(Ok(Some(()))) => {}
                },
                Stage::Body => match self.poll_read_body(cx, out) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        let e = self.fail(e.kind(), e.to_string());
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(payload)) => return Poll::Ready(Ok(payload)),
                },
            }
        }
    }

    fn poll_read_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<()>>> {
        let needed = match self.header_len() {
            Ok(needed) => needed,
            Err(e) => return Poll::Ready(Err(e)),
        };
        if self.head.len() != needed {
            self.head.resize(needed, 0u8);
            self.head_filled = 0;
        }
        match self
            .cache
            .poll_fill(cx, &mut self.head, &mut self.head_filled)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(Fill::Eof)) => {
                self.eof = true;
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Ok(Fill::Done)) => self.parse_header(),
        }
    }

    fn parse_header(&mut self) -> Poll<io::Result<Option<()>>> {
        match self.mode {
            Mode::UnsafeRaw => {
                let (padding_len, payload_len) = match parse_header_lengths(&self.head) {
                    Ok(lengths) => lengths,
                    Err(e) => return Poll::Ready(Err(e)),
                };
                if self.head[1] != 0 || self.head[2] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: reserved header octet is non-zero",
                    )));
                }
                if padding_len != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: unexpected padding in non-default record",
                    )));
                }
                if payload_len == 0 {
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(None));
                }
                self.padding_len = 0;
                self.payload_len = payload_len;
                if self.body.len() != payload_len {
                    // Resize, not replace: the capacity survives and the
                    // next record reuses it.
                    self.body.resize(payload_len, 0u8);
                }
                self.body_filled = 0;
                self.stage = Stage::Body;
                Poll::Ready(Ok(Some(())))
            }
            Mode::Unshaped => {
                let cipher = match &self.cipher {
                    Some(cipher) => cipher.clone(),
                    None => {
                        return Poll::Ready(Err(io::Error::other("snell: v6 reader not ready")));
                    }
                };
                if open_in_place(&cipher, &self.nonce, &mut self.head).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: open record header",
                    )));
                }
                increase_nonce(&mut self.nonce);
                let (padding_len, payload_len) = match parse_header_lengths(&self.head) {
                    Ok(lengths) => lengths,
                    Err(e) => return Poll::Ready(Err(e)),
                };
                if self.head[1] != 0 || self.head[2] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: reserved header octet is non-zero",
                    )));
                }
                if padding_len != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: unexpected padding in non-default record",
                    )));
                }
                if payload_len == 0 {
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(None));
                }
                self.padding_len = 0;
                self.payload_len = payload_len;
                if self.body.len() != payload_len + AEAD_TAG_LEN {
                    self.body.resize(payload_len + AEAD_TAG_LEN, 0u8);
                }
                self.body_filled = 0;
                self.stage = Stage::Body;
                Poll::Ready(Ok(Some(())))
            }
            Mode::Default => {
                let (profile, cipher) = match (self.profile.clone(), self.cipher.clone()) {
                    (Some(profile), Some(cipher)) => (profile, cipher),
                    _ => {
                        return Poll::Ready(Err(io::Error::other("snell: v6 reader not ready")));
                    }
                };
                let prefix_len = match profile.record_prefix_len(self.seq).try_into() {
                    Ok(len) => len,
                    Err(_) => return Poll::Ready(Err(io::Error::other("snell: bad prefix len"))),
                };
                // head = [prefix (AAD) | sealed header]: open the sealed
                // half in place — no split_off, nothing allocated per record.
                if self.head.len() != prefix_len + HEADER_CIPHER_LEN {
                    return Poll::Ready(Err(io::Error::other("snell: bad shaped header length")));
                }
                let opened = {
                    let (aad, sealed) = self.head.split_at_mut(prefix_len);
                    open_region_aad(&cipher, &self.nonce, sealed, aad)
                };
                if opened.is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell: open shaped header",
                    )));
                }
                increase_nonce(&mut self.nonce);
                let sealed = &self.head[prefix_len..];
                if sealed[0] != HEADER_VERSION {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("snell: bad header version {}", sealed[0]),
                    )));
                }
                // The shaped reader ignores the two reserved header bytes.
                let padding_len = usize::from(u16::from_be_bytes([sealed[3], sealed[4]]));
                let payload_len = usize::from(u16::from_be_bytes([sealed[5], sealed[6]]));
                self.record_seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                let body_len = padding_len + payload_len + AEAD_TAG_LEN;
                if payload_len == 0 {
                    let body_len = padding_len;
                    if body_len > 0 {
                        // Zero chunk may still carry shaped padding: consume
                        // it before reporting tunnel EOF.
                        self.padding_len = padding_len;
                        self.payload_len = 0;
                        self.zero_chunk = true;
                        if self.body.len() != body_len {
                            self.body.resize(body_len, 0u8);
                        }
                        self.body_filled = 0;
                        self.stage = Stage::Body;
                        return Poll::Ready(Ok(Some(())));
                    }
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(None));
                }
                self.padding_len = padding_len;
                self.payload_len = payload_len;
                if self.body.len() != body_len {
                    self.body.resize(body_len, 0u8);
                }
                self.body_filled = 0;
                self.stage = Stage::Body;
                Poll::Ready(Ok(Some(())))
            }
        }
    }

    fn poll_read_body(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut Vec<u8>,
    ) -> Poll<io::Result<Option<()>>> {
        match self
            .cache
            .poll_fill(cx, &mut self.body, &mut self.body_filled)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(Fill::Eof)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell: unexpected EOF",
            ))),
            Poll::Ready(Ok(Fill::Done)) => match self.mode {
                Mode::UnsafeRaw => {
                    self.body_filled = 0;
                    out.clear();
                    out.extend_from_slice(&self.body);
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(Some(())))
                }
                Mode::Unshaped => {
                    let cipher = match &self.cipher {
                        Some(cipher) => cipher.clone(),
                        None => {
                            return Poll::Ready(Err(io::Error::other(
                                "snell: v6 reader not ready",
                            )));
                        }
                    };
                    if open_in_place(&cipher, &self.nonce, &mut self.body).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "snell: open record payload",
                        )));
                    }
                    increase_nonce(&mut self.nonce);
                    self.body_filled = 0;
                    out.clear();
                    out.extend_from_slice(&self.body);
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(Some(())))
                }
                Mode::Default => {
                    if self.zero_chunk {
                        self.body_filled = 0;
                        if let Err(e) = self.rearm_header() {
                            return Poll::Ready(Err(e));
                        }
                        return Poll::Ready(Ok(None));
                    }
                    let (profile, cipher) = match (self.profile.clone(), self.cipher.clone()) {
                        (Some(profile), Some(cipher)) => (profile, cipher),
                        _ => {
                            return Poll::Ready(Err(io::Error::other(
                                "snell: v6 reader not ready",
                            )));
                        }
                    };
                    let padding_len = self.padding_len;
                    // The writer sealed with the raw padding as AAD, then
                    // swapped the two regions: unmix first, open second.
                    {
                        let (padding, rest) = self.body.split_at_mut(padding_len);
                        profile.mix_padding_payload(self.record_seq, padding, rest);
                    }
                    let opened = {
                        let (padding, rest) = self.body.split_at_mut(padding_len);
                        open_region_aad(&cipher, &self.nonce, rest, padding)
                    };
                    if opened.is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "snell: open shaped payload",
                        )));
                    }
                    increase_nonce(&mut self.nonce);
                    self.body_filled = 0;
                    out.clear();
                    out.extend_from_slice(&self.body[padding_len..padding_len + self.payload_len]);
                    if let Err(e) = self.rearm_header() {
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(Some(())))
                }
            },
        }
    }

    pub(crate) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        let found = std::future::poll_fn(|cx| match self.poll_read_record_inner(cx, &mut out) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(found)) => Poll::Ready(Ok(found.is_some())),
        })
        .await?;
        Ok(found.then_some(out))
    }
}

fn go_min(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}

fn go_max(a: i64, b: i64) -> i64 {
    if a > b { a } else { b }
}
