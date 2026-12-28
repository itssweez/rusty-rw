//! The server's handshake messages, as they arrive (RFC 8446 §4).
//!
//! Parsers only: these messages are the server's to write, and a client never
//! writes them. Every one of them is length-prefixed, so the parsers are a
//! sequence of bounds checks and a copy -- the point of writing them here
//! rather than reaching for a library is that the transcript has to be fed
//! message by message in the right order, which means the bytes have to be ours.

use std::io;

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
pub const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 0x08;
pub const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
pub const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0f;
pub const HANDSHAKE_FINISHED: u8 = 0x14;
pub const HANDSHAKE_NEW_SESSION_TICKET: u8 = 0x04;

/// A cursor over a message body: every field is length-prefixed, and a message
/// that claims more than it carries is a protocol error, not a panic.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, at: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.at
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Everything not consumed yet, without moving the cursor.
    pub fn rest(&self) -> &'a [u8] {
        &self.data[self.at..]
    }

    pub fn u8(&mut self) -> io::Result<u8> {
        let byte = self
            .data
            .get(self.at)
            .copied()
            .ok_or_else(|| err("out of bounds: u8"))?;
        self.at += 1;
        Ok(byte)
    }

    pub fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    pub fn u24(&mut self) -> io::Result<usize> {
        let bytes = self.take(3)?;
        Ok(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize)
    }

    pub fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let out = self
            .data
            .get(self.at..self.at + n)
            .ok_or_else(|| err("out of bounds"))?;
        self.at += n;
        Ok(out)
    }

    /// A vector of `n` bytes with an 8-bit length prefix.
    pub fn vec8(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    /// A vector of `n` bytes with a 16-bit length prefix.
    pub fn vec16(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    /// A vector of `n` bytes with a 24-bit length prefix.
    pub fn vec24(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u24()?;
        self.take(n)
    }

    /// A nested body with a 16-bit length prefix, read through its own cursor.
    pub fn sub16(&mut self) -> io::Result<Reader<'a>> {
        Ok(Reader::new(self.vec16()?))
    }

    /// Nothing may follow a message we have fully consumed.
    pub fn end(&mut self, what: &str) -> io::Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(err(format!(
                "{what} has {} trailing bytes",
                self.remaining()
            )))
        }
    }
}

/// One `(type, body)` handshake message taken off a record's plaintext.
pub struct Handshake<'a> {
    pub kind: u8,
    pub body: &'a [u8],
}

/// The handshake messages in one record's plaintext. Records may carry several,
/// and one message may be split across records, so this is only ever a step.
pub fn take_message<'a>(input: &mut &'a [u8]) -> io::Result<Handshake<'a>> {
    if input.len() < 4 {
        return Err(err("short handshake header"));
    }
    let kind = input[0];
    let len = ((input[1] as usize) << 16) | ((input[2] as usize) << 8) | input[3] as usize;
    let body = input
        .get(4..4 + len)
        .ok_or_else(|| err("short handshake message"))?;
    *input = &input[4 + len..];
    Ok(Handshake { kind, body })
}

/// Split a record's plaintext into whole messages, refusing to leave a partial
/// one: the caller reassembles across records before calling this.
pub fn messages(mut input: &[u8]) -> io::Result<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let message = take_message(&mut input)?;
        out.push((message.kind, message.body.to_vec()));
    }
    Ok(out)
}

/// The protocol out of an ALPN extension body: a 16-bit list length and then
/// the entries. In TLS 1.3 a server's list holds exactly one, the one it chose.
pub fn alpn_protocol(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut list = Reader::new(body).sub16()?;
    Ok(list.vec8()?.to_vec())
}

/// §4.1.3. The cipher suite and the key share are the two fields the client has
/// to act on; the rest is checked for consistency with what it offered.
#[derive(Debug, Clone)]
pub struct ServerHello {
    pub legacy_version: [u8; 2],
    pub random: [u8; 32],
    pub session_id_echo: Vec<u8>,
    pub cipher_suite: u16,
    pub compression: u8,
    pub supported_version: Option<u16>,
    /// group and the server's share for it
    pub key_share: Option<(u16, Vec<u8>)>,
    pub alpn: Option<Vec<u8>>,
}

impl ServerHello {
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        let mut r = Reader::new(body);
        let legacy_version = r.take(2)?.try_into().expect("2 bytes");
        let random = r.take(32)?.try_into().expect("32 bytes");
        let session_id_len = r.u8()? as usize;
        let session_id_echo = r.take(session_id_len)?.to_vec();
        let cipher_suite = r.u16()?;
        let compression = r.u8()?;
        let mut hello = ServerHello {
            legacy_version,
            random,
            session_id_echo,
            cipher_suite,
            compression,
            supported_version: None,
            key_share: None,
            alpn: None,
        };
        // the extensions block is optional in the wire format
        if !r.is_empty() {
            let mut extensions = r.sub16()?;
            while !extensions.is_empty() {
                let id = extensions.u16()?;
                let body = extensions.vec16()?;
                match id {
                    0x002b => {
                        hello.supported_version = Some(u16::from_be_bytes(
                            body.try_into()
                                .map_err(|_| err("short supported_versions"))?,
                        ))
                    }
                    0x0033 => {
                        let mut share = Reader::new(body);
                        let group = share.u16()?;
                        let key = share.vec16()?.to_vec();
                        share.end("key_share")?;
                        hello.key_share = Some((group, key));
                    }
                    0x0010 => hello.alpn = Some(body.to_vec()),
                    // renegotiation_info, pre_shared_key, early_data and the
                    // rest: carried in the transcript, acted on elsewhere
                    _ => {}
                }
            }
            r.end("ServerHello")?;
        }
        Ok(hello)
    }
}

/// §4.3.1. Only ALPN matters to a client, and a server may acknowledge the SNI
/// with an *empty* `server_name` extension (RFC 6066 §3) but must not echo the
/// name -- so the flag is "the server sent a name back", not "the server
/// mentioned the extension".
#[derive(Debug, Clone, Default)]
pub struct EncryptedExtensions {
    pub alpn: Option<Vec<u8>>,
    pub server_name_echo: bool,
}

impl EncryptedExtensions {
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        let mut out = EncryptedExtensions::default();
        let mut r = Reader::new(body);
        let mut extensions = r.sub16()?;
        while !extensions.is_empty() {
            let id = extensions.u16()?;
            let body = extensions.vec16()?;
            match id {
                0x0010 => out.alpn = Some(body.to_vec()),
                0x0000 => out.server_name_echo = !body.is_empty(),
                _ => {}
            }
        }
        r.end("EncryptedExtensions")?;
        Ok(out)
    }
}

/// §4.4.2. The chain as DER, leaf first.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub entries: Vec<Vec<u8>>,
}

impl Certificate {
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        let mut r = Reader::new(body);
        let context = r.vec8()?;
        if !context.is_empty() {
            return Err(err("a server certificate must have no request context"));
        }
        let mut list = Reader::new(r.vec24()?);
        let mut entries = Vec::new();
        while !list.is_empty() {
            let cert = list.vec24()?.to_vec();
            // per-certificate extensions: ignored, but they must be well formed
            let _extensions = list.vec16()?;
            entries.push(cert);
        }
        r.end("Certificate")?;
        Ok(Certificate { entries })
    }
}

/// §4.4.3.
#[derive(Debug, Clone)]
pub struct CertificateVerify {
    pub scheme: u16,
    pub signature: Vec<u8>,
}

impl CertificateVerify {
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        let mut r = Reader::new(body);
        let scheme = r.u16()?;
        let signature = r.vec16()?.to_vec();
        r.end("CertificateVerify")?;
        Ok(CertificateVerify { scheme, signature })
    }
}

/// §4.4.4.
#[derive(Debug, Clone)]
pub struct Finished {
    pub verify_data: Vec<u8>,
}

impl Finished {
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        Ok(Finished {
            verify_data: body.to_vec(),
        })
    }
}

/// §4.4.3: what the server's CertificateVerify signature covers -- 64 spaces,
/// a context string, a zero, then the transcript hash. Nothing else is signed,
/// which is why the transcript has to be hashed up to that exact point.
pub fn certificate_verify_input(transcript_hash: &[u8], server: bool) -> Vec<u8> {
    const SERVER_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
    const CLIENT_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify";
    let context = if server {
        SERVER_CONTEXT
    } else {
        CLIENT_CONTEXT
    };
    let mut out = Vec::with_capacity(64 + context.len() + 1 + transcript_hash.len());
    out.extend_from_slice(&[0x20; 64]);
    out.extend_from_slice(context);
    out.push(0);
    out.extend_from_slice(transcript_hash);
    out
}
