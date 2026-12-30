//! Shadowsocks 2022 UDP client.

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInPlace, KeyInit},
};
use std::io;
use std::sync::Arc;
use std::time::Instant;

use super::crypto::{AEAD_TAG, Method, random_bytes};
use super::stream::Identity;
use crate::fastgcm::Gcm;
use crate::inbound::shadowsocks::{
    TIMESTAMP_WINDOW_SECS, now_secs,
    udp2022::{HeaderKey, MIN_LIFETIME, SessionId, Window, session_key},
};

const NONCE: usize = 24;

enum Cipher {
    Aes {
        method: Method,
        key: Arc<Vec<u8>>,
        header: HeaderKey,
        identity: Option<Arc<Identity>>,
        body: Gcm,
    },
    ChaCha(XChaCha20Poly1305),
}

struct Server {
    id: SessionId,
    body: Option<Gcm>,
    window: Window,
    last: Instant,
}

pub(super) struct Client {
    id: SessionId,
    number: u64,
    cipher: Cipher,
    // Keep both replay windows when a server restarts with packets in flight.
    servers: [Option<Server>; 2],
}

impl Client {
    pub(super) fn new(
        method: Method,
        master_key: Arc<Vec<u8>>,
        identity: Option<Arc<Identity>>,
    ) -> io::Result<Self> {
        if !method.is_2022() || master_key.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SS2022 method or key",
            ));
        }
        let mut id = [0; 8];
        random_bytes(&mut id)?;
        let cipher = if method == Method::Blake3ChaCha20Poly1305 {
            Cipher::ChaCha(XChaCha20Poly1305::new(master_key.as_slice().into()))
        } else {
            Cipher::Aes {
                method,
                header: HeaderKey::new(&master_key),
                identity,
                body: session_key(method, &master_key, &id),
                key: master_key,
            }
        };
        Ok(Self {
            id,
            number: 0,
            cipher,
            servers: [None, None],
        })
    }

    pub(super) fn seal(
        &mut self,
        out: &mut Vec<u8>,
        address: &[u8],
        payload: &[u8],
    ) -> io::Result<()> {
        let number = self.number;
        self.number = number
            .checked_add(1)
            .ok_or_else(|| io::Error::other("packet counter exhausted"))?;
        let padding = if address.ends_with(&53u16.to_be_bytes()) && payload.len() < 900 {
            let mut random = [0; 2];
            random_bytes(&mut random)?;
            1 + u16::from_be_bytes(random) % (900 - payload.len() as u16)
        } else {
            0
        };
        out.clear();
        out.reserve(
            NONCE + 16 + 11 + usize::from(padding) + address.len() + payload.len() + AEAD_TAG,
        );
        if matches!(self.cipher, Cipher::ChaCha(_)) {
            out.resize(NONCE, 0);
            random_bytes(out)?;
        }
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&number.to_be_bytes());
        if let Cipher::Aes {
            identity: Some(identity),
            ..
        } = &self.cipher
        {
            out.extend_from_slice(&identity.id);
        }
        out.push(0);
        out.extend_from_slice(&now_secs().to_be_bytes());
        out.extend_from_slice(&padding.to_be_bytes());
        out.resize(out.len() + usize::from(padding), 0);
        out.extend_from_slice(address);
        out.extend_from_slice(payload);
        match &self.cipher {
            Cipher::Aes {
                header,
                identity,
                body,
                ..
            } => match identity {
                Some(identity) => identity.udp.seal(body, out, true),
                None => header.seal(body, out, false),
            },
            Cipher::ChaCha(key) => {
                let (nonce, data) = out.split_at_mut(NONCE);
                let tag = key
                    .encrypt_in_place_detached((&*nonce).into(), &[], data)
                    .map_err(|_| io::Error::other("SS2022 UDP seal failed"))?;
                out.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    pub(super) fn open<'a>(&mut self, packet: &'a mut [u8]) -> io::Result<&'a [u8]> {
        self.response(packet)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn response<'a>(&mut self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        let (data, tag) = packet.split_last_chunk_mut::<AEAD_TAG>()?;
        let (header, body) = match &self.cipher {
            Cipher::Aes { header, .. } => {
                let (encrypted, body) = data.split_first_chunk_mut::<16>()?;
                (header.decrypt(*encrypted), body)
            }
            Cipher::ChaCha(key) => {
                let (nonce, data) = data.split_first_chunk_mut::<NONCE>()?;
                key.decrypt_in_place_detached((&*nonce).into(), &[], data, (&*tag).into())
                    .ok()?;
                let (header, body) = data.split_first_chunk_mut::<16>()?;
                (*header, body)
            }
        };
        let id: SessionId = header[..8].try_into().unwrap();
        let number = u64::from_be_bytes(header[8..].try_into().unwrap());
        if id == self.id || body.len() < 19 {
            return None;
        }
        let mut pending = None;
        let server = match self.servers.iter_mut().flatten().find(|s| s.id == id) {
            Some(server) => server,
            None => pending.insert(Server {
                id,
                body: match &self.cipher {
                    Cipher::Aes { method, key, .. } => Some(session_key(*method, key, &id)),
                    Cipher::ChaCha(_) => None,
                },
                window: Window::default(),
                last: Instant::now(),
            }),
        };
        if let Some(key) = &server.body
            && !key.open(header[4..].try_into().unwrap(), &[], body, tag)
        {
            return None;
        }
        let timestamp = i64::from_be_bytes(body[1..9].try_into().unwrap());
        if body[0] != 1
            || body[9..17] != self.id
            || now_secs().abs_diff(timestamp) > TIMESTAMP_WINDOW_SECS
        {
            return None;
        }
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let data = body.get(19 + padding..)?;
        if data.is_empty() || !server.window.accept(number) {
            return None;
        }
        server.last = Instant::now();
        if let Some(new) = pending {
            if self.servers[1]
                .as_ref()
                .is_some_and(|s| s.last.elapsed() < MIN_LIFETIME)
            {
                return None;
            }
            self.servers[1] = self.servers[0].replace(new);
        }
        Some(data)
    }
}
