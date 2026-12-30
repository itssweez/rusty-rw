//! STUN Binding and Xray Realm's UDP hello/ack packets.
use crate::finalmask::{hex_bytes, random};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use subtle::ConstantTimeEq;

const COOKIE: [u8; 4] = 0x2112_a442u32.to_be_bytes();

pub(super) fn binding() -> io::Result<[u8; 20]> {
    let mut request = [0; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE);
    random(&mut request[8..])?;
    Ok(request)
}

// The session checks the source and matches the transaction ID in bytes 8..20.
pub(super) fn mapped(data: &[u8]) -> Option<SocketAddr> {
    let (header, mut attrs) = data.split_first_chunk::<20>()?;
    if header[..2] != [1, 1]
        || header[4..8] != COOKIE
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != attrs.len()
    {
        return None;
    }
    let mut plain = None;
    let mut xor = None;
    while !attrs.is_empty() {
        let (&[a, b, hi, lo], rest) = attrs.split_first_chunk::<4>()?;
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let value = rest.get(..len)?;
        attrs = rest.get(len.next_multiple_of(4)..)?;
        match u16::from_be_bytes([a, b]) {
            0x0001 => plain.get_or_insert(value),
            0x0020 => xor.get_or_insert(value),
            _ => continue,
        };
    }
    // XOR-MAPPED-ADDRESS takes precedence over MAPPED-ADDRESS.
    let (&[_, family, hi, lo], bytes) = xor.or(plain)?.split_first_chunk::<4>()?;
    let mut port = u16::from_be_bytes([hi, lo]);
    let mut addr = [0; 16];
    addr.get_mut(..bytes.len())?.copy_from_slice(bytes);
    if xor.is_some() {
        port ^= u16::from_be_bytes([COOKIE[0], COOKIE[1]]);
        for (byte, mask) in addr.iter_mut().zip(&header[4..]) {
            *byte ^= mask;
        }
    }
    let ip = match (family, bytes.len()) {
        (1, 4) => IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3])),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(addr)).to_canonical(),
        _ => return None,
    };
    (port != 0).then_some(SocketAddr::new(ip, port))
}

const MAGIC: &[u8; 8] = b"HYRLMv1\0";
const MIN_LEN: usize = 8 + 8 + 1 + 16; // salt, magic, type, nonce
const MAX_PADDING: usize = 1024;

#[derive(Clone)]
pub(super) struct Punch {
    pub(super) nonce: String,
    pub(super) obfs: String,
    nonce_bytes: [u8; 16],
    key: [u8; 32],
}

impl Punch {
    pub(super) fn new() -> io::Result<Self> {
        fn generate<const N: usize>() -> io::Result<(String, [u8; N])> {
            let mut bytes = [0; N];
            random(&mut bytes)?;
            let mut text = String::with_capacity(2 * N);
            for byte in bytes {
                write!(text, "{byte:02x}").unwrap();
            }
            Ok((text, bytes))
        }
        let (nonce, nonce_bytes) = generate()?;
        let (obfs, key) = generate()?;
        Ok(Self {
            nonce,
            obfs,
            nonce_bytes,
            key,
        })
    }

    pub(super) fn parse(nonce: String, obfs: String) -> io::Result<Self> {
        fn decode<const N: usize>(text: &str) -> io::Result<[u8; N]> {
            let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Realm metadata");
            if text.len() != 2 * N {
                return Err(invalid());
            }
            hex_bytes(text, "realm")
                .map_err(|_| invalid())?
                .try_into()
                .map_err(|_| invalid())
        }
        Ok(Self {
            nonce_bytes: decode(&nonce)?,
            key: decode(&obfs)?,
            nonce,
            obfs,
        })
    }

    fn apply_mask(&self, salt: &[u8], data: &mut [u8]) {
        let mask = Sha256::new()
            .chain_update(self.key)
            .chain_update(salt)
            .finalize();
        for (byte, mask) in data.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= mask;
        }
    }

    pub(super) fn encode(&self, ack: bool) -> io::Result<Vec<u8>> {
        // Uniform over all 1025 padding lengths, including zero.
        let padding = loop {
            let mut sample = [0; 2];
            random(&mut sample)?;
            let n = usize::from(u16::from_be_bytes(sample));
            if n < 65536 / (MAX_PADDING + 1) * (MAX_PADDING + 1) {
                break n % (MAX_PADDING + 1);
            }
        };
        let mut packet = vec![0; MIN_LEN + padding];
        let (salt, body) = packet.split_at_mut(8);
        random(salt)?;
        body[..8].copy_from_slice(MAGIC);
        body[8] = if ack { 2 } else { 1 };
        body[9..25].copy_from_slice(&self.nonce_bytes);
        random(&mut body[25..])?;
        self.apply_mask(salt, body);
        Ok(packet)
    }

    pub(super) fn decode(&self, data: &[u8]) -> Option<bool> {
        if !(MIN_LEN..=MIN_LEN + MAX_PADDING).contains(&data.len()) {
            return None;
        }
        // Padding carries no fields. Leave the caller's datagram intact on a miss.
        let mut header: [u8; 25] = data[8..MIN_LEN].try_into().ok()?;
        self.apply_mask(&data[..8], &mut header);
        if &header[..8] != MAGIC || !bool::from(header[9..].ct_eq(&self.nonce_bytes)) {
            return None;
        }
        match header[8] {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }
}
