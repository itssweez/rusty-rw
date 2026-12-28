//! Authenticated Tailscale discovery, using the existing NaCl box primitive.
//! Wire format: tailscale.com/disco (BSD-3-Clause), not a linked runtime.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use x25519_dalek::{PublicKey, StaticSecret};

pub const MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";
const HEADER: usize = 6 + 32 + 24;

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    Ping {
        id: [u8; 12],
        node: Option<[u8; 32]>,
    },
    Pong {
        id: [u8; 12],
        source: SocketAddr,
    },
    CallMeMaybe(Vec<SocketAddr>),
}

pub fn fresh_key() -> io::Result<StaticSecret> {
    let mut key = [0; 32];
    getrandom::fill(&mut key)
        .map_err(|_| io::Error::other("tailscale: discovery entropy unavailable"))?;
    Ok(StaticSecret::from(key))
}

pub fn sender(packet: &[u8]) -> Option<[u8; 32]> {
    if packet.len() < HEADER + 16 || !packet.starts_with(MAGIC) {
        return None;
    }
    packet[6..38].try_into().ok()
}

fn address(bytes: &[u8]) -> Option<SocketAddr> {
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(..16)?).ok()?);
    let ip = ip
        .to_ipv4_mapped()
        .map(IpAddr::V4)
        .unwrap_or(IpAddr::V6(ip));
    let port = u16::from_be_bytes(bytes.get(16..18)?.try_into().ok()?);
    Some(SocketAddr::new(ip, port))
}

fn append_address(bytes: &mut Vec<u8>, address: SocketAddr) {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    bytes.extend_from_slice(&ip.octets());
    bytes.extend_from_slice(&address.port().to_be_bytes());
}

fn payload(message: &Message) -> Vec<u8> {
    let mut bytes = match message {
        Message::Ping { .. } => vec![1, 0],
        Message::Pong { .. } => vec![2, 0],
        Message::CallMeMaybe(_) => vec![3, 0],
    };
    match message {
        Message::Ping { id, node } => {
            bytes.extend_from_slice(id);
            if let Some(node) = node {
                bytes.extend_from_slice(node);
            }
        }
        Message::Pong { id, source } => {
            bytes.extend_from_slice(id);
            append_address(&mut bytes, *source);
        }
        Message::CallMeMaybe(endpoints) => {
            for endpoint in endpoints.iter().take(8) {
                append_address(&mut bytes, *endpoint);
            }
        }
    }
    bytes
}

fn parse(bytes: &[u8]) -> Option<Message> {
    if bytes.get(1) != Some(&0) {
        return None;
    }
    let data = bytes.get(2..)?;
    match bytes.first()? {
        1 if data.len() >= 12 => Some(Message::Ping {
            id: data[..12].try_into().ok()?,
            node: data
                .get(12..44)
                .and_then(|node| <[u8; 32]>::try_from(node).ok())
                .filter(|node| *node != [0; 32]),
        }),
        2 if data.len() >= 30 => Some(Message::Pong {
            id: data[..12].try_into().ok()?,
            source: address(&data[12..30])?,
        }),
        3 if data.len().is_multiple_of(18) && data.len() <= 8 * 18 => Some(Message::CallMeMaybe(
            data.as_chunks::<18>()
                .0
                .iter()
                .filter_map(|bytes| address(bytes))
                .collect(),
        )),
        _ => None,
    }
}

fn seal_nonce(
    secret: &StaticSecret,
    recipient: &[u8; 32],
    nonce: &[u8; 24],
    message: &Message,
) -> Option<Vec<u8>> {
    let shared = secret.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return None;
    }
    let key = core_crypto::nacl::box_key(shared.as_bytes());
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(PublicKey::from(secret).as_bytes());
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&core_crypto::nacl::seal(&key, nonce, &payload(message)));
    Some(bytes)
}

pub fn seal(secret: &StaticSecret, recipient: &[u8; 32], message: &Message) -> Option<Vec<u8>> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).ok()?;
    seal_nonce(secret, recipient, &nonce, message)
}

pub fn open(secret: &StaticSecret, packet: &[u8]) -> Option<Message> {
    let sender = sender(packet)?;
    let shared = secret.diffie_hellman(&PublicKey::from(sender));
    if !shared.was_contributory() {
        return None;
    }
    let nonce = packet[38..HEADER].try_into().ok()?;
    let key = core_crypto::nacl::box_key(shared.as_bytes());
    parse(&core_crypto::nacl::open(&key, nonce, &packet[HEADER..])?)
}
