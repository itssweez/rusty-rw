//! VMess key derivation: nested HMAC-SHA256 KDF (sing-vmess `kdf.go`),
//! command keys, UUID parsing with v5 fallback, and small hash helpers.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Mirrors Go's `hMacCreator` chain: each level is HMAC keyed by its value
/// using the parent level as the hash function; the innermost is
/// HMAC-SHA256 keyed with `KDFSaltConstVMessAEADKDF`.
enum KdfHash {
    Sha256,
    Hmac { key: Vec<u8>, parent: Box<KdfHash> },
}

impl KdfHash {
    const BLOCK: usize = 64;

    fn hash(&self, data: &[u8]) -> [u8; 32] {
        match self {
            KdfHash::Sha256 => Sha256::digest(data).into(),
            KdfHash::Hmac { key, parent } => {
                let mut k = key.clone();
                if k.len() > Self::BLOCK {
                    k = parent.hash(&k).to_vec();
                }
                k.resize(Self::BLOCK, 0);
                let mut ipad = [0x36u8; Self::BLOCK];
                let mut opad = [0x5cu8; Self::BLOCK];
                for (i, byte) in k.iter().enumerate() {
                    ipad[i] ^= byte;
                    opad[i] ^= byte;
                }
                let mut inner = ipad.to_vec();
                inner.extend_from_slice(data);
                let inner = parent.hash(&inner);
                let mut outer = opad.to_vec();
                outer.extend_from_slice(&inner);
                parent.hash(&outer)
            }
        }
    }
}

/// sing-vmess `KDF(key, salt, path...)`: chain root + salt + path elements.
pub(crate) fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut level = KdfHash::Hmac {
        key: b"VMess AEAD KDF".to_vec(),
        parent: Box::new(KdfHash::Sha256),
    };
    for elem in path {
        level = KdfHash::Hmac {
            key: elem.to_vec(),
            parent: Box::new(level),
        };
    }
    level.hash(key)
}

pub(crate) fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    full[..16].try_into().expect("kdf output is 32 bytes")
}

/// `Key(user)`: MD5(uuid || "c48619fe-...").
pub(crate) fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hash = Md5::new();
    hash.update(uuid);
    hash.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    hash.finalize().into()
}

/// `GenerateChacha20Poly1305Key`: 32 bytes = MD5(k) || MD5(MD5(k)).
pub(crate) fn chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key16);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

pub(crate) fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// `AlterId(user)`: MD5 chain seeded with user || salt; practically the
/// first round always differs from the original uuid.
pub(crate) fn alter_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hash = Md5::new();
    hash.update(uuid);
    hash.update(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    let mut candidate: [u8; 16] = hash.clone().finalize().into();
    if candidate == *uuid {
        hash.update(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
        candidate = hash.clone().finalize().into();
        while candidate == *uuid {
            hash.update(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
            candidate = hash.clone().finalize().into();
        }
    }
    candidate
}

/// Canonical hyphenated UUIDs parse directly; anything else becomes
/// `uuid.NewV5(uuid.Nil, raw)` (SHA1 of NIL || name with version/variant bits).
pub(crate) fn parse_uuid(raw: &str) -> Result<[u8; 16], std::io::Error> {
    let bytes = raw.as_bytes();
    let canonical = bytes.len() == 36
        && bytes[..8].iter().all(u8::is_ascii_hexdigit)
        && bytes[9..13].iter().all(u8::is_ascii_hexdigit)
        && bytes[14..18].iter().all(u8::is_ascii_hexdigit)
        && bytes[19..23].iter().all(u8::is_ascii_hexdigit)
        && bytes[24..36].iter().all(u8::is_ascii_hexdigit)
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-';
    if canonical {
        let hex: String = raw.chars().filter(|c| *c != '-').collect();
        let mut uuid = [0u8; 16];
        for (i, byte) in uuid.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| std::io::Error::other("invalid uuid"))?;
        }
        return Ok(uuid);
    }
    let mut hash = Sha1::new();
    hash.update([0u8; 16]);
    hash.update(raw.as_bytes());
    let sum = hash.finalize();
    let mut uuid: [u8; 16] = sum[..16].try_into().expect("sha1 output is 20 bytes");
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(uuid)
}
