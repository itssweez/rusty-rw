//! Parser for the VLESS `encryption` spec string (SPEC 032):
//! `mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>…].<key>…`
//! — ported from sing-box-lx `protocol/vless/lx_encryption.go` +
//! `encryption/common.go` (`ParsePadding`). Shared by the check pass and the
//! runtime so a malformed spec fails identically at both.

/// Wire appearance: AEAD headers shaped like TLSv1.3 (`native`), XOR-ed by the
/// public keys (`xorpub`), or fully random (`random`).
pub const XOR_MODE_NATIVE: u32 = 0;
pub const XOR_MODE_XOR_PUB: u32 = 1;
pub const XOR_MODE_RANDOM: u32 = 2;

/// The only handshake method that exists today.
pub const ENCRYPTION_PREFIX: &str = "mlkem768x25519plus";

pub const KEY_LEN_X25519: usize = 32;
pub const KEY_LEN_MLKEM768: usize = 1184;

/// Keys are base64 of 32 or 1184 bytes, so they are always longer than a
/// padding block like `100-111-1111`.
const PADDING_SEGMENT_MAX_LEN: usize = 20;

#[derive(Debug, Clone)]
pub struct ClientEncryptionSpec {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding: String,
}

/// `0rtt` enables ticket reuse (seconds > 0); `1rtt` is always a full
/// handshake.
pub fn parse_client_encryption(raw: &str) -> Result<ClientEncryptionSpec, String> {
    let (xor_mode, mode, padding, keys) = parse_spec(raw, KEY_LEN_MLKEM768)?;
    let seconds = match mode {
        "0rtt" => 1,
        "1rtt" => 0,
        _ => return Err("expected 0rtt or 1rtt".into()),
    };
    Ok(ClientEncryptionSpec {
        keys,
        xor_mode,
        seconds,
        padding,
    })
}

/// Xray's decryption string has a ticket lifetime in seconds and uses
/// private keys (X25519 scalar or ML-KEM-768 seed). Never log this spec.
pub struct ServerEncryptionSpec {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds_from: u16,
    pub seconds_to: Option<u16>,
    pub padding: String,
}

pub fn parse_server_decryption(raw: &str) -> Result<ServerEncryptionSpec, String> {
    let (xor_mode, mode, padding, keys) = parse_spec(raw, 64)?;
    let seconds = mode.strip_suffix('s').unwrap_or(mode);
    let mut range = seconds.split('-');
    let parse = |s: &str| {
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err("invalid ticket lifetime");
        }
        s.parse::<u16>().map_err(|_| "invalid ticket lifetime")
    };
    let seconds_from = parse(range.next().unwrap_or_default())?;
    let seconds_to = range.next().map(parse).transpose()?;
    if range.next().is_some() || seconds_to.is_some_and(|to| to < seconds_from) {
        return Err("invalid ticket lifetime range".into());
    }
    parse_padding(&padding)?;
    Ok(ServerEncryptionSpec {
        keys,
        xor_mode,
        seconds_from,
        seconds_to,
        padding,
    })
}

type EncryptionParts<'a> = (u32, &'a str, String, Vec<Vec<u8>>);

fn parse_spec(raw: &str, kem_len: usize) -> Result<EncryptionParts<'_>, String> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() < 4 || parts[0] != ENCRYPTION_PREFIX {
        return Err("invalid VLESS encryption method or missing parameters".into());
    }
    let xor_mode = match parts[1] {
        "native" => XOR_MODE_NATIVE,
        "xorpub" => XOR_MODE_XOR_PUB,
        "random" => XOR_MODE_RANDOM,
        _ => return Err("expected native, xorpub or random".into()),
    };
    // Remaining segments are padding blocks first, then keys. Once a key is
    // seen the padding phase is over — that is how the reference tells the
    // two apart, since both are dot-separated and otherwise unlabelled.
    let mut padding_parts: Vec<&str> = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut padding_phase = true;
    for segment in &parts[3..] {
        let segment = *segment;
        if segment.is_empty() {
            return Err("empty segment in encryption string".to_string());
        }
        if padding_phase && segment.len() < PADDING_SEGMENT_MAX_LEN {
            padding_parts.push(segment);
            continue;
        }
        let data = base64_url_decode(segment)
            .ok_or_else(|| "invalid base64url encryption key".to_string())?;
        if data.len() != KEY_LEN_X25519 && data.len() != kem_len {
            return Err(format!(
                "invalid encryption key length: {} (expected {KEY_LEN_X25519} or {kem_len})",
                data.len()
            ));
        }
        keys.push(data);
        padding_phase = false;
    }
    if keys.is_empty() {
        return Err("no encryption keys in encryption string".to_string());
    }
    Ok((xor_mode, parts[2], padding_parts.join("."), keys))
}

/// base64 URL-safe without padding (`base64.RawURLEncoding`).
pub fn base64_url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// `probability-from-to` triples (reference `ParsePadding`): odd-indexed
/// blocks are gaps, even are lengths; the first block has floor rules.
pub fn parse_padding(padding: &str) -> Result<Vec<[i64; 3]>, String> {
    if padding.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<[i64; 3]> = Vec::new();
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() != 3 || x.iter().any(|v| !v.bytes().all(|c| c.is_ascii_digit())) {
            return Err("invalid padding length/gap parameter".to_string());
        }
        let mut y = [0i64; 3];
        for (slot, raw) in y.iter_mut().zip(&x) {
            *slot = raw
                .parse()
                .map_err(|_| "invalid padding length/gap parameter".to_string())?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        if i % 2 == 0 {
            max_len += y[1].max(y[2]);
        }
        out.push(y);
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".to_string());
    }
    Ok(out)
}
