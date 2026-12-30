//! Xray ECHKeySetList, TLS 1.3 ECH and HPKE base mode (RFC 9180).
use super::{bad, push_extension};
use crate::messages::Reader;
use crate::tls13::Hash;
use std::io::Result;
use x25519_dalek::{PublicKey, StaticSecret};

const ECH: u16 = 0xfe0d;
const OUTER: u16 = 0xfd00;

pub struct EchKey {
    id: u8,
    private: StaticSecret,
    public: PublicKey,
    suites: Vec<u16>,
    info: Vec<u8>,
}

impl std::fmt::Debug for EchKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("EchKey").field(&self.id).finish()
    }
}

impl EchKey {
    pub fn parse_list(raw: &[u8]) -> Result<Vec<Self>> {
        let mut keys = Reader::new(raw);
        let mut result = Vec::new();
        while !keys.is_empty() {
            let secret: [u8; 32] = keys
                .vec16()?
                .try_into()
                .map_err(|_| bad("invalid ECH key"))?;
            let private = StaticSecret::from(secret);
            let public = PublicKey::from(&private);
            let config = keys.vec16()?;
            let mut reader = Reader::new(config);
            if reader.u16()? != ECH || reader.u16()? as usize != reader.remaining() {
                return Err(bad("invalid ECH config"));
            }
            let id = reader.u8()?;
            if reader.u16()? != 0x20 || reader.vec16()? != public.as_bytes() {
                return Err(bad("ECH requires a matching X25519 key pair"));
            }
            let mut list = reader.sub16()?;
            let mut suites = Vec::new();
            while !list.is_empty() {
                let (kdf, aead) = (list.u16()?, list.u16()?);
                if kdf == 1 && matches!(aead, 1..=3) {
                    suites.push(aead);
                }
            }
            reader.u8()?; // maximum_name_length
            if suites.is_empty() || reader.vec8()?.is_empty() || !reader.vec16()?.is_empty() {
                return Err(bad("unsupported ECH config"));
            }
            reader.end("ECH config")?;
            result.push(Self {
                id,
                private,
                public,
                suites,
                info: [b"tls ech\0".as_slice(), config].concat(),
            });
        }
        Ok(result)
    }

    fn decrypt(
        &self,
        enc: &[u8; 32],
        suite: u16,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<Vec<u8>> {
        let dh = self.private.diffie_hellman(&PublicKey::from(*enc));
        if !dh.was_contributory() {
            return None;
        }
        let hash = Hash::Sha256;
        let extract = |sid: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| {
            hash.extract(salt, &[b"HPKE-v1", sid, label, ikm].concat())
        };
        let expand = |sid: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: u16| {
            hash.expand(
                prk,
                &[len.to_be_bytes().as_slice(), b"HPKE-v1", sid, label, info].concat(),
                len as usize,
            )
        };
        let kem = b"KEM\0\x20";
        let eae = extract(kem, &[], b"eae_prk", dh.as_bytes());
        let shared = expand(
            kem,
            &eae,
            b"shared_secret",
            &[enc.as_slice(), self.public.as_bytes()].concat(),
            32,
        );
        let sid = [b"HPKE\0\x20\0\x01".as_slice(), &suite.to_be_bytes()].concat();
        let psk = extract(&sid, &[], b"psk_id_hash", &[]);
        let info = extract(&sid, &[], b"info_hash", &self.info);
        let context = [&[0], psk.as_slice(), info.as_slice()].concat();
        let secret = extract(&sid, &shared, b"secret", &[]);
        let key = expand(
            &sid,
            &secret,
            b"key",
            &context,
            if suite == 1 { 16 } else { 32 },
        );
        let nonce = expand(&sid, &secret, b"base_nonce", &context, 12)
            .try_into()
            .ok()?;
        let (body, tag) = ciphertext.split_last_chunk::<16>()?;
        let mut plaintext = body.to_vec();
        let valid = if suite == 3 {
            crate::fastchacha::ChaChaPoly::new(&key).open(&nonce, aad, &mut plaintext, tag)
        } else {
            crate::fastgcm::Gcm::new(&key).open(&nonce, aad, &mut plaintext, tag)
        };
        valid.then_some(plaintext)
    }
}

pub(super) fn open(keys: &[EchKey], raw: &[u8]) -> Result<Option<Vec<u8>>> {
    if keys.is_empty() {
        return Ok(None);
    }
    let body = raw.get(9..).ok_or_else(|| bad("short ECH hello"))?;
    let mut outer = Reader::new(body);
    outer.take(34)?;
    let sid = outer.vec8()?;
    outer.vec16()?;
    outer.vec8()?;
    let list = outer.vec16()?;
    outer.end("ClientHelloOuter")?;
    let mut extensions = Reader::new(list);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut ext = extensions.sub16()?;
        if kind != ECH {
            continue;
        }
        if ext.u8()? != 0 || ext.u16()? != 1 {
            return Ok(None);
        }
        let suite = ext.u16()?;
        let id = ext.u8()?;
        let Ok(enc) = ext.vec16()?.try_into() else {
            return Ok(None);
        };
        let payload = ext.vec16()?;
        ext.end("ECH offer")?;
        let end = body.len() - extensions.remaining();
        let mut aad = body.to_vec();
        aad[end - payload.len()..end].fill(0);
        for key in keys
            .iter()
            .filter(|k| k.id == id && k.suites.contains(&suite))
        {
            if let Some(inner) = key.decrypt(enc, suite, &aad, payload) {
                return decode(&raw[..9], &inner, sid, list).map(Some);
            }
        }
        break;
    }
    Ok(None)
}

// Restore the session ID and compressed outer extensions before hashing ClientHelloInner.
fn decode(header: &[u8], encoded: &[u8], sid: &[u8], list: &[u8]) -> Result<Vec<u8>> {
    let mut inner = Reader::new(encoded);
    let mut raw = header.to_vec();
    raw.extend_from_slice(inner.take(34)?);
    if !inner.vec8()?.is_empty() {
        return Err(bad("nonempty encoded ECH session ID"));
    }
    raw.push(sid.len() as u8);
    raw.extend_from_slice(sid);
    inner.vec16()?;
    inner.vec8()?;
    raw.extend_from_slice(&encoded[35..encoded.len() - inner.remaining()]);
    let mut extensions = inner.sub16()?;
    if inner.rest().iter().any(|b| *b != 0) {
        return Err(bad("invalid ECH padding"));
    }
    let offset = raw.len();
    raw.extend_from_slice(&[0, 0]);
    let mut outer = Reader::new(list);
    let mut marked = false;
    let mut seen = std::collections::HashSet::new();
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        if !seen.insert(kind) {
            return Err(bad("duplicate inner extension"));
        }
        if kind != OUTER {
            if kind == ECH {
                marked = data == [1];
            }
            push_extension(&mut raw, kind, data);
            continue;
        }
        let mut refs = Reader::new(data);
        let mut ids = Reader::new(refs.vec8()?);
        refs.end("outer_extensions")?;
        if ids.is_empty() {
            return Err(bad("empty outer extensions"));
        }
        while !ids.is_empty() {
            let id = ids.u16()?;
            if id == ECH || !seen.insert(id) {
                return Err(bad("invalid outer extension reference"));
            }
            loop {
                let typ = outer.u16()?;
                let ext = outer.vec16()?;
                if id == typ {
                    push_extension(&mut raw, id, ext);
                    break;
                }
            }
        }
    }
    if !marked || raw.len() - 5 > u16::MAX as usize {
        return Err(bad("invalid ECH inner hello"));
    }
    let len = raw.len();
    raw[offset..offset + 2].copy_from_slice(&((len - offset - 2) as u16).to_be_bytes());
    raw[3..5].copy_from_slice(&((len - 5) as u16).to_be_bytes());
    raw[6..9].copy_from_slice(&((len - 9) as u32).to_be_bytes()[1..]);
    Ok(raw)
}
