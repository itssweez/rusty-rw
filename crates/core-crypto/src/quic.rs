//! RFC 9001 §5.4 QUIC header protection implementation.
//!
//! Header protection derives a 5-byte mask from a 16-byte sample of packet
//! ciphertext, then XORs specific bits of the first byte and the packet-number
//! bytes.  The operation is identical for encryption and decryption (XOR is
//! self-inverse); only the order of reading the packet-number length differs.
#![allow(clippy::duplicate_mod)]

#[cfg(feature = "alloc")]
use alloc::boxed::Box;

use aead::AeadInPlace;
use chacha20poly1305::KeyInit;
use rustls::crypto::cipher::{self, AeadKey, Iv};
use rustls::{Error, quic};

// ── AES re-exports via aes-gcm ────────────────────────────────────────────────
use aes_gcm::aes::{
    Aes128, Aes256,
    cipher::{BlockEncrypt, generic_array::GenericArray},
};

// ── ChaCha20 stream cipher ────────────────────────────────────────────────────
use chacha20::{
    ChaCha20 as ChaCha20Core,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};

/// Size of the header-protection sample in bytes (RFC 9001 §5.4.2).
const SAMPLE_LEN: usize = 16;

/// Maximum packet-number length in bytes (RFC 9000 §17.1).
const MAX_PN_LEN: usize = 4;

/// Number of mask bytes produced (RFC 9001 §5.4.1: 1 first-byte + 4 PN bytes).
const MASK_LEN: usize = 5;

// ── Cipher-suite discriminant ─────────────────────────────────────────────────

/// Which cipher to use for header protection.
///
/// RFC 9001 §5.4.3: AES-based header protection uses AES-ECB (one block).
/// RFC 9001 §5.4.4: ChaCha20-based header protection uses ChaCha20 keystream.
#[derive(Clone, Copy, Debug)]
pub enum HeaderCipher {
    /// AES-128-ECB; key is 16 bytes.
    Aes128,
    /// AES-256-ECB; key is 32 bytes.
    Aes256,
    /// ChaCha20; key is 32 bytes.
    ChaCha20,
}

// ── HeaderProtectionKey ───────────────────────────────────────────────────────

/// QUIC header-protection key (RFC 9001 §5.4).
pub struct HeaderProtectionKey {
    key: AeadKey,
    cipher: HeaderCipher,
    /// The AES key schedule, expanded once. `derive_mask` runs per packet, and the
    /// key does not change under it.
    aes: Option<HeaderAes>,
}

/// An AES key for the one block header protection encrypts.
enum HeaderAes {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl HeaderProtectionKey {
    /// Construct a new header-protection key with the specified cipher variant.
    pub fn new(key: AeadKey, cipher: HeaderCipher) -> Self {
        let aes = match cipher {
            HeaderCipher::Aes128 => {
                let kb = key.as_ref();
                kb.get(..16)
                    .map(|k| HeaderAes::Aes128(Box::new(Aes128::new(GenericArray::from_slice(k)))))
            }
            HeaderCipher::Aes256 => {
                let kb = key.as_ref();
                kb.get(..32)
                    .map(|k| HeaderAes::Aes256(Box::new(Aes256::new(GenericArray::from_slice(k)))))
            }
            _ => None,
        };
        Self { key, cipher, aes }
    }

    /// Derive the 5-byte mask from `sample` using the configured cipher.
    ///
    /// Returns `Err` if `sample` is not exactly `SAMPLE_LEN` bytes long.
    fn derive_mask(&self, sample: &[u8]) -> Result<[u8; MASK_LEN], Error> {
        if sample.len() != SAMPLE_LEN {
            return Err(Error::General(
                "QUIC header protection: sample must be 16 bytes".into(),
            ));
        }

        match self.cipher {
            HeaderCipher::Aes128 => {
                // RFC 9001 §5.4.3 — AES-128-ECB
                let key_bytes = self.key.as_ref();
                if key_bytes.len() < 16 {
                    return Err(Error::General(
                        "QUIC header protection: AES-128 key must be 16 bytes".into(),
                    ));
                }
                let Some(HeaderAes::Aes128(cipher)) = &self.aes else {
                    return Err(Error::General(
                        "QUIC header protection: AES-128 key must be 16 bytes".into(),
                    ));
                };
                let mut block: GenericArray<u8, _> = GenericArray::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                let mask: [u8; MASK_LEN] = block[..MASK_LEN]
                    .try_into()
                    .map_err(|_| Error::General("invariant: AES block >= 5 bytes".into()))?;
                Ok(mask)
            }

            HeaderCipher::Aes256 => {
                // RFC 9001 §5.4.3 — AES-256-ECB
                let Some(HeaderAes::Aes256(cipher)) = &self.aes else {
                    return Err(Error::General(
                        "QUIC header protection: AES-256 key must be 32 bytes".into(),
                    ));
                };
                let mut block: GenericArray<u8, _> = GenericArray::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                let mask: [u8; MASK_LEN] = block[..MASK_LEN]
                    .try_into()
                    .map_err(|_| Error::General("invariant: AES block >= 5 bytes".into()))?;
                Ok(mask)
            }

            HeaderCipher::ChaCha20 => {
                // RFC 9001 §5.4.4 — ChaCha20 header protection
                // counter = sample[0..4] as little-endian u32
                // nonce   = sample[4..16]
                let counter_bytes: [u8; 4] = sample[0..4]
                    .try_into()
                    .map_err(|_| Error::General("invariant: sample >= 4 bytes".into()))?;
                let counter = u32::from_le_bytes(counter_bytes);

                let nonce_bytes: &[u8; 12] = sample[4..16]
                    .try_into()
                    .map_err(|_| Error::General("invariant: sample[4..16] is 12 bytes".into()))?;

                let key_bytes = self.key.as_ref();
                if key_bytes.len() < 32 {
                    return Err(Error::General(
                        "QUIC header protection: ChaCha20 key must be 32 bytes".into(),
                    ));
                }

                let key_array: &[u8; 32] = key_bytes[..32]
                    .try_into()
                    .map_err(|_| Error::General("invariant: key >= 32 bytes".into()))?;

                let mut stream = ChaCha20Core::new(key_array.into(), nonce_bytes.into());

                // `seek` takes a byte offset; each block is 64 bytes.
                // The counter in RFC 9001 §5.4.4 is a block counter.
                let byte_offset: u64 = u64::from(counter).checked_mul(64).ok_or_else(|| {
                    Error::General("QUIC header protection: counter overflow".into())
                })?;
                stream
                    .try_seek(byte_offset)
                    .map_err(|_| Error::General("QUIC header protection: seek failed".into()))?;

                let mut mask = [0u8; MASK_LEN];
                stream.apply_keystream(&mut mask);
                Ok(mask)
            }
        }
    }

    /// Apply (or remove) header protection in-place using the given mask.
    ///
    /// `masked` controls whether we read the packet-number length *before* or
    /// *after* unmasking the first byte:
    ///   - `false` (encrypt): read from original `first` (before modification).
    ///   - `true`  (decrypt): read from `first ^ mask_byte` (after unmasking).
    ///
    /// Both operations are otherwise identical XOR applications.
    fn xor_in_place(
        mask: &[u8; MASK_LEN],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        if packet_number.len() > MAX_PN_LEN {
            return Err(Error::General(
                "QUIC header protection: packet number too long".into(),
            ));
        }

        // RFC 9001 §5.4.1 — Header Protection Application
        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            0x0f_u8 // long header: 4 bits masked
        } else {
            0x1f_u8 // short header: 5 bits masked
        };

        let (first_mask, pn_mask) = mask.split_first().expect("invariant: MASK_LEN >= 1");

        // When decrypting (unmasking), read PN length from the already-unmasked byte.
        let first_plain = if masked {
            *first ^ (first_mask & bits)
        } else {
            *first
        };
        let pn_len = (first_plain & 0x03) as usize + 1;

        // Infallible from this point — first and packet_number are now mutated.
        *first ^= first_mask & bits;
        for (dst, m) in packet_number.iter_mut().zip(pn_mask.iter()).take(pn_len) {
            *dst ^= m;
        }

        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    /// Encrypt (protect) the QUIC packet header in-place.
    ///
    /// Reads the packet-number length from `first` *before* masking,
    /// then XORs `first` and `packet_number` with the derived mask.
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.derive_mask(sample)?;
        Self::xor_in_place(&mask, first, packet_number, false)
    }

    /// Decrypt (remove protection from) the QUIC packet header in-place.
    ///
    /// Reads the packet-number length from `first` *after* unmasking,
    /// then XORs `first` and `packet_number` with the derived mask.
    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.derive_mask(sample)?;
        Self::xor_in_place(&mask, first, packet_number, true)
    }

    /// Expected sample length for the key's algorithm (always 16 bytes).
    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

// ── PacketKey ─────────────────────────────────────────────────────────────────

/// Which AEAD protects QUIC packet payloads.
///
/// Initial packets always use AES-128-GCM (RFC 9001 §5.2); handshake and 1-RTT
/// packets use the negotiated suite's AEAD, so the packet key must dispatch on
/// the suite rather than assume ChaCha20-Poly1305.
#[derive(Clone, Copy, Debug)]
pub enum PacketCipher {
    /// AES-128-GCM; key is 16 bytes.
    Aes128Gcm,
    /// AES-256-GCM; key is 32 bytes.
    Aes256Gcm,
    /// ChaCha20-Poly1305; key is 32 bytes.
    ChaCha20Poly1305,
}

/// QUIC packet key (RFC 9001 §5.3).
pub struct PacketKey {
    /// Computes unique nonces for each packet.
    iv: Iv,
    /// The cipher with its key schedule already expanded.
    ///
    /// quinn calls `encrypt_in_place`/`decrypt_in_place` once per packet, and at a
    /// few Gbit/s over loopback that is a quarter of a million packets a second.
    /// Building the AEAD here instead meant an AES key schedule *and* a fresh
    /// `polyval` `mulx` power ladder on every one of them, while the same key lives
    /// for the whole connection. This is the only AEAD in the tree that was not
    /// already holding its expanded key: shadowsocks, vmess and the TLS record
    /// layer all use [`crate::fastgcm::Gcm`], which does.
    ready: Ready,
}

/// The payload cipher, ready to use.
enum Ready {
    Aes128(crate::fastgcm::Gcm),
    Aes256(crate::fastgcm::Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
}

impl PacketKey {
    /// Construct a new packet key from the given AEAD key and IV.
    ///
    /// `AeadKey` only has a public 32-byte constructor, while rustls hands
    /// AES-128 keys with `used == 16`. Normalize to the cipher's key length
    /// here so `as_ref` padding never reaches `new_from_slice`.
    pub fn new(cipher: PacketCipher, key: AeadKey, iv: Iv) -> Self {
        let want = match cipher {
            PacketCipher::Aes128Gcm => 16,
            PacketCipher::Aes256Gcm | PacketCipher::ChaCha20Poly1305 => 32,
        };
        let kb = key.as_ref();
        let n = kb.len().min(want);
        let mut buf = [0u8; 32];
        buf[..n].copy_from_slice(&kb[..n]);
        let ready = match cipher {
            PacketCipher::Aes128Gcm => Ready::Aes128(crate::fastgcm::Gcm::new(&buf[..n])),
            PacketCipher::Aes256Gcm => Ready::Aes256(crate::fastgcm::Gcm::new(&buf[..n])),
            PacketCipher::ChaCha20Poly1305 => Ready::ChaCha(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&buf[..n])
                    .expect("chacha key length"),
            ),
        };
        Self { iv, ready }
    }
}

/// Build the per-packet nonce (RFC 9001 §5.3): `iv XOR packet_number`.
fn nonce(iv: &Iv, packet_number: u64) -> [u8; 12] {
    cipher::Nonce::new(iv, packet_number).0
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let nonce = nonce(&self.iv, packet_number);
        let tag = match &self.ready {
            Ready::Aes128(cipher) | Ready::Aes256(cipher) => cipher.seal(&nonce, aad, payload),
            Ready::ChaCha(cipher) => cipher
                .encrypt_in_place_detached((&nonce).into(), aad, payload)
                .map_err(|_| Error::EncryptError)?
                .into(),
        };
        Ok(quic::Tag::from(tag.as_ref()))
    }

    /// Decrypt a QUIC packet.
    ///
    /// Takes the packet `header`, used as additional authenticated data, and the
    /// `payload`, which includes the authentication tag. On success the
    /// plaintext is found in `payload`, up to the returned length.
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let nonce = nonce(&self.iv, packet_number);
        let plain_len = payload
            .len()
            .checked_sub(self.tag_len())
            .ok_or(Error::DecryptError)?;
        let (ciphertext, tag_bytes) = payload.split_at_mut(plain_len);
        let tag: [u8; 16] = tag_bytes.try_into().map_err(|_| Error::DecryptError)?;

        let ok = match &self.ready {
            Ready::Aes128(cipher) | Ready::Aes256(cipher) => {
                cipher.open(&nonce, aad, ciphertext, &tag)
            }
            Ready::ChaCha(cipher) => cipher
                .decrypt_in_place_detached((&nonce).into(), aad, ciphertext, (&tag).into())
                .is_ok(),
        };
        if !ok {
            return Err(Error::DecryptError);
        }
        Ok(&payload[..plain_len])
    }

    /// Tag length for the underlying AEAD algorithm (all supported AEADs use 16).
    #[inline]
    fn tag_len(&self) -> usize {
        16
    }

    fn integrity_limit(&self) -> u64 {
        1 << 36
    }

    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
}

// ── KeyBuilder ────────────────────────────────────────────────────────────────

/// QUIC algorithm builder that produces [`PacketKey`] and [`HeaderProtectionKey`].
///
/// Holds no back-reference to the owning suite, so it can be named from a suite
/// `static` without a reference cycle.
pub struct KeyBuilder {
    /// Which AEAD protects packet payloads.
    packet: PacketCipher,
    /// Which cipher protects packet headers.
    header: HeaderCipher,
    /// AEAD key length in bytes for this algorithm.
    key_len: usize,
}

impl KeyBuilder {
    /// Builder for AES-128-GCM (`TLS13_AES_128_GCM_SHA256`).
    pub const AES_128: Self = Self {
        packet: PacketCipher::Aes128Gcm,
        header: HeaderCipher::Aes128,
        key_len: 16,
    };

    /// Builder for AES-256-GCM (`TLS13_AES_256_GCM_SHA384`).
    pub const AES_256: Self = Self {
        packet: PacketCipher::Aes256Gcm,
        header: HeaderCipher::Aes256,
        key_len: 32,
    };

    /// Builder for ChaCha20-Poly1305 (`TLS13_CHACHA20_POLY1305_SHA256`).
    pub const CHACHA20: Self = Self {
        packet: PacketCipher::ChaCha20Poly1305,
        header: HeaderCipher::ChaCha20,
        key_len: 32,
    };
}

impl rustls::quic::Algorithm for KeyBuilder {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey::new(self.packet, key, iv))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey::new(key, self.header))
    }

    fn aead_key_len(&self) -> usize {
        self.key_len
    }
}
