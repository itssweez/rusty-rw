//! Payload seal/open for the v4 record codec on the `fastgcm` backend.
//!
//! The record writer hands over up to [`BATCH_MAX`] records at a time; each
//! one goes through `core_crypto::fastgcm::Gcm`, which keeps eight counter
//! blocks in flight for the CTR encrypt and folds eight GHASH blocks against
//! the powers of H per reduction — AES-NI and PCLMULQDQ on x86_64, AESE and
//! PMULL on aarch64 (the router path that used to run `aes-gcm`'s serial
//! fallback, since the previous backend was x86_64-only), RustCrypto
//! elsewhere. The batched entry points and the byte-identical-to-`aes-gcm`
//! contract stay as they were, so `record.rs` does not notice.

use core_crypto::fastgcm::Gcm;
use std::io;

use super::crypto::{AEAD_TAG_LEN, NONCE_LEN};

/// Records handed to the sealer in one group.
pub(crate) const BATCH_MAX: usize = 4;

/// Seals the payload regions `out[r.0..r.1]` in place under `nonces`,
/// writing each record's tag. `count` entries are live; regions must not
/// overlap. The output is byte-identical to sealing each region with
/// `Aes128Gcm` on its own.
pub(crate) struct BatchSealer {
    gcm: Gcm,
}

impl BatchSealer {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self { gcm: Gcm::new(key) }
    }

    pub(crate) fn seal(
        &self,
        out: &mut [u8],
        ranges: &[(usize, usize); BATCH_MAX],
        count: usize,
        nonces: &[[u8; NONCE_LEN]; BATCH_MAX],
        tags: &mut [[u8; AEAD_TAG_LEN]; BATCH_MAX],
    ) {
        for i in 0..count {
            let (start, end) = ranges[i];
            tags[i] = self.gcm.seal(&nonces[i], &[], &mut out[start..end]);
        }
    }
}

/// The decrypting twin of [`BatchSealer`]: tag verified in constant time,
/// ciphertext decrypted only after the check so GHASH always sees the wire
/// bytes.
pub(crate) struct FastOpener {
    gcm: Gcm,
}

impl FastOpener {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self { gcm: Gcm::new(key) }
    }

    /// Open `region` (ciphertext immediately followed by its 16 byte tag)
    /// in place. The signature and failure mode mirror `crypto::open_region`
    /// so the reader swaps one call.
    pub(crate) fn open(&self, nonce: &[u8; NONCE_LEN], region: &mut [u8]) -> io::Result<()> {
        if region.len() < AEAD_TAG_LEN {
            return Err(io::Error::other("snell: open record"));
        }
        let ct_len = region.len() - AEAD_TAG_LEN;
        let mut expected = [0u8; AEAD_TAG_LEN];
        expected.copy_from_slice(&region[ct_len..]);
        if !self.gcm.open(nonce, &[], &mut region[..ct_len], &expected) {
            return Err(io::Error::other("snell: open record"));
        }
        Ok(())
    }
}
