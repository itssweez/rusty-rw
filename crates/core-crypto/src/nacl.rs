//! NaCl's XSalsa20-Poly1305 secretbox wire primitive, required by DERP.
//! Reuses the workspace's Poly1305 and constant-time comparison; no new crate.
//! The caller supplies the X25519/HSalsa20 precomputed box key.

use alloc::vec::Vec;
use p256::elliptic_curve::subtle::ConstantTimeEq;
use poly1305::{Poly1305, universal_hash::KeyInit};

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("Salsa20 word has four bytes"))
}

fn state(key: &[u8; 32], input: &[u8; 16]) -> [u32; 16] {
    let sigma = b"expand 32-byte k";
    [
        word(&sigma[..4]),
        word(&key[..4]),
        word(&key[4..8]),
        word(&key[8..12]),
        word(&key[12..16]),
        word(&sigma[4..8]),
        word(&input[..4]),
        word(&input[4..8]),
        word(&input[8..12]),
        word(&input[12..]),
        word(&sigma[8..12]),
        word(&key[16..20]),
        word(&key[20..24]),
        word(&key[24..28]),
        word(&key[28..]),
        word(&sigma[12..]),
    ]
}

fn rounds(mut x: [u32; 16]) -> [u32; 16] {
    for _ in 0..10 {
        for [a, b, c, d] in [
            [0, 4, 8, 12],
            [5, 9, 13, 1],
            [10, 14, 2, 6],
            [15, 3, 7, 11],
            [0, 1, 2, 3],
            [5, 6, 7, 4],
            [10, 11, 8, 9],
            [15, 12, 13, 14],
        ] {
            x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
            x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
            x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
            x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
        }
    }
    x
}

/// NaCl crypto_box_beforenm: HSalsa20(shared X25519 secret, zero input).
pub fn box_key(shared: &[u8; 32]) -> [u8; 32] {
    hsalsa20(shared, &[0; 16])
}

fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let x = rounds(state(key, input));
    let mut out = [0; 32];
    for (offset, index) in [0, 5, 10, 15, 6, 7, 8, 9].into_iter().enumerate() {
        out[offset * 4..offset * 4 + 4].copy_from_slice(&x[index].to_le_bytes());
    }
    out
}

fn stream_xor(key: &[u8; 32], nonce: &[u8; 24], bytes: &mut [u8]) {
    let subkey = hsalsa20(key, nonce[..16].try_into().expect("XSalsa20 nonce prefix"));
    let mut input = [0; 16];
    input[..8].copy_from_slice(&nonce[16..]);
    for (counter, chunk) in bytes.chunks_mut(64).enumerate() {
        input[8..].copy_from_slice(&(counter as u64).to_le_bytes());
        let s = state(&subkey, &input);
        let x = rounds(s);
        let mut block = [0; 64];
        for i in 0..16 {
            block[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(s[i]).to_le_bytes());
        }
        for (dst, value) in chunk.iter_mut().zip(block) {
            *dst ^= value;
        }
    }
}

/// NaCl crypto_secretbox_easy: tag first, then ciphertext.
pub fn seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut buffer = alloc::vec![0; 32 + plaintext.len()];
    buffer[32..].copy_from_slice(plaintext);
    stream_xor(key, nonce, &mut buffer);
    let poly_key: [u8; 32] = buffer[..32]
        .try_into()
        .expect("XSalsa20 authentication key");
    let tag = Poly1305::new(&poly_key.into()).compute_unpadded(&buffer[32..]);
    buffer[16..32].copy_from_slice(&tag);
    buffer.drain(..16);
    buffer
}

/// Authenticate before exposing plaintext. Truncated and modified boxes fail.
pub fn open(key: &[u8; 32], nonce: &[u8; 24], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() < 16 {
        return None;
    }
    let mut poly_key = [0; 32];
    stream_xor(key, nonce, &mut poly_key);
    let tag = Poly1305::new(&poly_key.into()).compute_unpadded(&ciphertext[16..]);
    if !bool::from(tag.as_slice().ct_eq(&ciphertext[..16])) {
        return None;
    }
    let mut buffer = alloc::vec![0; 32 + ciphertext.len() - 16];
    buffer[32..].copy_from_slice(&ciphertext[16..]);
    stream_xor(key, nonce, &mut buffer);
    buffer.drain(..32);
    Some(buffer)
}
