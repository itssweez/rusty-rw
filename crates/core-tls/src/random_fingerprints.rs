//! Process-stable random policies, distinct from the captured browser tables.
//!
//! `random` chooses a modern browser, like the reference. `randomized` builds
//! a native randomized TLS 1.3 profile: cipher order, optional extensions and
//! extension order vary, while the negotiation essentials stay consistent.
//! This does not reproduce uTLS's seeded byte distribution. Always retain ALPN
//! for HTTP/2 callers, and keep supported groups paired with their key shares.

use std::sync::OnceLock;

use rand_core::{OsRng, RngCore};

use crate::fingerprints;
use crate::hello::{Ext, Template};

const BROWSERS: &[fn() -> Template] = &[
    fingerprints::chrome,
    fingerprints::firefox,
    fingerprints::edge,
    fingerprints::safari,
    fingerprints::ios,
];

pub(crate) fn random() -> Template {
    static PROFILE: OnceLock<Template> = OnceLock::new();
    PROFILE
        .get_or_init(|| BROWSERS[index(&mut OsRng, BROWSERS.len())]())
        .clone()
}

pub(crate) fn randomized() -> Template {
    static PROFILE: OnceLock<Template> = OnceLock::new();
    PROFILE.get_or_init(|| generate(&mut OsRng)).clone()
}

fn index(rng: &mut impl RngCore, upper: usize) -> usize {
    let upper = upper as u64;
    let limit = u64::MAX - u64::MAX % upper;
    loop {
        let draw = rng.next_u64();
        if draw < limit {
            return (draw % upper) as usize;
        }
    }
}

fn shuffle<T>(values: &mut [T], rng: &mut impl RngCore) {
    for i in (1..values.len()).rev() {
        values.swap(i, index(rng, i + 1));
    }
}

fn generate(rng: &mut impl RngCore) -> Template {
    let mut profile = fingerprints::chrome();
    let mut suites: Vec<[u8; 2]> = profile
        .cipher_suites
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        // Never randomly remove the TLS 1.3 suites our record layer supports.
        .filter(|pair| pair[0] == 0x13 || rng.next_u32() & 1 == 0)
        .collect();
    shuffle(&mut suites, rng);
    profile.cipher_suites = suites.into_iter().flatten().collect();
    profile.extensions.retain(|ext| {
        // These independent extensions are optional. SNI, ALPN, versions,
        // signatures, groups and shares are kept intact, including the hybrid.
        !matches!(ext, Ext::Static(0x0005 | 0x0012 | 0x001b | 0x0023, _)) || rng.next_u32() & 1 == 0
    });
    shuffle(&mut profile.extensions, rng);
    profile
}
