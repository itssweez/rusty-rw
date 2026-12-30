//! Xray Sudoku 26.11.9 (transport/internet/finalmask/sudoku/table.go).
//! Layouts and passwords share the same 288 grids and unique four-clue sets.
#[path = "rng.rs"]
mod rng;

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::LazyLock;

const GRIDS: usize = 288;

#[derive(PartialEq, Eq)]
pub(super) struct Table {
    order: [u16; GRIDS],
    byte: [Option<u8>; GRIDS],
    ascii: bool,
    hints: [u8; 64],
    groups: [u8; 256],
    pub(super) pad_marker: u8,
    pub(super) padding_pool: Vec<u8>,
}

impl Table {
    pub(super) fn new(password: &str, ascii: bool, pattern: &str) -> Result<Self> {
        let (hints, pad_marker, padding_pool) = if ascii {
            let hints = std::array::from_fn(|g| if g == 63 { b'\n' } else { 0x40 | g as u8 });
            (hints, 0x3f, (0x20..0x40).collect())
        } else if pattern.is_empty() {
            let hints = std::array::from_fn(|g| (((g & 0x30) << 1) | (g & 15)) as u8);
            let padding = (0..8).flat_map(|i| [0x80 + i, 0x10 + i]).collect();
            (hints, 0x80, padding)
        } else {
            custom_layout(pattern)?
        };
        let mut groups = [u8::MAX; 256];
        for (g, &hint) in hints.iter().enumerate() {
            groups[hint as usize] = g as u8;
        }

        LazyLock::force(&PATTERNS);
        let hash = Sha256::digest(password.as_bytes());
        let seed = i64::from_be_bytes(hash[..8].try_into().unwrap());
        let mut order = std::array::from_fn(|i| i as u16);
        rng::shuffle(&mut order, seed);
        let mut byte = [None; GRIDS];
        for b in 0..=u8::MAX {
            byte[order[b as usize] as usize] = Some(b);
        }
        Ok(Self {
            order,
            byte,
            ascii,
            hints,
            groups,
            pad_marker,
            padding_pool,
        })
    }

    pub(super) fn encode(&self, byte: u8) -> &[[u8; 4]] {
        &PATTERNS.encode[self.order[byte as usize] as usize]
    }

    pub(super) fn decode(&self, hints: [u8; 4]) -> Option<u8> {
        let mut groups = hints.map(|b| self.groups[b as usize]);
        groups.sort_unstable();
        self.byte[*PATTERNS.decode.get(&groups)? as usize]
    }

    pub(super) fn encode_group(&self, group: u8) -> u8 {
        self.hints[(group & 63) as usize]
    }

    pub(super) fn is_hint(&self, b: u8) -> bool {
        self.groups[b as usize] != u8::MAX || (self.ascii && b & 0x40 != 0)
    }

    pub(super) fn decode_group(&self, b: u8) -> Option<u8> {
        // Packed ASCII also accepts DEL and high-bit aliases. Pure tuples require exact hints.
        if self.ascii && b & 0x40 != 0 {
            return Some(b & 63);
        }
        let group = self.groups[b as usize];
        (group != u8::MAX).then_some(group)
    }
}

fn custom_layout(pattern: &str) -> Result<([u8; 64], u8, Vec<u8>)> {
    ensure!(
        pattern.len() == 8
            && pattern.matches('x').count() == 2
            && pattern.matches('p').count() == 2
            && pattern.matches('v').count() == 4,
        "expected 2 x, 2 p and 4 v in Sudoku customTable"
    );
    let mut hints = [0u8; 64];
    let (mut value, mut position) = (0x40, 0x10);
    for kind in pattern.bytes() {
        let mask = match kind {
            b'p' => {
                value >>= 1;
                value
            }
            b'v' => {
                position >>= 1;
                position
            }
            _ => 0,
        };
        for (g, hint) in hints.iter_mut().enumerate() {
            *hint = (*hint << 1) | u8::from(kind == b'x' || g & mask != 0);
        }
    }
    let x = hints[0];
    let padding: Vec<_> = (0..=u8::MAX)
        .filter(|&b| (b & x).count_ones() == 1 && b.count_ones() >= 5)
        .collect();
    Ok((hints, padding[0], padding))
}

struct Patterns {
    encode: Vec<Vec<[u8; 4]>>,
    decode: HashMap<[u8; 4], u16>,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    let mut grids = Vec::with_capacity(GRIDS);
    generate_grids(&mut grids, &mut [0; 16], 0);
    assert_eq!(grids.len(), GRIDS);
    let mut encode = vec![Vec::new(); GRIDS];
    let mut decode = HashMap::new();
    for a in 0..13 {
        for b in a + 1..14 {
            for c in b + 1..15 {
                for d in c + 1..16 {
                    // For fixed positions four two-bit values suffice to count collisions.
                    let mut counts = [0u16; 256];
                    let mut keys = [0u8; GRIDS];
                    for (g, key) in grids.iter().zip(&mut keys) {
                        *key = g[a] << 6 | g[b] << 4 | g[c] << 2 | g[d];
                        counts[*key as usize] += 1;
                    }
                    for (i, &key) in keys.iter().enumerate() {
                        if counts[key as usize] == 1 {
                            let mut groups = [a, b, c, d].map(|p| grids[i][p] << 4 | p as u8);
                            groups.sort_unstable();
                            encode[i].push(groups);
                            decode.insert(groups, i as u16);
                        }
                    }
                }
            }
        }
    }
    assert!(encode.iter().all(|options| !options.is_empty()));
    Patterns { encode, decode }
});

fn generate_grids(grids: &mut Vec<[u8; 16]>, grid: &mut [u8; 16], pos: usize) {
    if pos == grid.len() {
        grids.push(*grid);
        return;
    }
    for value in 0..4 {
        if (0..pos).any(|p| {
            grid[p] == value && (p / 4 == pos / 4 || p % 4 == pos % 4 || p & 0b1010 == pos & 0b1010)
        }) {
            continue;
        }
        grid[pos] = value;
        generate_grids(grids, grid, pos + 1);
    }
}
