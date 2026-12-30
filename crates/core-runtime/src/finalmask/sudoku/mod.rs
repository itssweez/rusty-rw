//! Xray Sudoku uses four hints per byte on UDP and TCP uplink, and packs
//! groups of six bits on TCP downlink. Only TCP keeps the table cursor.
mod table;

use super::IntRange;
use crate::outbound::wireguard::noise::fast_prng_u64;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::io;
use std::sync::Arc;
use table::Table;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Settings<'a> {
    password: &'a str,
    ascii: &'a str,
    custom_table: &'a str,
    custom_tables: Vec<&'a str>,
    padding_min: u32,
    padding_max: u32,
    #[serde(rename = "custom_table")]
    legacy_table: &'a str,
    #[serde(rename = "custom_tables")]
    legacy_tables: Vec<&'a str>,
    #[serde(rename = "padding_min")]
    legacy_min: u32,
    #[serde(rename = "padding_max")]
    legacy_max: u32,
}

#[derive(Clone, PartialEq)]
pub(super) struct Sudoku {
    tables: Arc<[Table]>,
    padding: IntRange,
}

impl Sudoku {
    pub(super) fn parse(value: &Value, at: &str) -> Result<Self> {
        let cfg = if value.is_null() {
            Settings::default()
        } else {
            ensure!(value.is_object(), "{at}: expected Sudoku settings");
            Settings::deserialize(value)
                .with_context(|| format!("{at}: invalid Sudoku settings"))?
        };
        let ascii = match cfg.ascii.trim().to_ascii_lowercase().as_str() {
            "" | "entropy" | "prefer_entropy" => false,
            "ascii" | "prefer_ascii" => true,
            _ => bail!("{at}.ascii"),
        };
        // Xray falls back to the legacy spelling when the new field is zero or empty.
        let percent = |n: u32, legacy: u32| u64::from(if n == 0 { legacy } else { n }.min(100));
        let min = percent(cfg.padding_min, cfg.legacy_min);
        let max = percent(cfg.padding_max, cfg.legacy_max).max(min);
        let patterns = if ascii {
            vec![""]
        } else if !cfg.custom_tables.is_empty() {
            cfg.custom_tables
        } else if !cfg.legacy_tables.is_empty() {
            cfg.legacy_tables
        } else if !cfg.custom_table.is_empty() {
            vec![cfg.custom_table]
        } else {
            vec![cfg.legacy_table]
        };
        let mut seen = std::collections::HashSet::new();
        let mut tables = Vec::new();
        for raw in patterns {
            let mut pattern = raw.trim().replace(' ', "");
            pattern.make_ascii_lowercase();
            if seen.contains(&pattern) {
                continue;
            }
            tables.push(
                Table::new(cfg.password, ascii, &pattern)
                    .with_context(|| format!("{at}.customTable"))?,
            );
            seen.insert(pattern);
        }
        Ok(Self {
            tables: tables.into(),
            padding: IntRange(min, max),
        })
    }

    pub(super) fn encoder(&self, packed: bool) -> Encoder {
        Encoder {
            tables: self.tables.clone(),
            index: 0,
            packed,
            chance: self.padding.roll(),
        }
    }

    pub(super) fn decoder(&self, packed: bool) -> Decoder {
        Decoder {
            tables: self.tables.clone(),
            mode: if packed {
                Mode::Packed {
                    index: 0,
                    bits: 0,
                    count: 0,
                }
            } else {
                Mode::Pure(Hints::default())
            },
        }
    }

    pub(super) fn max_packet_len(&self, input: usize) -> usize {
        if self.padding.1 == 0 || input == 0 {
            input.saturating_mul(4)
        } else {
            // One pad before each byte, each of its four hints, and at the end.
            input.saturating_mul(9).saturating_add(1)
        }
    }

    pub(super) fn max_packet_input(&self, limit: usize) -> usize {
        if self.padding.1 == 0 {
            limit / 4
        } else {
            limit.saturating_sub(1) / 9
        }
    }

    pub(super) fn encode_packet(&self, data: &[u8], out: &mut Vec<u8>) {
        encode_pure(&self.tables, 0, self.padding.roll(), data, out);
    }

    pub(super) fn decode_packet(&self, data: &mut [u8]) -> Option<usize> {
        let mut hints = Hints::default();
        let mut written = 0;
        for i in 0..data.len() {
            if let Some(byte) = hints.push(&self.tables, data[i]).ok()? {
                data[written] = byte;
                written += 1;
            }
        }
        (hints.used == 0).then_some(written)
    }
}

fn pad(table: &Table, chance: u64, packed: bool, out: &mut Vec<u8>) {
    if chance == 0 || (chance < 100 && fast_prng_u64() % 100 >= chance) {
        return;
    }
    let pool = &table.padding_pool;
    loop {
        let byte = pool[fast_prng_u64() as usize % pool.len()];
        if !packed || byte != table.pad_marker {
            out.push(byte);
            return;
        }
    }
}

fn advance(index: usize, tables: &[Table]) -> usize {
    if index + 1 == tables.len() {
        0
    } else {
        index + 1
    }
}

fn encode_pure(
    tables: &[Table],
    mut index: usize,
    chance: u64,
    data: &[u8],
    out: &mut Vec<u8>,
) -> usize {
    if data.is_empty() {
        return index;
    }
    out.reserve(data.len() * 4);
    for &byte in data {
        let table = &tables[index];
        pad(table, chance, false, out);
        let options = table.encode(byte);
        let mut hints = options[fast_prng_u64() as usize % options.len()];
        for i in (1..4).rev() {
            hints.swap(i, fast_prng_u64() as usize % (i + 1));
        }
        for hint in hints {
            pad(table, chance, false, out);
            out.push(table.encode_group(hint));
        }
        index = advance(index, tables);
    }
    pad(&tables[index], chance, false, out);
    index
}

pub(super) struct Encoder {
    tables: Arc<[Table]>,
    index: usize,
    packed: bool,
    chance: u64,
}

impl Encoder {
    pub(super) fn encode(&mut self, data: &[u8], out: &mut Vec<u8>) {
        if !self.packed {
            self.index = encode_pure(&self.tables, self.index, self.chance, data, out);
            return;
        }
        if data.is_empty() {
            return;
        }
        out.reserve((data.len() * 8).div_ceil(6) + 1);
        let mut bits = 0u16;
        let mut count = 0;
        for &byte in data {
            bits = bits << 8 | u16::from(byte);
            count += 8;
            while count >= 6 {
                count -= 6;
                self.group((bits >> count) as u8, out);
            }
        }
        if count > 0 {
            self.group((bits << (6 - count)) as u8, out);
            // The marker belongs to the next layout and consumes no group.
            out.push(self.tables[self.index].pad_marker);
        }
        pad(&self.tables[self.index], self.chance, true, out);
    }

    fn group(&mut self, group: u8, out: &mut Vec<u8>) {
        let table = &self.tables[self.index];
        pad(table, self.chance, true, out);
        out.push(table.encode_group(group & 0x3f));
        self.index = advance(self.index, &self.tables);
    }
}

#[derive(Default)]
struct Hints {
    index: usize,
    bytes: [u8; 4],
    used: usize,
}

impl Hints {
    fn push(&mut self, tables: &[Table], byte: u8) -> io::Result<Option<u8>> {
        let table = &tables[self.index];
        if !table.is_hint(byte) {
            return Ok(None);
        }
        self.bytes[self.used] = byte;
        self.used += 1;
        if self.used < 4 {
            return Ok(None);
        }
        self.used = 0;
        let value = table.decode(self.bytes).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Sudoku hint tuple")
        })?;
        self.index = advance(self.index, tables);
        Ok(Some(value))
    }
}

enum Mode {
    Pure(Hints),
    Packed { index: usize, bits: u16, count: u8 },
}

pub(super) struct Decoder {
    tables: Arc<[Table]>,
    mode: Mode,
}

impl Decoder {
    pub(super) fn decode(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        match &mut self.mode {
            Mode::Pure(hints) => {
                for &byte in data {
                    if let Some(value) = hints.push(&self.tables, byte)? {
                        out.push(value);
                    }
                }
            }
            Mode::Packed { index, bits, count } => {
                for &byte in data {
                    let table = &self.tables[*index];
                    let Some(group) = table.decode_group(byte) else {
                        if byte == table.pad_marker {
                            *count = 0;
                            *bits = 0;
                        }
                        continue;
                    };
                    *index = advance(*index, &self.tables);
                    *bits = *bits << 6 | u16::from(group);
                    *count += 6;
                    if *count >= 8 {
                        *count -= 8;
                        out.push((*bits >> *count) as u8);
                    }
                }
            }
        }
        Ok(())
    }
}
