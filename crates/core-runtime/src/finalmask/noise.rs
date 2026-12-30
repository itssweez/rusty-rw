use super::{Item, hex_bytes, random, range_bounds, signed_range};
use crate::outbound::transport::xmux::IntRange;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) struct NoisePacket {
    body: Body,
    pub(super) max_size: usize,
}

enum Body {
    Plain(Item),
    Exp(Vec<Segment>),
}

enum Segment {
    Bytes(Vec<u8>),
    Random(IntRange, &'static [u8]),
    Timestamp,
    Counter,
}

impl NoisePacket {
    pub(super) fn is_exp(&self) -> bool {
        matches!(self.body, Body::Exp(_))
    }

    pub(super) fn parse(data: &Value, at: &str) -> Result<Self> {
        if !data["type"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("exp"))
        {
            let mut item = Item::parse(data, true, 1460, at)?;
            // Only ordinary rand excludes the upper bound. Exp sizes are inclusive.
            if let Item::Random(IntRange(lo, hi), _) = &mut item {
                *hi = hi.saturating_sub(1).max(*lo);
            }
            let max_size = match &item {
                Item::Bytes(bytes) => bytes.len(),
                Item::Random(range, _) => range.1 as usize,
            };
            return Ok(Self {
                body: Body::Plain(item),
                max_size,
            });
        }
        let (a, b) = signed_range(&data["rand"], at)?;
        ensure!(a.max(b) <= 0, "{at}.rand");
        // Xray decodes randRange but ignores it for exp.
        signed_range(&data["randRange"], at)?;
        let invalid = || format!("{at}.packet: invalid noise exp");
        let mut rest = data["packet"].as_str().with_context(invalid)?.trim();
        ensure!(!rest.is_empty(), "{}", invalid());
        let mut segments = Vec::new();
        let mut size = 0;
        while !rest.is_empty() {
            let (tag, tail) = rest
                .strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .with_context(invalid)?;
            rest = tail.trim_start();
            let tag = tag.trim_ascii();
            let (key, arg) = tag
                .split_once(|c: char| c.is_ascii_whitespace())
                .map_or((tag, ""), |(k, a)| (k, a.trim_ascii_start()));
            let segment = match key {
                "b" => {
                    let hex: String = arg.split_whitespace().collect();
                    let hex = hex.strip_prefix("0x").unwrap_or(&hex);
                    let hex = hex.strip_prefix("0X").unwrap_or(hex);
                    ensure!(
                        hex.len() <= 2 * u16::MAX as usize,
                        "{at}: noise packet too large"
                    );
                    Segment::Bytes(hex_bytes(hex, at)?)
                }
                "r" | "rc" | "rd" => {
                    let (lo, hi) = range_bounds(arg).with_context(invalid)?;
                    ensure!(lo >= 0 && hi >= lo, "{}", invalid());
                    if hi == 0 {
                        continue;
                    }
                    let alphabet: &[u8] = match key {
                        "rc" => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                        "rd" => b"0123456789",
                        _ => b"",
                    };
                    Segment::Random(IntRange(lo as u64, hi as u64), alphabet)
                }
                "n" if arg.is_empty() => Segment::Random(IntRange(8, 8), b""),
                "t" if arg.is_empty() => Segment::Timestamp,
                "c" if arg.is_empty() => Segment::Counter,
                _ => bail!("{}", invalid()),
            };
            size += match &segment {
                Segment::Bytes(bytes) => bytes.len(),
                Segment::Random(range, _) => range.1 as usize,
                Segment::Timestamp | Segment::Counter => 4,
            };
            ensure!(size <= u16::MAX as usize, "{at}: noise packet too large");
            segments.push(segment);
        }
        Ok(Self {
            body: Body::Exp(segments),
            max_size: size,
        })
    }

    pub(super) fn append(
        &self,
        out: &mut Vec<u8>,
        counter: &AtomicU32,
        at: Option<Instant>,
    ) -> io::Result<()> {
        let segments = match &self.body {
            Body::Plain(item) => {
                let start = out.len();
                out.resize(start + item.size(), 0);
                return item.write(&mut out[start..]);
            }
            Body::Exp(segments) => segments,
        };
        for segment in segments {
            match segment {
                Segment::Bytes(bytes) => out.extend_from_slice(bytes),
                Segment::Timestamp => {
                    // WireGuard prepares delayed frames in advance.
                    let delay = at
                        .map(|t| t.saturating_duration_since(Instant::now()))
                        .unwrap_or_default();
                    let time = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(io::Error::other)?
                        + delay;
                    out.extend_from_slice(&(time.as_secs() as u32).to_be_bytes());
                }
                Segment::Counter => {
                    let n = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                    out.extend_from_slice(&n.to_be_bytes());
                }
                Segment::Random(range, alphabet) => {
                    let start = out.len();
                    out.resize(start + range.roll() as usize, 0);
                    random(&mut out[start..])?;
                    if !alphabet.is_empty() {
                        for byte in &mut out[start..] {
                            *byte = alphabet[*byte as usize % alphabet.len()];
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
