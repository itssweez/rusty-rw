//! Framing shared by the client and listener sides of Xray FinalMask.
mod hop;
mod noise;
pub(crate) mod realm;
mod sudoku;
mod tcp;
mod udp;

pub(crate) use hop::UdpHop;
pub(crate) use tcp::TcpMask;
pub(crate) use udp::{
    DatagramMask, FrameSender, Frames, MaskTransport, Noise, UDP_SIZE, salamander,
};

use crate::outbound::transport::xmux::IntRange;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose};
use serde::Deserialize;
use serde_json::Value;
use std::io;

fn range_bounds(s: &str) -> Result<(i32, i32)> {
    let (lo, hi) = s
        .match_indices('-')
        .find(|(i, _)| *i > 0)
        .map_or((s, s), |(i, _)| (&s[..i], &s[i + 1..]));
    Ok((lo.parse()?, hi.parse()?))
}

fn signed_range(value: &Value, at: &str) -> Result<(i32, i32)> {
    let invalid = || format!("{at}: invalid integer range");
    match value {
        Value::Null => Ok((0, 0)),
        Value::String(s) if s.is_empty() => Ok((0, 0)),
        Value::String(s) => range_bounds(s).with_context(invalid),
        _ => {
            let n = value
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .with_context(invalid)?;
            Ok((n, n))
        }
    }
}

#[derive(PartialEq)]
pub(crate) enum Item {
    Bytes(Vec<u8>),
    Random(IntRange, IntRange),
}

fn hex_bytes(s: &str, at: &str) -> Result<Vec<u8>> {
    ensure!(
        !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "{at}.packet"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .with_context(|| format!("{at}.packet"))
}

impl Item {
    fn parse(item: &Value, variable: bool, limit: usize, at: &str) -> Result<Self> {
        if let Some(size) = item.get("rand") {
            let count = IntRange::parse(size, at)?;
            ensure!(
                (variable || size.is_u64())
                    && count.0 > 0
                    && count.1 <= limit as u64
                    && item.get("packet").is_none(),
                "{at}.rand"
            );
            let range = match item.get("randRange") {
                Some(range) => IntRange::parse(range, at)?,
                None => IntRange(0, 255),
            };
            ensure!(range.1 <= 255, "{at}.randRange");
            return Ok(Self::Random(count, range));
        }
        let packet = &item["packet"];
        let text = || packet.as_str().with_context(|| format!("{at}.packet"));
        ensure!(item.get("randRange").is_none(), "{at}.randRange");
        let kind = item
            .get("type")
            .map_or(Some(""), Value::as_str)
            .with_context(|| format!("{at}.type"))?;
        let bytes = match kind.to_ascii_lowercase().as_str() {
            "str" => text()?.as_bytes().to_vec(),
            "hex" => hex_bytes(text()?, at)?,
            // Go decodes a JSON string into []byte as standard base64.
            "" | "array" if packet.is_array() => {
                Vec::<u8>::deserialize(packet).with_context(|| format!("{at}.packet"))?
            }
            "" | "array" | "base64" => general_purpose::STANDARD
                .decode(text()?)
                .with_context(|| format!("{at}.packet"))?,
            _ => bail!("{at}.type"),
        };
        ensure!(!bytes.is_empty() && bytes.len() <= limit, "{at}.packet");
        Ok(Self::Bytes(bytes))
    }

    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Bytes(b) => b.len(),
            Self::Random(n, _) => n.roll() as usize,
        }
    }

    pub(crate) fn write(&self, dst: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Bytes(b) => dst.copy_from_slice(b),
            Self::Random(_, IntRange(lo, hi)) => {
                random(dst)?;
                if (*lo, *hi) != (0, 255) {
                    for byte in dst {
                        *byte = (lo + u64::from(*byte) % (hi - lo + 1)) as u8;
                    }
                }
            }
        }
        Ok(())
    }
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|_| io::Error::other("FinalMask randomness unavailable"))
}

// Xray's last UDP layer can select the destination instead of framing packets.
pub(crate) fn udp_hop_layer(mask: &Value) -> Option<(usize, &Value)> {
    let (last, rest) = mask.get("udp")?.as_array()?.split_last()?;
    last.get("type")?
        .as_str()?
        .eq_ignore_ascii_case("udphop")
        .then_some((rest.len(), last))
}
