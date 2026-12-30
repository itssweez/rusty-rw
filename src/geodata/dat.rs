use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::MultiGzDecoder;
use serde_json::{Map, Value, json};

// Same limit for the download and the expanded archive as the node and core.
pub const MAX_ARCHIVE: usize = 128 * 1024 * 1024;

pub fn decode(data: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(data.len() <= MAX_ARCHIVE, "geodata: archive too large");
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Ok(data);
    }
    decompress(&data, MAX_ARCHIVE)
}

fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut expanded = Vec::new();
    let mut gzip = MultiGzDecoder::new(data);
    gzip.by_ref()
        .take(limit as u64)
        .read_to_end(&mut expanded)
        .context("geodata: invalid gzip")?;
    ensure!(
        gzip.read(&mut [0])? == 0,
        "geodata: expanded archive too large"
    );
    Ok(expanded)
}

// GeoIP and GeoSite use the same protobuf envelope. Borrow nested messages
// so unrelated categories never need a second copy or a decoded rule list.
fn varint(input: &mut &[u8]) -> Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = input.split_first().context("geodata: truncated varint")?;
        *input = rest;
        ensure!(shift != 63 || byte <= 1, "geodata: overflowing varint");
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    bail!("geodata: invalid varint")
}

enum Field<'a> {
    Bytes(&'a [u8]),
    Number(u64),
    Fixed,
}

fn field<'a>(input: &mut &'a [u8]) -> Result<(u32, Field<'a>)> {
    let tag = u32::try_from(varint(input)?).context("geodata: invalid field")?;
    ensure!(tag >= 8, "geodata: missing field number");
    let len = match tag & 7 {
        0 => return Ok((tag >> 3, Field::Number(varint(input)?))),
        1 => 8,
        2 => usize::try_from(varint(input)?)?,
        5 => 4,
        _ => bail!("geodata: invalid protobuf wire type"),
    };
    let (bytes, rest) = input
        .split_at_checked(len)
        .context("geodata: truncated field")?;
    *input = rest;
    Ok((
        tag >> 3,
        if tag & 7 == 2 {
            Field::Bytes(bytes)
        } else {
            Field::Fixed
        },
    ))
}

fn label(mut message: &[u8]) -> Result<&str> {
    let mut label = "";
    while !message.is_empty() {
        match field(&mut message)? {
            (1, Field::Bytes(text)) => label = std::str::from_utf8(text)?,
            (1, _) => bail!("geodata: invalid label"),
            _ => {}
        }
    }
    Ok(label)
}

fn network(mut entry: &[u8]) -> Result<String> {
    let mut address = &[][..];
    let mut prefix = 0;
    while !entry.is_empty() {
        match field(&mut entry)? {
            (1, Field::Bytes(ip)) => address = ip,
            (2, Field::Number(n)) => prefix = n,
            (1 | 2, _) => bail!("geodata: invalid network"),
            _ => {}
        }
    }
    ensure!(
        prefix <= address.len() as u64 * 8,
        "geodata: invalid prefix"
    );
    if let Ok(octets) = <[u8; 4]>::try_from(address) {
        return Ok(format!("{}/{prefix}", Ipv4Addr::from(octets)));
    }
    let octets = <[u8; 16]>::try_from(address).context("geodata: invalid IP address")?;
    let [a, b, c, d, e, f, g, h] = Ipv6Addr::from(octets).segments();
    Ok(format!(
        "{a:04x}:{b:04x}:{c:04x}:{d:04x}:{e:04x}:{f:04x}:{g:04x}:{h:04x}/{prefix}"
    ))
}

fn domain<'a>(mut entry: &'a [u8], filters: &[&str]) -> Result<Option<(&'static str, &'a str)>> {
    const TYPES: [&str; 4] = ["domain_keyword", "domain_regex", "domain_suffix", "domain"];
    let mut kind = 0;
    let mut value = "";
    let mut attributes = Vec::new();
    while !entry.is_empty() {
        match field(&mut entry)? {
            (1, Field::Number(n)) => kind = usize::try_from(n)?,
            (2, Field::Bytes(text)) => value = std::str::from_utf8(text)?,
            (3, Field::Bytes(attr)) => {
                let key = label(attr)?;
                if filters.contains(&key) && !attributes.contains(&key) {
                    attributes.push(key);
                }
            }
            (1..=3, _) => bail!("geodata: invalid domain"),
            _ => {}
        }
    }
    // Xray compares lowercased selectors with literal attribute keys, including '!'.
    if !filters.iter().all(|key| attributes.contains(key)) {
        return Ok(None);
    }
    ensure!(!value.is_empty(), "geodata: empty domain");
    Ok(Some((
        *TYPES.get(kind).context("geodata: invalid domain type")?,
        value,
    )))
}

pub fn extract(mut archive: &[u8], kind: &str, category: &str) -> Result<Value> {
    ensure!(
        matches!(kind, "geoip" | "geosite"),
        "geodata: invalid archive type"
    );
    let ip = kind == "geoip";
    let lower = category.to_lowercase();
    let mut parts = lower.split('@');
    let code = if ip {
        lower.as_str()
    } else {
        parts.next().unwrap()
    };
    let filters: Vec<_> = if ip { vec![] } else { parts.collect() };
    let preferred = code.to_uppercase();
    let mut selected = None;
    while !archive.is_empty() {
        let group = match field(&mut archive)? {
            (1, Field::Bytes(group)) => group,
            (1, _) => bail!("geodata: invalid category"),
            _ => continue,
        };
        let name = label(group)?;
        if name == preferred {
            selected = Some(group);
            break;
        }
        if selected.is_none() && name.to_lowercase() == code {
            selected = Some(group);
        }
    }
    let mut group = selected.context("geodata: missing category")?;
    let mut groups = Map::new();
    let mut has_entries = false;
    while !group.is_empty() {
        let entry = match field(&mut group)? {
            (2, Field::Bytes(entry)) => entry,
            (2, _) => bail!("geodata: invalid category entry"),
            (3, Field::Number(0)) if ip => continue,
            (3, _) if ip => bail!("geodata: unsupported reverse GeoIP"),
            _ => continue,
        };
        has_entries = true;
        let (name, value) = if ip {
            ("ip_cidr", network(entry)?)
        } else if let Some((name, text)) = domain(entry, &filters)? {
            (name, text.to_owned())
        } else {
            continue;
        };
        let list = groups
            .entry(name)
            .or_insert_with(|| Value::Array(Vec::new()));
        list.as_array_mut().unwrap().push(Value::String(value));
    }
    ensure!(has_entries, "geodata: empty category");
    // Each domain type is an independent alternative in a source rule set.
    let mut result = json!({"version":1});
    result["rules"] = Value::Array(
        groups
            .into_iter()
            .map(|(key, values)| Value::Object(Map::from_iter([(key, values)])))
            .collect(),
    );
    Ok(result)
}
