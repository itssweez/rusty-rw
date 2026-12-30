use std::env;
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rmp::decode::{read_array_len, read_str_len};
use rusty_data::{Snapshot, numeric_key};

// Remnanode encodes each record as a msgpackr inline record definition
// (fixext1 'r', record 0x40, two field names), followed by both arrays.
fn prefixes(record: &[u8], output: &mut Vec<u8>) -> Result<()> {
    let mut input = record
        .strip_prefix(b"\xd4r\x40\x92\xa4ipv4\xa4ipv6")
        .context("invalid ASN record")?;
    output.clear();
    for _ in 0..2 {
        for _ in 0..read_array_len(&mut input)? {
            let len = read_str_len(&mut input)? as usize;
            let prefix = input.split_off(..len).context("truncated ASN prefix")?;
            let (ip, bits) = std::str::from_utf8(prefix)?
                .split_once('/')
                .context("invalid CIDR")?;
            let max = if ip.parse::<IpAddr>()?.is_ipv4() {
                32
            } else {
                128
            };
            ensure!(
                bits.bytes().all(|b| b.is_ascii_digit()) && bits.parse::<u8>()? <= max,
                "invalid CIDR length"
            );
            if !output.is_empty() {
                output.push(b'\n');
            }
            output.extend_from_slice(prefix);
        }
    }
    ensure!(input.is_empty(), "trailing ASN data");
    Ok(())
}

fn export(db: &Snapshot, file: File) -> Result<()> {
    let count = u32::try_from(db.entries()?)?;
    let mut offset = count
        .checked_mul(12)
        .and_then(|n| n.checked_add(4))
        .context("ASN table too large")?;
    let mut writer = BufWriter::new(file);
    writer.seek(SeekFrom::Start(offset.into()))?;
    let mut table = Vec::new();
    table.extend_from_slice(&count.to_le_bytes());
    let mut data = Vec::new();
    let mut previous = None;
    db.read(|key, record| {
        let asn = u32::try_from(numeric_key(key)?)?;
        ensure!(Some(asn) > previous, "expected strictly increasing ASNs");
        previous = Some(asn);
        prefixes(record, &mut data).with_context(|| format!("ASN {asn}"))?;
        let length = u32::try_from(data.len())?;
        for word in [asn, offset, length] {
            table.extend_from_slice(&word.to_le_bytes());
        }
        offset = offset.checked_add(length).context("ASN index too large")?;
        writer.write_all(&data)?;
        Ok(())
    })?;
    writer.rewind()?;
    writer.write_all(&table)?;
    writer.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(args.len() == 3, "usage: prepare-asn SOURCE.lmdb TARGET.idx");
    let db = Snapshot::open(Path::new(&args[1]))?;
    let target = Path::new(&args[2]);
    let file = File::create_new(target)?;
    if let Err(err) = export(&db, file) {
        std::fs::remove_file(target)?;
        return Err(err);
    }
    Ok(())
}
