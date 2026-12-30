use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::net::IpAddr;

use anyhow::{Context, Result, ensure};

const INDEX: &str = "/usr/local/share/asn/asn-prefixes.idx";

pub fn prefixes(asn: u32) -> Result<Vec<String>> {
    match File::open(INDEX) {
        Ok(file) => lookup(file, asn),
        // The ASN database is optional in Remnanode.
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.into()),
    }
}

fn word(index: &mut impl Read) -> Result<u32> {
    let mut bytes = [0; 4];
    index.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

// prepare-asn exports a count and sorted (ASN, offset, length)
// triples as little-endian u32s. Only the requested ASN's CIDRs are loaded.
fn lookup(mut index: impl Read + Seek, asn: u32) -> Result<Vec<String>> {
    let mut low = 0;
    let mut high = u64::from(word(&mut index)?);
    let start = 4 + 12 * high;
    let size = index.seek(SeekFrom::End(0))?;
    ensure!(start <= size, "truncated ASN index");
    while low < high {
        let mid = u64::midpoint(low, high);
        index.seek(SeekFrom::Start(4 + 12 * mid))?;
        match word(&mut index)?.cmp(&asn) {
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
            Ordering::Equal => {
                let offset = u64::from(word(&mut index)?);
                let len = u64::from(word(&mut index)?);
                ensure!(offset >= start && offset + len <= size, "invalid ASN range");
                index.seek(SeekFrom::Start(offset))?;
                let mut prefixes = Vec::new();
                for line in BufReader::new(index.take(len)).lines() {
                    let prefix = line?;
                    let (ip, bits) = prefix.split_once('/').context("invalid ASN prefix")?;
                    let max = if ip.parse::<IpAddr>()?.is_ipv4() {
                        32
                    } else {
                        128
                    };
                    ensure!(bits.parse::<u8>()? <= max, "invalid ASN prefix length");
                    prefixes.push(prefix);
                }
                return Ok(prefixes);
            }
        }
    }
    Ok(Vec::new())
}
