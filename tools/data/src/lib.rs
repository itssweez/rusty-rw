//! Offline snapshots from Remnanode's lmdb-js (64-bit little-endian LMDB v2).
//! The standard LMDB v1 reader has a different page header and overflow layout.
//! Only the unnamed, byte-sorted database is supported. Never open a live writer.
use std::collections::HashSet;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};

pub fn numeric_key(bytes: &[u8]) -> Result<u64> {
    // ordered-binary stores positive doubles after a 4-bit tag, trimming zeroes.
    ensure!(
        matches!(bytes.len(), 4 | 6 | 8 | 9) && bytes[0] >> 3 == 2,
        "expected nonnegative ordered-binary number"
    );
    let mut padded = [0; 9];
    padded[..bytes.len()].copy_from_slice(bytes);
    ensure!(padded[8] & 15 == 0, "invalid ordered-binary key");
    let high = u64::from_be_bytes(padded[..8].try_into()?);
    let value = f64::from_bits((high << 4) | u64::from(padded[8] >> 4));
    ensure!(
        value.fract() == 0.0 && value <= 9_007_199_254_740_991.0,
        "expected safe integer key"
    );
    Ok(value as u64)
}

fn word<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    Ok(data
        .get(offset..offset + N)
        .context("truncated LMDB field")?
        .try_into()?)
}

fn short(data: &[u8], offset: usize) -> Result<usize> {
    Ok(u16::from_le_bytes(word(data, offset)?) as usize)
}

fn long(data: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(word(data, offset)?))
}

const HEADER: usize = 24;

pub struct Snapshot {
    file: File,
    size: usize,
    meta: [u8; 160],
}

impl Snapshot {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let mut meta = [0; 160];
        file.read_exact_at(&mut meta, 0)?;
        let size = u32::from_le_bytes(word(&meta, 48)?) as usize;
        ensure!(
            size.is_power_of_two() && (512..=65536).contains(&size),
            "invalid LMDB page size"
        );
        let mut other = [0; 160];
        file.read_exact_at(&mut other, size as u64)?;
        for (page, m) in [meta, other].iter().enumerate() {
            ensure!(
                long(m, 0)? == page as u64
                    && short(m, 18)? == 8
                    && long(m, HEADER)? == 0x2_beef_c0de
                    && u32::from_le_bytes(word(m, 48)?) as usize == size,
                "expected LMDB v2 metadata"
            );
        }
        // Alternating metapages publish committed transactions.
        if long(&other, 152)? > long(&meta, 152)? {
            meta = other;
        }
        ensure!(short(&meta, 100)? == 0, "unsupported LMDB database flags");
        Ok(Self { file, size, meta })
    }

    pub fn entries(&self) -> Result<u64> {
        long(&self.meta, 128)
    }

    pub fn read(&self, mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<u64> {
        let last = long(&self.meta, 144)?
            .min((self.file.metadata()?.len() / self.size as u64).saturating_sub(1));
        let mut seen = HashSet::new();
        let mut page = vec![0; self.size];
        let mut overflow = Vec::new();
        let mut previous = Vec::new();
        let mut count = 0;
        let mut pages = [0u64; 3];
        let mut stack = Vec::new();
        let root = long(&self.meta, 136)?;
        if root != u64::MAX {
            stack.push((root, short(&self.meta, 102)?));
        }
        while let Some((id, depth)) = stack.pop() {
            ensure!(
                (2..=last).contains(&id) && seen.insert(id),
                "invalid LMDB page {id}"
            );
            self.file.read_exact_at(&mut page, id * self.size as u64)?;
            let branch = depth > 1;
            ensure!(
                depth > 0
                    && long(&page, 0)? == id
                    && long(&page, 8)? <= long(&self.meta, 152)?
                    && short(&page, 18)? == if branch { 1 } else { 2 },
                "invalid LMDB tree page {id}"
            );
            pages[usize::from(!branch)] += 1;
            // Pointers are relative to the end of the v2 page header.
            let body = &page[HEADER..];
            let lower = short(&page, 20)?;
            let upper = short(&page, 22)?;
            ensure!(
                lower > 0 && lower.is_multiple_of(2) && lower <= upper && upper <= body.len(),
                "invalid LMDB page bounds"
            );
            let start = stack.len();
            for i in (0..lower).step_by(2) {
                let pos = short(body, i)?;
                ensure!(pos >= upper && pos + 8 <= body.len(), "invalid LMDB node");
                let node = &body[pos..];
                let key = node
                    .get(8..8 + short(node, 6)?)
                    .context("truncated LMDB key")?;
                if branch {
                    stack.push((long(node, 0)? & 0xffff_ffff_ffff, depth - 1));
                    continue;
                }
                ensure!(key > previous.as_slice(), "unordered LMDB keys");
                previous.clear();
                previous.extend_from_slice(key);
                let len = u32::from_le_bytes(word(node, 0)?) as usize;
                let data = &node[8 + key.len()..];
                let flags = short(node, 4)?;
                if flags == 1 {
                    // F_BIGDATA points to contiguous pages with a single header.
                    let first = long(data, 0)?;
                    let n = long(data, 16)?;
                    ensure!(
                        (2..=last).contains(&first)
                            && n <= last - first + 1
                            && n >= (HEADER + len).div_ceil(self.size) as u64
                            && (first..first + n).all(|p| seen.insert(p)),
                        "invalid LMDB overflow range"
                    );
                    pages[2] += n;
                    overflow.resize(HEADER + len, 0);
                    self.file
                        .read_exact_at(&mut overflow, first * self.size as u64)?;
                    ensure!(
                        long(&overflow, 0)? == first
                            && short(&overflow, 18)? == 4
                            && u64::from(u32::from_le_bytes(word(&overflow, 20)?)) == n,
                        "invalid LMDB overflow page"
                    );
                    visit(key, &overflow[HEADER..])?;
                } else {
                    ensure!(flags == 0, "unsupported LMDB node flags");
                    visit(key, data.get(..len).context("truncated LMDB value")?)?;
                }
                count += 1;
            }
            stack[start..].reverse();
        }
        ensure!(
            pages
                == [
                    long(&self.meta, 104)?,
                    long(&self.meta, 112)?,
                    long(&self.meta, 120)?
                ]
                && count == self.entries()?,
            "incomplete LMDB snapshot"
        );
        Ok(count)
    }
}

pub fn read_lmdb(path: &Path, visit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<u64> {
    Snapshot::open(path)?.read(visit)
}
