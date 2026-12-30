// Offline conversion of a stopped Tachyon node. Keep the original volume for rollback.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use rmpv::Value as Msg;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, renameat_with};
use rusty_data::{numeric_key, read_lmdb};
use serde_json::{Map, Value};
use time::OffsetDateTime;

const MAX_SAFE: u64 = (1 << 53) - 1;

// MessagePack timestamps are seconds, 30-bit nanos + 34-bit seconds, or nanos + i64 seconds.
fn date(data: &[u8]) -> Result<Value> {
    let (sec, nanos) = match data.len() {
        4 => (u32::from_be_bytes(data.try_into()?) as i64, 0),
        8 => {
            let bits = u64::from_be_bytes(data.try_into()?);
            ((bits & ((1 << 34) - 1)) as i64, (bits >> 34) as u32)
        }
        12 => (
            i64::from_be_bytes(data[4..].try_into()?),
            u32::from_be_bytes(data[..4].try_into()?),
        ),
        _ => bail!("Invalid timestamp"),
    };
    let t = OffsetDateTime::from_unix_timestamp(sec)?.replace_nanosecond(nanos)?;
    Ok(format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        t.date(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
    .into())
}

// lmdb-js uses msgpackr records. Each value carries its own field tables.
// The first object defines its keys with fixext1 'r', later objects reuse its id.
#[derive(Default)]
struct Records(Vec<Vec<String>>);

impl Records {
    fn value(&mut self, input: &mut &[u8], depth: usize, timestamp: bool) -> Result<Value> {
        ensure!(depth <= 8, "Unexpected nesting in LMDB value");
        let tag = *input.first().context("Truncated LMDB value")?;
        if timestamp {
            let Msg::Ext(-1, data) = rmpv::decode::read_value(input)? else {
                bail!("Expected report timestamp");
            };
            return date(&data);
        }
        if matches!(tag, 0x90..=0x9f | 0xdc | 0xdd) {
            let len = rmp::decode::read_array_len(input)? as usize;
            ensure!(len <= input.len(), "Truncated array");
            let mut array = Vec::new();
            for _ in 0..len {
                array.push(self.value(input, depth + 1, false)?);
            }
            return Ok(Value::Array(array));
        }
        if matches!(tag, 0xd4 | 0x40..=0x7f) {
            let id = if tag == 0xd4 {
                let [0xd4, b'r', id, rest @ ..] = *input else {
                    bail!("Invalid record header")
                };
                ensure!(
                    usize::from(*id) == 64 + self.0.len() && *id < 128,
                    "Invalid record id"
                );
                *input = rest;
                let count = rmp::decode::read_array_len(input)?;
                let mut keys = Vec::new();
                for _ in 0..count {
                    let Msg::String(key) = rmpv::decode::read_value(input)? else {
                        bail!("Invalid key")
                    };
                    keys.push(key.into_str().context("Invalid field name")?);
                }
                self.0.push(keys);
                *id
            } else {
                *input = &input[1..];
                tag
            };
            let index = usize::from(id - 64);
            let len = self.0.get(index).context("Unknown record")?.len();
            let mut obj = Map::new();
            for i in 0..len {
                let key = self.0[index][i].clone();
                let timestamp = matches!(key.as_str(), "processedAt" | "willUnblockAt");
                let field = self.value(input, depth + 1, timestamp)?;
                ensure!(obj.insert(key, field).is_none(), "Duplicate field");
            }
            return Ok(Value::Object(obj));
        }
        Ok(match rmpv::decode::read_value(input)? {
            Msg::Nil => Value::Null,
            Msg::Boolean(b) => b.into(),
            Msg::String(s) => s.into_str().context("Invalid UTF-8")?.into(),
            Msg::Integer(n) => n.as_i64().context("Unsafe number")?.into(),
            // msgpackr writes JS integers above u32::MAX as doubles.
            Msg::F64(n) if n.fract() == 0. && n.abs() <= MAX_SAFE as f64 => (n as i64).into(),
            Msg::F64(n) if n.is_finite() => n.into(),
            _ => bail!("Unexpected MessagePack value"),
        })
    }
}

fn decode(mut data: &[u8]) -> Result<Value> {
    let value = Records::default().value(&mut data, 0, false)?;
    ensure!(data.is_empty(), "Trailing MessagePack data");
    Ok(value)
}

fn pending(traffic: &Path) -> Result<Value> {
    let mut pending = Value::Null;
    read_lmdb(&traffic.join("data.mdb"), |key, data| {
        ensure!(
            key == b"pending" && pending.is_null(),
            "Unexpected traffic key"
        );
        pending = decode(data)?;
        for group in ["users", "inbounds", "outbounds"] {
            for pair in pending[group]
                .as_array()
                .context("Invalid pending traffic")?
            {
                for dir in ["uplink", "downlink"] {
                    ensure!(
                        pair[1][dir].as_u64().is_some_and(|n| n <= MAX_SAFE),
                        "Unsafe traffic counter"
                    );
                }
            }
        }
        Ok(())
    })?;
    Ok(pending)
}

fn flush(output: &Path, next: u64, page: &mut Vec<Value>) -> Result<()> {
    let count = page.len();
    if count > 0 {
        let path = output.join(format!("{}-{count}.json", next - count as u64));
        let mut file = BufWriter::new(File::create_new(path)?);
        serde_json::to_writer(&mut file, page)?;
        file.flush()?;
        page.clear();
    }
    Ok(())
}

fn export_reports(dir: &Path) -> Result<()> {
    let reports = dir.join("torrent-reports");
    if !reports.try_exists()? {
        return Ok(());
    }
    let output = dir.join("reports-import");
    fs::create_dir(&output)?;
    let mut next = None;
    let mut page = Vec::new();
    read_lmdb(&reports.join("data.mdb"), |key, data| {
        let offset = numeric_key(key)?;
        ensure!(next.is_none_or(|n| n == offset), "Invalid report offset");
        let Value::Array(values) = decode(data)? else {
            bail!("Invalid report page")
        };
        ensure!((1..=1024).contains(&values.len()), "Invalid report page");
        for report in &values {
            let action = &report["actionReport"];
            let xray = &report["xrayReport"];
            ensure!(
                action["userId"].is_string()
                    && action["processedAt"].is_string()
                    && action["willUnblockAt"].is_string()
                    && xray["ts"].is_number()
                    && xray["destination"].is_string()
                    && xray["network"].is_string(),
                "Invalid Torrent Blocker report"
            );
        }
        // The old collector returns whole Flight pages up to 1024 reports.
        if page.len() + values.len() > 1024 {
            flush(&output, offset, &mut page)?;
        }
        next = Some(offset + values.len() as u64);
        page.extend(values);
        Ok(())
    })?;
    flush(&output, next.unwrap_or_default(), &mut page)?;
    let archive = dir.join("torrent-reports.lmdb");
    ensure!(!archive.try_exists()?, "Report archive already exists");
    fs::rename(&reports, archive)?;
    fs::rename(output, reports)?;
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = to.join(entry.file_name());
        if kind.is_dir() {
            fs::create_dir(&path)?;
            copy_tree(&entry.path(), &path)?;
        } else if kind.is_file() {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(OFlags::NOFOLLOW.bits() as i32)
                .open(entry.path())?;
            io::copy(&mut file, &mut File::create_new(path)?)?;
        } else {
            bail!(
                "Unexpected link or special file: {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn migrate(dir: &Path, rusty: &Path) -> Result<()> {
    let traffic = dir.join("traffic");
    let pending = pending(&traffic)?;
    export_reports(dir)?;
    let mut child = Command::new(rusty.canonicalize()?)
        .arg("import-traffic")
        .env("TACHYON_DATA_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = BufWriter::new(child.stdin.take().unwrap());
    let write = serde_json::to_writer(&mut pipe, &pending)
        .map_err(io::Error::other)
        .and_then(|_| pipe.flush());
    drop(pipe);
    let response = child.wait_with_output()?;
    ensure!(
        response.status.success()
            && std::str::from_utf8(&response.stdout)?.trim() == "traffic imported",
        "Missing import confirmation"
    );
    write?;
    fs::remove_file(traffic.join("data.mdb"))?;
    let lock = traffic.join("lock.mdb");
    if lock.try_exists()? {
        fs::remove_file(lock)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [source, destination, rusty] = args.as_slice() else {
        bail!("Usage: migrate-traffic OLD_DATA_DIR NEW_DATA_DIR RUSTY");
    };
    // This single-threaded tool creates private files only.
    rustix::process::umask(Mode::from_raw_mode(0o077));
    ensure!(
        fs::symlink_metadata(source)?.is_dir(),
        "Expected a source directory"
    );
    let from = fs::canonicalize(source)?;
    let dest = std::path::absolute(destination)?;
    let parent = dest
        .parent()
        .context("Invalid destination")?
        .canonicalize()?;
    let to = parent.join(dest.file_name().context("Invalid destination")?);
    ensure!(!to.starts_with(&from), "Destination must be outside source");
    ensure!(
        matches!(to.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound),
        "Destination already exists"
    );
    let traffic = from.join("traffic");
    ensure!(
        traffic.symlink_metadata()?.is_dir(),
        "Expected old traffic directory"
    );
    let journal = traffic.join("core.counters");
    let old = match journal.symlink_metadata() {
        Ok(meta) => {
            ensure!(meta.is_file(), "Expected regular core.counters");
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(if old { &journal } else { &from })?;
    lock.try_lock().context("flock on source failed")?;
    let stage = tempfile::Builder::new()
        .prefix(".import-")
        .tempdir_in(&parent)?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
    copy_tree(&from, stage.path())?;
    migrate(stage.path(), Path::new(rusty))?;
    ensure!(
        old || !journal.try_exists()?,
        "Source core started during migration"
    );
    renameat_with(CWD, stage.path(), CWD, &to, RenameFlags::NOREPLACE)?;
    let _ = stage.keep();
    Ok(())
}
