use std::collections::VecDeque;
use std::fs;
use std::io::{BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

const LIMIT: usize = core_runtime::clash_state::FLIGHT_PAGE;

struct Reports {
    dir: PathBuf,
    pages: Mutex<VecDeque<(usize, usize)>>,
    count: AtomicUsize,
    collecting: tokio::sync::Mutex<()>,
}

static REPORTS: OnceLock<Reports> = OnceLock::new();

fn private_dir(dir: &Path) -> Result<bool> {
    let meta = match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        "expected private torrent-reports directory"
    );
    Ok(true)
}

pub fn open(root: &Path) -> Result<()> {
    let dir = root.join("torrent-reports");
    let mut pages = VecDeque::new();
    if private_dir(&dir)? {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o077 == 0,
                "expected private report page"
            );
            let name = entry.file_name();
            if name == ".writing" {
                // Incomplete page left by a process exit before publication.
                fs::remove_file(entry.path())?;
                continue;
            }
            let (first, len) = name
                .to_str()
                .and_then(|s| s.strip_suffix(".json"))
                .and_then(|s| s.split_once('-'))
                .context("unexpected torrent-reports file, migrate LMDB first")?;
            let first = first.parse::<usize>()?;
            let len = len.parse::<usize>()?;
            ensure!(
                (1..=LIMIT).contains(&len) && name == format!("{first}-{len}.json").as_str(),
                "invalid report page"
            );
            pages.push_back((first, len));
        }
    }
    pages.make_contiguous().sort_unstable();
    let start = pages.front().map_or(0, |p| p.0);
    let mut next = start;
    for &(first, len) in &pages {
        ensure!(first == next, "missing or overlapping report page");
        next = first.checked_add(len).context("invalid report count")?;
    }
    let reports = Reports {
        dir,
        pages: Mutex::new(pages),
        count: AtomicUsize::new(next - start),
        collecting: tokio::sync::Mutex::new(()),
    };
    ensure!(REPORTS.set(reports).is_ok(), "report storage already open");
    Ok(())
}

pub fn count() -> usize {
    REPORTS.get().map_or(0, |r| r.count.load(Ordering::Relaxed))
}

pub fn append(page: &[Value]) -> Result<()> {
    let reports = REPORTS.get().context("missing report storage")?;
    let len = page.len();
    ensure!((1..=LIMIT).contains(&len), "invalid report page size");
    if !private_dir(&reports.dir)? {
        fs::DirBuilder::new().mode(0o700).create(&reports.dir)?;
    }
    let temp = reports.dir.join(".writing");
    let file = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    let save = || -> Result<()> {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, page)?;
        writer.flush()?;
        writer.get_ref().sync_data()?;
        let mut pages = reports.pages.lock().unwrap();
        let first = pages.back().map_or(0, |(first, len)| first + len);
        first.checked_add(len).context("invalid report count")?;
        fs::rename(&temp, reports.dir.join(format!("{first}-{len}.json")))?;
        pages.push_back((first, len));
        reports.count.fetch_add(len, Ordering::Relaxed);
        Ok(())
    };
    if let Err(e) = save() {
        let _ = fs::remove_file(temp);
        return Err(e);
    }
    Ok(())
}

pub fn collect() -> Result<(Value, impl FnOnce() + Send + 'static)> {
    let mut result = json!({"reports":[]});
    // Lease just the selected pages. New reports can arrive during delivery.
    let mut batch = None;
    if let Some(reports) = REPORTS.get()
        && let Ok(lease) = reports.collecting.try_lock()
    {
        let mut total = 0;
        let pages: Vec<_> = reports
            .pages
            .lock()
            .unwrap()
            .iter()
            .copied()
            .take_while(|(_, len)| {
                total += len;
                total <= LIMIT
            })
            .collect();
        let mut items = Vec::new();
        for &(first, len) in &pages {
            let path = reports.dir.join(format!("{first}-{len}.json"));
            let file = fs::File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            let page: Vec<Value> = serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(
                page.len() == len
                    && page.iter().all(|item| {
                        item["actionReport"].is_object() && item["xrayReport"].is_object()
                    }),
                "invalid report page contents"
            );
            items.extend(page);
        }
        result["reports"] = Value::Array(items);
        batch = Some((reports, lease, pages));
    }
    Ok((result, move || {
        if let Some((reports, _lease, batch)) = batch {
            let mut pages = reports.pages.lock().unwrap();
            for (first, len) in batch {
                if let Err(e) = fs::remove_file(reports.dir.join(format!("{first}-{len}.json"))) {
                    eprintln!("Failed to acknowledge Torrent Blocker reports: {e}");
                    break;
                }
                pages.pop_front();
                reports.count.fetch_sub(len, Ordering::Relaxed);
            }
        }
    }))
}
