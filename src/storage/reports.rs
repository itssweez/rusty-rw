use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use tokio::sync::Mutex;

struct Reports {
    dir: PathBuf,
    pages: Mutex<VecDeque<(usize, usize)>>,
    count: AtomicUsize,
}

static REPORTS: OnceLock<Reports> = OnceLock::new();

pub fn open(root: &Path) -> Result<()> {
    let dir = root.join("torrent-reports");
    let mut pages = VecDeque::new();
    match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(meta) => ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "expected private torrent-reports directory"
        ),
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "expected private report page"
        );
        let name = entry.file_name();
        let (first, len) = name
            .to_str()
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.split_once('-'))
            .context("unexpected torrent-reports file, migrate LMDB first")?;
        let first = first.parse::<usize>()?;
        let len = len.parse::<usize>()?;
        ensure!(
            (1..=1024).contains(&len) && name == format!("{first}-{len}.json").as_str(),
            "invalid report page"
        );
        pages.push_back((first, len));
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
    };
    ensure!(REPORTS.set(reports).is_ok(), "report storage already open");
    Ok(())
}

pub fn count() -> usize {
    REPORTS.get().map_or(0, |r| r.count.load(Ordering::Relaxed))
}

pub fn collect() -> Result<(Value, impl FnOnce() + Send + 'static)> {
    let mut result = json!({"reports":[]});
    // Migration packs whole Flight pages into one file per HTTP batch. A dropped
    // response releases the lease, and only a completed write unlinks the file.
    let mut batch = None;
    if let Some(reports) = REPORTS.get()
        && let Ok(pages) = reports.pages.try_lock()
        && let Some(&(first, len)) = pages.front()
    {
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
        result["reports"] = Value::Array(page);
        batch = Some((reports, pages, path, len));
    }
    Ok((result, move || {
        if let Some((reports, mut pages, path, len)) = batch {
            if let Err(e) = fs::remove_file(path) {
                eprintln!("Failed to acknowledge Torrent Blocker reports: {e}");
                return;
            }
            pages.pop_front();
            reports.count.fetch_sub(len, Ordering::Relaxed);
        }
    }))
}
