use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use core_runtime::logging;

pub fn requested(args: &[OsString]) -> bool {
    let name = std::env::args_os().next().unwrap_or_default();
    matches!(
        Path::new(&name).file_name().and_then(|n| n.to_str()),
        Some("xlogs" | "xerrors")
    ) || matches!(args, [cmd] if cmd == "xlogs" || cmd == "xerrors")
}

fn current(writer: bool) -> Result<File> {
    let dir = PathBuf::from(
        std::env::var_os("TACHYON_DATA_DIR").unwrap_or_else(|| "/var/lib/rw-node".into()),
    )
    .join("logs");
    if writer {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.permissions().mode() & 0o077 == 0,
        "expected private logs directory"
    );
    let file = File::options()
        .read(!writer)
        .append(writer)
        .create(writer)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("current"))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == uid
            && meta.nlink() == 1
            && meta.permissions().mode() & 0o077 == 0,
        "expected private log file"
    );
    Ok(file)
}

pub fn follow() -> Result<()> {
    // Follow the checked descriptor, including in-place truncation at rotation.
    let file = current(false).context("Rusty logs unavailable")?;
    Err(Command::new("tail")
        .args(["-n", "+1", "-f", "/proc/self/fd/0"])
        .stdin(file)
        .exec())
    .context("cannot run tail")
}

pub fn open() -> Result<logging::Writer> {
    logging::start(current(true)?).context("cannot start log writer")
}
