pub mod reports;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use core_runtime::clash_state;

pub fn open() -> Result<()> {
    let root = PathBuf::from(
        std::env::var_os("TACHYON_DATA_DIR").unwrap_or_else(|| "/var/lib/rw-node".into()),
    );
    let dir = root.join("traffic");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        "expected private traffic directory"
    );
    ensure!(
        !dir.join("data.mdb").try_exists()?,
        "migrate traffic LMDB before starting Rusty"
    );
    clash_state::open_traffic(&dir.join("core.counters")).context("open traffic/core.counters")?;
    reports::open(&root)
}
