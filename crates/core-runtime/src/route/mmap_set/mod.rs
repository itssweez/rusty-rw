//! Memory-Mapped Rule-Sets (TSRS) and Incremental Delta Updates (TDLT).
//!
//! Provides zero-RAM rule matching by memory-mapping binary rule databases via `mmap(2)`
//! and applying small incremental diffs (50–300 KB) without re-downloading or re-parsing 40–80 MB files.

pub mod compiler;
pub mod delta;
pub mod format;
pub mod matcher;
pub mod mmap_io;

pub use compiler::RuleSetCompiler;
pub use delta::{DeltaBuilder, apply_delta};

use self::matcher::MmapView;
use self::mmap_io::MmapBuffer;
use crate::route::ConnContext;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MmapMode {
    #[default]
    Auto,
    Mmap,
    Memory,
}

impl MmapMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "mmap" => Some(Self::Mmap),
            "memory" | "ram" => Some(Self::Memory),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn should_use_mmap(self) -> bool {
        matches!(self, Self::Mmap)
    }
}

pub struct MmapRuleSet {
    buffer: MmapBuffer,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for MmapRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapRuleSet")
            .field("path", &self.path)
            .field("len", &self.buffer.len())
            .finish()
    }
}

impl MmapRuleSet {
    /// Open an existing .tsrs file from disk/tmpfs.
    pub fn open<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        Self::open_with_mode(path, MmapMode::Auto)
    }

    /// Open an existing .tsrs file with the specified MmapMode.
    pub fn open_with_mode<P: AsRef<Path>>(path: P, mode: MmapMode) -> std::io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        let buffer = if mode == MmapMode::Memory {
            let data = std::fs::read(&p)?;
            MmapBuffer::from_bytes(&data)
        } else {
            MmapBuffer::open(&p)?
        };
        if MmapView::parse(&buffer).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid TSRS binary rule-set header",
            ));
        }
        Ok(Self {
            buffer,
            path: Some(p),
        })
    }

    /// Construct directly from in-memory compiled bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let _ = MmapView::parse(bytes)?;
        let buffer = MmapBuffer::from_bytes(bytes);
        Some(Self { buffer, path: None })
    }

    /// View into the parsed tables.
    #[inline]
    pub fn view(&self) -> MmapView<'_> {
        MmapView::parse(&self.buffer).expect("already validated during creation")
    }

    #[inline]
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.view().matches(ctx)
    }

    #[inline]
    pub fn rule_count(&self) -> usize {
        self.view().rule_count()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.buffer
    }
}
