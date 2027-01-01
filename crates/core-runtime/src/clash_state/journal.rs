//! Linux traffic accounting. MAP_SHARED survives a process exit, including
//! SIGKILL. A reset fills the inactive bank before the HTTP response is flushed.
//! No fsync in the relay path: this protects process restarts, not power loss.
use super::{ConnMeta, Disabled, Stats};
use anyhow::{Result, ensure};
use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::num::Wrapping;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::*};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;

const PAGE: usize = 1024 * 1024;
const PENDING: u64 = 1 << 63;
type Key = (Option<String>, Option<String>, Option<String>);
type Rows = HashMap<Key, Arc<Row>>;
static LOG: OnceLock<Log> = OnceLock::new();

// Offline import on the migration script's staging copy only. The LMDB
// transaction identifies which side of a supervisor reset was already saved.
pub fn import_traffic(root: &Path, input: impl io::Read) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bytes {
        uplink: u64,
        downlink: u64,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pending {
        batch: String,
        users: Vec<(String, Bytes)>,
        inbounds: Vec<(String, Bytes)>,
        outbounds: Vec<(String, Bytes)>,
    }
    ensure!(
        root.file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|s| s.contains(".import-"))
            && root.join("traffic/data.mdb").is_file(),
        "expected staging copy of traffic LMDB"
    );
    let pending: Option<Pending> = serde_json::from_reader(input)?;
    let log = Log::open(&root.join("traffic/core.counters"))?;
    let state = log.header().load(Acquire);
    let id = state & !PENDING;
    let mut bank = id;
    if state != id && !pending.as_ref().is_some_and(|p| p.batch == id.to_string()) {
        bank ^= 1;
    }
    if let Some(data) = pending {
        ensure!(data.batch.parse::<u64>()? < PENDING, "invalid batch");
        for (index, entries) in [data.users, data.inbounds, data.outbounds]
            .into_iter()
            .enumerate()
        {
            let mut names = std::collections::HashSet::new();
            for (tag, bytes) in entries {
                ensure!(
                    !tag.is_empty() && names.insert(tag.clone()),
                    "invalid pending tag"
                );
                if bytes.uplink == 0 && bytes.downlink == 0 {
                    continue;
                }
                let key = match index {
                    0 => (Some(tag), None, None),
                    1 => packet_key(&tag, true),
                    _ => packet_key(&tag, false),
                };
                let mut rows = log.rows(&key);
                if !rows.contains_key(&key) {
                    let row = log
                        .storage
                        .as_ref()
                        .unwrap()
                        .allocator()
                        .allocate(&key, None)?;
                    rows.insert(key.clone(), row);
                }
                let record = rows[&key].data();
                for (dir, count) in [bytes.uplink, bytes.downlink].into_iter().enumerate() {
                    record.raw[dir][0].fetch_add(count, Relaxed);
                }
            }
        }
    }
    log.header().store(bank, Release);
    log.storage.as_ref().unwrap().allocator().file.sync_all()?;
    Ok(())
}

pub fn open_traffic(path: &Path) -> Result<()> {
    let log = Log::open(path)?;
    ensure!(
        log.header().load(Acquire) & PENDING == 0,
        "unresolved legacy traffic batch, migrate with its LMDB"
    );
    install(log)
}

// Sleep until the first allocation failure. Retry at most once per second,
// even if the core is stopped and no panel is polling.
pub async fn recover_traffic() {
    let Some(storage) = &log().storage else {
        return;
    };
    loop {
        storage.retry.notified().await;
        while storage.pending.load(Acquire) != 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // The initial allocation failure was already logged.
            if let Err(e) = tokio::task::spawn_blocking(|| log().persist()).await {
                eprintln!("traffic journal recovery task failed: {e}");
            }
        }
    }
}

pub fn persist_traffic() {
    if let Err(e) = log().persist() {
        eprintln!("traffic journal still unavailable at shutdown, unread counters at risk: {e}");
    }
}

fn install(log: Log) -> Result<()> {
    ensure!(LOG.set(log).is_ok(), "traffic journal already open");
    Ok(())
}

// Library tests can relay traffic without opening a persistent journal.
fn log() -> &'static Log {
    LOG.get_or_init(Log::default)
}

pub(super) fn attach(meta: &ConnMeta, blocked: bool) -> Writer {
    // A finalRules block keeps the route for policy and rechecks but sends no bytes.
    let key = (
        meta.user().map(str::to_owned),
        meta.context.as_ref().and_then(|c| c.inbound.clone()),
        meta.exit()
            .filter(|tag| !blocked && !tag.is_empty())
            .map(|tag| super::report_tag(meta.context.as_deref(), tag)),
    );
    log().writer(key)
}

// Ordinary relay rows never have an empty user or outbound tag. Reserve these
// keys for socket counters which do not contribute a second time to payload totals.
fn packet_key(tag: &str, inbound: bool) -> Key {
    if inbound {
        (None, Some(tag.to_owned()), Some(String::new()))
    } else {
        (Some(String::new()), None, Some(tag.to_owned()))
    }
}

pub(crate) fn packets(tag: &str, inbound: bool) -> Writer {
    log().writer(packet_key(tag, inbound))
}

pub enum Group {
    Users,
    Inbounds(Option<String>),
    Outbounds(Option<String>),
    Combined,
}

impl Group {
    fn select(&self, inbound: Option<&str>, outbound: Option<&str>) -> [bool; 4] {
        match self {
            Self::Users => [false, true, false, false],
            Self::Inbounds(tag) => [
                false,
                false,
                tag.is_none() || tag.as_deref() == inbound,
                false,
            ],
            Self::Outbounds(tag) => [
                false,
                false,
                false,
                tag.is_none() || tag.as_deref() == outbound,
            ],
            Self::Combined => [false, false, true, true],
        }
    }
}

// One caller owns the inactive bank until HTTP flush or cancellation. The
// active bank remains authoritative even if the process dies during a write.
pub fn snapshot(group: &Group, reset: bool) -> (Stats, Option<u64>) {
    let mut stats = Stats::default();
    let next = log().collect(&mut stats, reset, group);
    (stats, next)
}

pub fn commit(bank: u64) {
    let log = log();
    log.header().store(bank, Release);
}

pub(crate) struct Writer {
    row: Arc<Row>,
    mask: AtomicU8,
}

impl Writer {
    pub(super) fn configure(&self, d: Disabled) {
        let external = (u8::from(d.external_inbound) << 1) | (u8::from(d.external_outbound) << 2);
        let up = external | u8::from(d.user_up);
        let down = external | u8::from(d.user_down);
        self.mask.store(up | (down << 4), Relaxed);
    }

    #[inline]
    pub(crate) fn add(&self, down: bool, bytes: u64) {
        let dir = usize::from(down);
        let mask = (self.mask.load(Relaxed) >> (dir * 4)) & 7;
        let add = |record: &Record| {
            record.raw[dir][usize::from(mask)].fetch_add(bytes, Relaxed);
        };
        if let Row::Volatile(temp) = &*self.row {
            let next = temp.next.lock().unwrap();
            add(next.as_deref().map_or(&temp.record, Row::data));
        } else {
            add(self.row.data());
        }
    }
}

// One increment records the exact policy at the time of transfer, even if a
// new policy is applied before the next poll. Mapped writers never take a lock.
#[repr(C)]
#[derive(Default)]
struct Record {
    // High 32 bits are allocated bytes, low 32 bits are the JSON key length.
    // A nonzero size with an empty key denotes a reusable row.
    layout: AtomicU64,
    // Keep the on-disk layout. WireGuard counts packets at the socket.
    raw: [[AtomicU64; 8]; 2],
    bank: [[[AtomicU64; 4]; 2]; 2],
}

impl Record {
    fn counters(&self) -> impl Iterator<Item = &AtomicU64> {
        self.raw
            .iter()
            .flatten()
            .chain(self.bank.iter().flatten().flatten())
    }

    fn totals(&self, dir: usize) -> [u64; 4] {
        // Sample each mask once. Bits 1, 2 and 4 exclude user, inbound and
        // outbound respectively. Keep the sums branchless even under -Oz.
        let load = |mask: usize| Wrapping(self.raw[dir][mask].load(Relaxed));
        let all = load(0);
        let no_user = load(1);
        let no_in = load(2);
        let no_out = load(4);
        let in_only = load(5);
        let user_only = load(6);
        let outbound = all + no_user + no_in + load(3);
        let inbound = all + no_user + no_out + in_only;
        let user = all + no_in + no_out + user_only;
        let total = outbound + no_out + in_only + user_only + load(7);
        [total.0, user.0, inbound.0, outbound.0]
    }
}

struct Page(*mut u8);

// SAFETY: the exclusively locked file only grows. Mapping addresses are
// stable, counters are atomic, and only Log mutates unpublished rows.
unsafe impl Send for Page {}
unsafe impl Sync for Page {}

impl Drop for Page {
    fn drop(&mut self) {
        // SAFETY: no rows can outlive their Arc<Page>.
        unsafe {
            libc::munmap(self.0.cast(), PAGE);
        }
    }
}

impl Page {
    fn map(file: &File, offset: u64, grow: bool) -> io::Result<Arc<Self>> {
        let offset = libc::off_t::try_from(offset).map_err(io::Error::other)?;
        let fd = file.as_raw_fd();
        // SAFETY: reserve backing storage before any shared page is touched.
        unsafe {
            if grow {
                let rc = libc::posix_fallocate(fd, offset, PAGE as _);
                if rc != 0 {
                    return Err(io::Error::from_raw_os_error(rc));
                }
            }
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                offset,
            );
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Arc::new(Self(ptr.cast())))
        }
    }

    fn header(&self) -> &AtomicU64 {
        // SAFETY: the first aligned word is reserved for the published bank.
        unsafe { &*self.0.cast() }
    }

    fn record(&self, offset: usize) -> &Record {
        assert!(offset.is_multiple_of(8) && offset <= PAGE - size_of::<Record>());
        // SAFETY: the checked, aligned range consists only of atomic words.
        unsafe { &*self.0.add(offset).cast() }
    }
}

#[derive(Clone)]
struct Space {
    page: Arc<Page>,
    offset: usize,
    size: usize,
}

impl Space {
    fn init(&self, key: &[u8], source: Option<&Record>) {
        let record = self.page.record(self.offset);
        if let Some(source) = source {
            // A reset may still be awaiting HTTP flush. Publish both banks
            // and raw bytes together, before making the key visible on restart.
            for (dst, src) in record.counters().zip(source.counters()) {
                dst.store(src.load(Relaxed), Relaxed);
            }
        } else {
            for n in record.counters() {
                n.store(0, Relaxed);
            }
        }
        assert!(size_of::<Record>() + key.len() <= self.size);
        // SAFETY: Log has exclusive access to this free range, no writer
        // holds a reference and the key is published only after the copy.
        unsafe {
            std::ptr::copy_nonoverlapping(
                key.as_ptr(),
                self.page.0.add(self.offset + size_of::<Record>()),
                key.len(),
            );
        }
        record
            .layout
            .store((self.size as u64) << 32 | key.len() as u64, Release);
    }
}

#[derive(Default)]
struct Temporary {
    record: Record,
    // Existing writers keep the mapped row alive until their last update.
    next: Mutex<Option<Arc<Row>>>,
}

enum Row {
    Mapped(Space),
    // No persistent journal or key too large for a journal page.
    Memory(Box<Record>),
    // Keep service and accounting available on a full disk. Report the
    // durability failure instead of silently losing the new group's traffic.
    Volatile(Box<Temporary>),
}

impl Row {
    fn data(&self) -> &Record {
        match self {
            Self::Mapped(s) => s.page.record(s.offset),
            Self::Memory(r) => r,
            Self::Volatile(r) => &r.record,
        }
    }
}

struct Log {
    storage: Option<Storage>,
    header: AtomicU64,
    hash: RandomState,
    // About 390 rows per lock at 50k users, no per-shard file or page.
    shards: [Mutex<Rows>; 128],
}

impl Default for Log {
    fn default() -> Self {
        Self {
            storage: None,
            header: AtomicU64::new(0),
            hash: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        }
    }
}

struct Storage {
    first: Arc<Page>,
    allocator: Mutex<Allocator>,
    pending: AtomicUsize,
    retry: Notify,
}

impl Storage {
    fn allocator(&self) -> std::sync::MutexGuard<'_, Allocator> {
        self.allocator.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Allocator {
    file: File,
    end: u64,
    tail: Arc<Page>,
    next: usize,
    free: HashMap<usize, Vec<Space>>,
}

impl Log {
    fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.try_lock()?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
            "expected private traffic journal"
        );
        let size = metadata.len();
        ensure!(size % PAGE as u64 == 0, "truncated traffic journal");
        let first = Page::map(&file, 0, size == 0)?;
        let mut storage = Allocator {
            file,
            end: size.max(PAGE as u64),
            tail: first.clone(),
            next: 8,
            free: HashMap::new(),
        };
        let mut log = Self::default();
        for start in (0..size).step_by(PAGE) {
            if start != 0 {
                storage.tail = Page::map(&storage.file, start, false)?;
                storage.next = 0;
            }
            while storage.next + size_of::<Record>() <= PAGE {
                let layout = storage.tail.record(storage.next).layout.load(Acquire);
                if layout == 0 {
                    break;
                }
                let span = (layout >> 32) as usize;
                let len = layout as u32 as usize;
                ensure!(
                    span.is_power_of_two()
                        && span <= PAGE - storage.next
                        && span >= size_of::<Record>()
                        && len <= span - size_of::<Record>(),
                    "invalid traffic journal row"
                );
                let space = Space {
                    page: storage.tail.clone(),
                    offset: storage.next,
                    size: span,
                };
                if len == 0 {
                    storage.free.entry(span).or_default().push(space);
                } else {
                    // SAFETY: the validated key stays within this row. No writers exist yet.
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            storage.tail.0.add(storage.next + size_of::<Record>()),
                            len,
                        )
                    };
                    let key = serde_json::from_slice(bytes)?;
                    let mut rows = log.rows(&key);
                    ensure!(
                        rows.insert(key, Arc::new(Row::Mapped(space))).is_none(),
                        "duplicate traffic key"
                    );
                }
                storage.next += span;
            }
        }
        log.storage = Some(Storage {
            first,
            allocator: Mutex::new(storage),
            pending: AtomicUsize::new(0),
            retry: Notify::new(),
        });
        Ok(log)
    }
}

impl Allocator {
    fn allocate(&mut self, key: &Key, source: Option<&Temporary>) -> Result<Arc<Row>> {
        let key = serde_json::to_vec(key)?;
        ensure!(
            key.len() <= PAGE - size_of::<Record>(),
            "traffic key too large"
        );
        let size = (size_of::<Record>() + key.len()).next_power_of_two();
        let space = if let Some(slot) = self.free.get_mut(&size).and_then(Vec::pop) {
            slot
        } else {
            if self.next + size > PAGE {
                // Retry the same page if mmap failed after fallocate.
                self.tail = Page::map(&self.file, self.end, true)?;
                self.end += PAGE as u64;
                self.next = 0;
            }
            self.next += size;
            Space {
                page: self.tail.clone(),
                offset: self.next - size,
                size,
            }
        };
        // Only freeze temporary writers for the copy, never during fallocate.
        let next = source.map(|temp| temp.next.lock().unwrap());
        space.init(&key, source.map(|temp| &temp.record));
        let row = Arc::new(Row::Mapped(space));
        if let Some(mut slot) = next {
            *slot = Some(row.clone());
        }
        Ok(row)
    }
}

impl Log {
    fn rows(&self, key: &Key) -> std::sync::MutexGuard<'_, Rows> {
        let index = self.hash.hash_one(key) as usize % self.shards.len();
        self.shards[index].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn writer(&self, key: Key) -> Writer {
        let mut rows = self.rows(&key);
        let row = if let Some(row) = rows.get(&key) {
            row.clone()
        } else {
            let row = match &self.storage {
                Some(storage) => storage
                    .allocator()
                    .allocate(&key, None)
                    .unwrap_or_else(|err| {
                        let retry = err.is::<io::Error>();
                        if !retry || storage.pending.fetch_add(1, Release) == 0 {
                            crate::logging::error(format_args!(
                                "traffic journal unavailable for new counter: {err}"
                            ));
                            if !retry {
                                return Arc::new(Row::Memory(Box::default()));
                            }
                            storage.retry.notify_one();
                        }
                        Arc::new(Row::Volatile(Box::default()))
                    }),
                None => Arc::new(Row::Memory(Box::default())),
            };
            rows.insert(key, row.clone());
            row
        };
        Writer {
            row,
            mask: AtomicU8::new(0),
        }
    }

    fn header(&self) -> &AtomicU64 {
        self.storage
            .as_ref()
            .map_or(&self.header, |s| s.first.header())
    }

    fn persist(&self) -> Result<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        if storage.pending.load(Acquire) == 0 {
            return Ok(());
        }
        // Polls and new writers share the shard lock. Live writers issued
        // before the swap follow Temporary::next to the same mapped row.
        for shard in &self.shards {
            let mut rows = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (key, row) in rows.iter_mut() {
                if let Row::Volatile(temp) = &**row {
                    *row = storage.allocator().allocate(key, Some(temp))?;
                    if storage.pending.fetch_sub(1, Release) == 1 {
                        crate::logging::warn(format_args!("traffic journal recovered"));
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn collect(&self, stats: &mut Stats, reset: bool, group: &Group) -> Option<u64> {
        let id = self.header().load(Acquire);
        let current = (id & 1) as usize;
        let mut retain = |(user, inbound, outbound): &Key, row: &mut Arc<Row>| {
            // Check before sampling. The final writer may finish during this poll.
            let idle = Arc::get_mut(row).is_some();
            let data = row.data();
            let exit = outbound
                .as_deref()
                .map(|tag| tag.strip_prefix(crate::route::panel::WATCH).unwrap_or(tag));
            let selected = group.select(inbound.as_deref(), exit);
            let keys = [user.as_deref(), inbound.as_deref(), exit];
            let mut unread = false;
            let mut delta = [[0; 4]; 2];
            for (dir, amounts) in delta.iter_mut().enumerate() {
                let totals = data.totals(dir);
                for (i, total) in totals.into_iter().enumerate() {
                    let previous = data.bank[current][dir][i].load(Relaxed);
                    if selected[i] {
                        amounts[i] = total.wrapping_sub(previous);
                    }
                    if reset {
                        let next = if selected[i] || i == 0 {
                            total
                        } else {
                            previous
                        };
                        data.bank[current ^ 1][dir][i].store(next, Relaxed);
                    }
                    // A partial reset must not reclaim a row owed to another group.
                    if i != 0 && total != previous && keys[i - 1].is_some_and(|tag| !tag.is_empty())
                    {
                        unread = true;
                    }
                }
            }
            let [up, down] = delta;
            if !unread {
                if idle {
                    if let Some(storage) = &self.storage {
                        let Row::Mapped(space) = &**row else {
                            if matches!(&**row, Row::Volatile(_)) {
                                storage.pending.fetch_sub(1, Release);
                            }
                            return false;
                        };
                        data.layout.store((space.size as u64) << 32, Release);
                        let mut allocator = storage.allocator();
                        allocator
                            .free
                            .entry(space.size)
                            .or_default()
                            .push(space.clone());
                    }
                    return false;
                }
                return true;
            }
            for (i, key, map) in [
                (1, keys[0], &mut stats.users),
                (2, keys[1], &mut stats.inbounds),
                (3, keys[2], &mut stats.outbounds),
            ] {
                if let Some(tag) = key
                    && !tag.is_empty()
                    && (up[i] != 0 || down[i] != 0)
                {
                    // Many users share the same two tags. Only allocate those
                    // strings on first use, keeping a single lookup for users.
                    if i != 1
                        && let Some(counter) = map.get_mut(tag)
                    {
                        counter.add(up[i], down[i]);
                    } else {
                        map.entry(tag.to_owned()).or_default().add(up[i], down[i]);
                    }
                }
            }
            true
        };
        // POLLS serializes resets through commit. New rows in visited shards
        // start with both banks zero, so either outcome preserves their bytes.
        for shard in &self.shards {
            let mut rows = shard.lock().unwrap_or_else(|e| e.into_inner());
            rows.retain(&mut retain);
        }
        reset.then_some(id ^ 1)
    }
}
