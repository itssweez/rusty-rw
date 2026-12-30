//! Linux supervisor accounting. MAP_SHARED survives a process exit, including
//! SIGKILL. A reset fills the inactive bank before publishing its batch id.
//! No fsync in the relay path: this protects process restarts, not power loss.
use super::{ConnMeta, Disabled, Stats};
use anyhow::{Result, ensure};
use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering::*};
use std::sync::{Arc, Mutex, OnceLock};

const PAGE: usize = 1024 * 1024;
const PENDING: u64 = 1 << 63;
type Key = (Option<String>, Option<String>, Option<String>);
static LOG: OnceLock<Mutex<Log>> = OnceLock::new();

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
    let mut log = Log::open(&root.join("traffic/core.counters"))?;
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
                if !log.rows.contains_key(&key) {
                    let row = log.storage.as_mut().unwrap().allocate(&key)?;
                    log.rows.insert(key.clone(), Arc::new(row));
                }
                let record = log.rows[&key].data();
                for (dir, count) in [bytes.uplink, bytes.downlink].into_iter().enumerate() {
                    record.raw[dir][0].fetch_add(count, Relaxed);
                }
            }
        }
    }
    log.header().store(bank, Release);
    log.storage.unwrap().file.sync_all()?;
    Ok(())
}

pub(crate) fn start() -> Result<()> {
    let dir = std::env::var_os("TACHYON_DATA_DIR").unwrap_or_else(|| "/var/lib/rw-node".into());
    install(Log::open(&Path::new(&dir).join("traffic/core.counters"))?)
}

pub fn open_traffic(path: &Path) -> Result<()> {
    let log = Log::open(path)?;
    ensure!(
        log.header().load(Acquire) & PENDING == 0,
        "unresolved legacy traffic batch, migrate with its LMDB"
    );
    install(log)
}

fn install(log: Log) -> Result<()> {
    ensure!(
        LOG.set(Mutex::new(log)).is_ok(),
        "traffic journal already open"
    );
    Ok(())
}

// Library tests can relay traffic without opening a persistent supervisor journal.
fn log() -> std::sync::MutexGuard<'static, Log> {
    LOG.get_or_init(|| Mutex::new(Log::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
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

pub(super) fn poll(reset: bool, ack: Option<&str>) -> Stats {
    let mut stats = Stats::default();
    let batch = log().poll(&mut stats, reset, ack);
    if let Some((id, replayed)) = batch {
        stats.batch = Some(id.to_string());
        stats.replayed = replayed;
    }
    stats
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
    let next = log().collect(&mut stats, reset, None, Some(group));
    (stats, next.map(|(bank, _)| bank))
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
        self.row.data().raw[dir][usize::from(mask)].fetch_add(bytes, Relaxed);
    }
}

// One increment records the exact policy at the time of transfer, even if a
// new policy is applied before the next poll. No locks or syscalls per packet.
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
    fn totals(&self, dir: usize) -> [u64; 4] {
        let mut totals = [0u64; 4];
        for (mask, raw) in self.raw[dir].iter().enumerate() {
            let bytes = raw.load(Relaxed);
            if bytes == 0 {
                continue;
            }
            for (counter, flag) in totals.iter_mut().zip([0, 1, 2, 4]) {
                if mask & flag == 0 {
                    *counter = counter.wrapping_add(bytes);
                }
            }
        }
        totals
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
    fn init(&self, key: &[u8]) {
        let record = self.page.record(self.offset);
        for n in record
            .raw
            .iter()
            .flatten()
            .chain(record.bank.iter().flatten().flatten())
        {
            n.store(0, Relaxed);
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

enum Row {
    Mapped(Space),
    // Keep service and accounting available on a full disk. Report the
    // durability failure instead of silently losing the new group's traffic.
    Volatile(Box<Record>),
}

impl Row {
    fn data(&self) -> &Record {
        match self {
            Self::Mapped(s) => s.page.record(s.offset),
            Self::Volatile(r) => r,
        }
    }
}

#[derive(Default)]
struct Log {
    storage: Option<Storage>,
    header: AtomicU64,
    rows: HashMap<Key, Arc<Row>>,
}

struct Storage {
    file: File,
    first: Arc<Page>,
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
        let mut storage = Storage {
            file,
            tail: first.clone(),
            first,
            next: 8,
            free: HashMap::new(),
        };
        let mut rows = HashMap::new();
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
                    ensure!(
                        rows.insert(key, Arc::new(Row::Mapped(space))).is_none(),
                        "duplicate traffic key"
                    );
                }
                storage.next += span;
            }
        }
        Ok(Self {
            storage: Some(storage),
            rows,
            ..Default::default()
        })
    }
}

impl Storage {
    fn allocate(&mut self, key: &Key) -> Result<Row> {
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
                self.tail = Page::map(&self.file, self.file.metadata()?.len(), true)?;
                self.next = 0;
            }
            self.next += size;
            Space {
                page: self.tail.clone(),
                offset: self.next - size,
                size,
            }
        };
        space.init(&key);
        Ok(Row::Mapped(space))
    }
}

impl Log {
    fn writer(&mut self, key: Key) -> Writer {
        let row = if let Some(row) = self.rows.get(&key) {
            row.clone()
        } else {
            let row = Arc::new(match &mut self.storage {
                Some(storage) => storage.allocate(&key).unwrap_or_else(|err| {
                    crate::logging::error(format_args!(
                        "traffic journal unavailable for new counter: {err}"
                    ));
                    Row::Volatile(Box::default())
                }),
                None => Row::Volatile(Box::default()),
            });
            self.rows.insert(key, row.clone());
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

    fn poll(&mut self, stats: &mut Stats, reset: bool, ack: Option<&str>) -> Option<(u64, bool)> {
        self.collect(stats, reset, ack, None)
    }

    fn collect(
        &mut self,
        stats: &mut Stats,
        reset: bool,
        ack: Option<&str>,
        group: Option<&Group>,
    ) -> Option<(u64, bool)> {
        let (header, mut free) = match &mut self.storage {
            Some(storage) => (storage.first.header(), Some(&mut storage.free)),
            None => (&self.header, None),
        };
        let state = header.load(Acquire);
        let id = state & !PENDING;
        let mut pending = state != id;
        if pending && ack == Some(id.to_string().as_str()) {
            // Retire the pending batch before reusing its baseline.
            header.swap(id, AcqRel);
            pending = false;
        }
        let replay = pending && reset;
        let current = (id & 1) as usize;
        let baseline = current ^ usize::from(pending);
        self.rows.retain(|(user, inbound, outbound), row| {
            // Check before sampling. The final writer may finish during this poll.
            let idle = Arc::get_mut(row).is_some();
            let data = row.data();
            let exit = outbound.as_deref().map(|tag| {
                if group.is_some() {
                    tag.strip_prefix(crate::route::panel::WATCH).unwrap_or(tag)
                } else {
                    tag
                }
            });
            let selected = group.map_or([true; 4], |g| g.select(inbound.as_deref(), exit));
            let keys = [user.as_deref(), inbound.as_deref(), exit];
            let mut unread = false;
            let mut delta = [[0; 4]; 2];
            for (dir, amounts) in delta.iter_mut().enumerate() {
                let totals = if replay {
                    data.bank[current][dir].each_ref().map(|n| n.load(Relaxed))
                } else {
                    data.totals(dir)
                };
                for (i, total) in totals.into_iter().enumerate() {
                    let previous = data.bank[baseline][dir][i].load(Relaxed);
                    if selected[i] {
                        amounts[i] = total.wrapping_sub(previous);
                    }
                    if reset && !pending {
                        let next = if selected[i] || i == 0 {
                            total
                        } else {
                            previous
                        };
                        data.bank[current ^ 1][dir][i].store(next, Relaxed);
                    }
                    // A partial reset must not reclaim a row owed to another group.
                    if group.is_some()
                        && i != 0
                        && total != previous
                        && keys[i - 1].is_some_and(|tag| !tag.is_empty())
                    {
                        unread = true;
                    }
                }
            }
            let [up, down] = delta;
            if !unread && up[0] == 0 && down[0] == 0 {
                if !pending && idle {
                    if let (Row::Mapped(space), Some(free)) = (&**row, &mut free) {
                        data.layout.store((space.size as u64) << 32, Release);
                        free.entry(space.size).or_default().push(space.clone());
                    }
                    return false;
                }
                return true;
            }
            if outbound.as_deref() != Some("") && user.as_deref() != Some("") {
                stats.total.add(up[0], down[0]);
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
                    map.entry(tag.to_owned()).or_default().add(up[i], down[i]);
                }
            }
            true
        });
        if !reset {
            return None;
        }
        if group.is_some() {
            return Some((id ^ 1, false));
        }
        if replay {
            return Some((id, true));
        }
        let next = (getrandom::u64().expect("system randomness unavailable") & !(PENDING | 1))
            | (current as u64 ^ 1);
        header.store(next | PENDING, Release);
        Some((next, false))
    }
}
