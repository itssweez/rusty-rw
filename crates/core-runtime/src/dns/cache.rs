//! Response cache for the DNS client: TTL-bounded LRU with optional
//! optimistic serving (return stale + background refresh).
//!
//! LRU, not first-in-first-out: eviction used to scan the whole map for the
//! smallest `inserted` (4096 iterations plus a key clone on every insert at
//! capacity) and, worse, a hot entry that was only *read* aged towards the
//! exit while unknown names churned past it. A hit now bumps the entry, and
//! eviction is the LRU crate's own O(1) pop.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;

use super::codec::ResponseMeta;

/// Arc'd fields: the key is cloned into the inflight map, the refresh set
/// and the cache itself, and a `String` clone per hop is what that costs.
#[derive(Clone)]
pub struct CacheKey {
    pub tag: Arc<str>,
    pub name: Arc<str>,
    pub qtype: u16,
}

impl PartialEq for CacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag && self.name == other.name && self.qtype == other.qtype
    }
}
impl Eq for CacheKey {}
impl std::hash::Hash for CacheKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.tag.hash(state);
        self.name.hash(state);
        self.qtype.hash(state);
    }
}

pub struct CacheEntry {
    pub raw: Arc<[u8]>,
    pub inserted: Instant,
    /// Seconds the entry stays fresh (derived from the smallest TTL).
    pub ttl: Duration,
    /// Optimistic window bound (only when optimistic serving is enabled).
    pub optimistic_until: Option<Instant>,
}

pub enum CacheHit {
    Fresh(Arc<[u8]>),
    /// Stale-but-servable: caller must trigger a background refresh.
    Stale(Arc<[u8]>),
}

pub struct Cache {
    entries: LruCache<CacheKey, CacheEntry>,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: LruCache::new(NonZeroUsize::new(capacity.max(16)).expect("max(16)")),
        }
    }

    /// The read that keeps a hot name alive: it bumps the entry to the front
    /// of the eviction order, so unknown names churning through the cache
    /// cannot push out a name that is being asked for.
    /// The read that keeps a hot name alive: it bumps the entry to the front
    /// of the eviction order, so unknown names churning through the cache
    /// cannot push out a name that is being asked for.
    ///
    /// The timestamp comes back with the hit: a caller that has to attribute
    /// the answer to a point in time (reverse mapping) needs the insert, not
    /// the hit, or repeated hits would keep pushing it forward.
    pub fn get(&mut self, key: &CacheKey, now: Instant) -> Option<(CacheHit, Instant)> {
        let entry = self.entries.get(key)?;
        let received = entry.inserted;
        let age = now.duration_since(entry.inserted);
        if age < entry.ttl {
            return Some((CacheHit::Fresh(Arc::clone(&entry.raw)), received));
        }
        if entry.optimistic_until.is_some_and(|until| now < until) {
            return Some((CacheHit::Stale(Arc::clone(&entry.raw)), received));
        }
        None
    }

    /// RFC 8767: Retrieve a stale entry for fallback when upstream fails.
    /// Returns the raw response and the original insertion instant if the entry
    /// was inserted within `max_stale` duration from `now`.
    pub fn get_stale_fallback(
        &mut self,
        key: &CacheKey,
        now: Instant,
        max_stale: Duration,
    ) -> Option<(Arc<[u8]>, Instant)> {
        let entry = self.entries.get(key)?;
        let received = entry.inserted;
        let age = now.duration_since(entry.inserted);
        if age <= entry.ttl.saturating_add(max_stale) {
            Some((Arc::clone(&entry.raw), received))
        } else {
            None
        }
    }

    pub fn insert(
        &mut self,
        key: CacheKey,
        raw: impl Into<Arc<[u8]>>,
        meta: &ResponseMeta,
        optimistic_timeout: Option<Duration>,
    ) -> Instant {
        let ttl_secs = meta.min_answer_ttl.unwrap_or(60).max(1);
        let inserted = Instant::now();
        let optimistic_until = optimistic_timeout.map(|window| inserted + window);
        self.entries.put(
            key,
            CacheEntry {
                raw: raw.into(),
                inserted,
                ttl: Duration::from_secs(ttl_secs as u64),
                optimistic_until,
            },
        );
        inserted
    }

    /// Copy non-expired (or optimistically servable) entries into `target`.
    pub fn copy_valid_into(&self, target: &mut Cache, now: Instant, keep: impl Fn(&str) -> bool) {
        for (k, v) in self.entries.iter() {
            let is_fresh = now.duration_since(v.inserted) < v.ttl;
            let is_optimistic = v.optimistic_until.is_some_and(|until| now < until);
            if (is_fresh || is_optimistic) && keep(&k.tag) {
                target.entries.put(
                    k.clone(),
                    CacheEntry {
                        raw: Arc::clone(&v.raw),
                        inserted: v.inserted,
                        ttl: v.ttl,
                        optimistic_until: v.optimistic_until,
                    },
                );
            }
        }
    }
}
