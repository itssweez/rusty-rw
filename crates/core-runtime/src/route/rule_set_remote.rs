//! Remote rule sets: `RemoteRuleSet` in the reference. The set is created
//! empty and filled during start, so the first fetch failures surface the same
//! way the reference reports them (`initial rule-set: <tag>`).

use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use serde_json::Value;

use super::super::cache_file::{BUCKET_RULE_SET, SharedCacheFile, saved_binary};
use super::super::http_client::HttpClient;
use super::super::logging;
use super::rule_set::RuleSet;
use crate::route::Router;

/// `sha256` over the (tag-expanded) URL, as the reference keys the cache.
fn url_hash(url: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hasher.finalize().into()
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Default path for caching mmap-able .tsrs binary images.
/// On Linux/OpenWrt this points to `/tmp/tachyon-rulesets/` (tmpfs in RAM),
/// which prevents wearing down SPI flash storage.
pub fn default_tsrs_cache_path(tag: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        std::path::PathBuf::from(format!("/tmp/tachyon-rulesets/{tag}.tsrs"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join(format!("tachyon-rulesets/{tag}.tsrs"))
    }
}

/// Reference default: 24h when `update_interval` is absent.
const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Retry ladder for a set that was still empty at start: 5, 10, 20 and then
/// every 30 seconds, the schedule podkop-engine's OpenWrt build settled on.
/// Once one fetch lands, the periodic updater takes over.
const RECOVERY_LADDER: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
];

/// Keep the engine running with an empty rule-set instead of aborting
/// the start when a remote set cannot be fetched immediately, and fetch it
/// in the background via the recovery ladder.
///
/// On by default on OpenWrt routers so booting before WAN is established or
/// transient DNS outages do not take down the entire proxy core and router DNS.
/// Can be explicitly disabled via `TACHYON_RULESET_SOFT_START=0` or `"false"`.
pub fn soft_start_enabled() -> bool {
    !matches!(
        std::env::var("TACHYON_RULESET_SOFT_START").as_deref(),
        Ok("0") | Ok("false") | Ok("no")
    )
}

#[derive(Debug, Clone)]
pub struct RemoteSpec {
    pub url: String,
    /// `initial_path`: a local copy to start from before the first fetch.
    pub initial_path: Option<String>,
    /// `update_interval` (0 = the 24h default).
    pub update_interval: Duration,
    pub client: HttpClient,
    /// `format`, when the config pinned one.
    pub format: Option<String>,
    /// Zero-copy mmap binary rule-set toggle.
    pub mmap: bool,
    /// Incremental binary delta updates toggle.
    pub delta_update: bool,
    /// Cache update interval (e.g. "1h"). Overrides update_interval when set.
    pub cache_interval: Duration,
    /// Custom path to cache .tsrs binary file (default: /tmp/tachyon-rulesets/<tag>.tsrs).
    pub cache_file: Option<String>,
    /// Mmap mode: "auto" | "mmap" | "memory".
    pub mode: crate::route::mmap_set::MmapMode,
}

/// The live state of one remote set: the shared set plus the fetch bookkeeping.
/// The lock is async because a fetch holds it across I/O.
#[derive(Debug)]
pub struct RemoteRuleSet {
    pub tags: Vec<String>,
    pub spec: RemoteSpec,
    pub set: Arc<RuleSet>,
    pub etag: Option<String>,
    pub last_updated: Option<std::time::SystemTime>,
}

impl RemoteRuleSet {
    pub fn tag(&self) -> &str {
        &self.tags[0]
    }

    pub fn tsrs_cache_path(&self) -> std::path::PathBuf {
        if let Some(path) = &self.spec.cache_file {
            std::path::PathBuf::from(path)
        } else {
            default_tsrs_cache_path(self.tag())
        }
    }

    fn compile_and_cache_mmap(
        &self,
        rules: &[Value],
        cache_path: &std::path::Path,
    ) -> io::Result<crate::route::mmap_set::MmapRuleSet> {
        let mut compiler = crate::route::mmap_set::RuleSetCompiler::new();
        let bytes = compiler
            .compile(rules)
            .map_err(|e| io::Error::other(format!("compile tsrs: {e}")))?;
        if let Some(parent) = cache_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let already_identical = cache_path.exists()
            && std::fs::read(cache_path).is_ok_and(|existing| existing == bytes);
        if !already_identical {
            let tmp_path = cache_path.with_extension("tmp");
            std::fs::write(&tmp_path, &bytes)?;
            std::fs::rename(&tmp_path, cache_path)?;
        }
        crate::route::mmap_set::MmapRuleSet::open_with_mode(cache_path, self.spec.mode)
            .map_err(|e| io::Error::other(format!("open tsrs: {e}")))
    }

    /// `RemoteRuleSet.StartContext`: cache file, then initial path, then the
    /// first fetch. A cache entry saved from a different URL is refetched.
    pub async fn start(
        &mut self,
        router: &Router,
        cache: Option<&SharedCacheFile>,
    ) -> io::Result<()> {
        let mut loaded = false;
        let tsrs_path = self.tsrs_cache_path();
        let use_mmap = self.spec.mmap || self.spec.mode.should_use_mmap();

        if use_mmap && tsrs_path.exists() {
            match crate::route::mmap_set::MmapRuleSet::open_with_mode(&tsrs_path, self.spec.mode) {
                Ok(mmap_set) => {
                    self.set.replace_mmap(Arc::new(mmap_set));
                    loaded = true;
                    logging::info(format_args!(
                        "restored rule-set {} via mmap from {}",
                        self.tag(),
                        tsrs_path.display()
                    ));
                }
                Err(error) => {
                    logging::warn(format_args!(
                        "open cached mmap rule-set {}: {error}, will refetch",
                        tsrs_path.display()
                    ));
                }
            }
        }

        #[allow(clippy::collapsible_if)]
        if !loaded {
            if let Some(cache) = cache {
                match self.restore_from_cache(cache) {
                    Ok(true) => loaded = true,
                    Ok(false) => {}
                    Err(error) => {
                        logging::warn(format_args!(
                            "restore cached rule-set, will refetch: {error}"
                        ));
                    }
                }
            }
        }
        #[allow(clippy::collapsible_if)]
        if !loaded {
            if let Some(path) = &self.spec.initial_path {
                match std::fs::read(path) {
                    Ok(data) => {
                        if data.starts_with(b"TSRS") {
                            match crate::route::mmap_set::MmapRuleSet::open_with_mode(
                                path,
                                self.spec.mode,
                            ) {
                                Ok(mmap_set) => {
                                    self.set.replace_mmap(Arc::new(mmap_set));
                                    loaded = true;
                                    logging::info(format_args!(
                                        "loaded rule-set {} via mmap from {}",
                                        self.tag(),
                                        path
                                    ));
                                }
                                Err(error) => logging::warn(format_args!(
                                    "load initial mmap rule-set from {path}: {error}"
                                )),
                            }
                        } else {
                            match parse_payload(&data, self.spec.format.as_deref()) {
                                Ok(rules) => {
                                    #[allow(clippy::collapsible_if)]
                                    if use_mmap {
                                        if let Ok(mmap_set) =
                                            self.compile_and_cache_mmap(&rules, &tsrs_path)
                                        {
                                            self.set.replace_mmap(Arc::new(mmap_set));
                                            loaded = true;
                                            logging::info(format_args!(
                                                "loaded rule-set {} (compiled to mmap) from {}",
                                                self.tag(),
                                                path
                                            ));
                                        }
                                    }
                                    if !loaded {
                                        self.set.replace_rules(rules);
                                        loaded = true;
                                        logging::info(format_args!(
                                            "loaded rule-set {} from {}",
                                            self.tag(),
                                            path
                                        ));
                                    }
                                }
                                Err(error) => logging::warn(format_args!(
                                    "load initial rule-set from {path}: {error}"
                                )),
                            }
                        }
                    }
                    Err(error) => {
                        logging::warn(format_args!("load initial rule-set from {path}: {error}"))
                    }
                }
            }
        }
        if !loaded {
            self.fetch(router, true, cache).await.map_err(|error| {
                io::Error::other(format!("initial rule-set: {}: {error}", self.tag()))
            })?;
        }
        Ok(())
    }

    /// Load a cached copy; `Ok(false)` when there is nothing usable.
    fn restore_from_cache(&mut self, cache: &SharedCacheFile) -> io::Result<bool> {
        let raw = {
            let guard = cache.lock().expect("cache file");
            guard.get(BUCKET_RULE_SET, self.tag().as_bytes())
        };
        let Some(raw) = raw else {
            return Ok(false);
        };
        let saved = saved_binary::unmarshal(&raw)
            .ok_or_else(|| io::Error::other("malformed cached rule-set"))?;
        if !saved.url_hash.is_empty() && saved.url_hash != url_hash(&self.spec.url) {
            logging::info(format_args!(
                "cached rule-set was downloaded from another URL, will refetch"
            ));
            return Ok(false);
        }
        let rules = parse_payload(&saved.content, self.spec.format.as_deref())?;
        self.set.replace_rules(rules);
        self.etag = if saved.last_etag.is_empty() {
            None
        } else {
            Some(saved.last_etag)
        };
        self.last_updated =
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(saved.last_updated));
        logging::info(format_args!("restored rule-set {} from cache", self.tag()));
        Ok(true)
    }

    fn save_to_cache(&self, cache: &SharedCacheFile, content: &[u8]) {
        let saved = saved_binary::SavedBinary {
            last_updated: self
                .last_updated
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or_else(saved_binary::now_unix),
            content: content.to_vec(),
            last_etag: self.etag.clone().unwrap_or_default(),
            url_hash: url_hash(&self.spec.url),
        };
        let mut guard = cache.lock().expect("cache file");
        guard.put(
            BUCKET_RULE_SET,
            self.tag().as_bytes(),
            saved_binary::marshal(&saved),
        );
        if let Err(error) = guard.flush() {
            logging::error(format_args!("save rule-set cache: {error}"));
        }
    }

    /// `RemoteRuleSet.fetch`: conditional GET, 304 keeps the current rules.
    /// Supports incremental binary delta updates (`.delta`) and zero-copy mmap.
    pub async fn fetch(
        &mut self,
        router: &Router,
        is_start: bool,
        cache: Option<&SharedCacheFile>,
    ) -> io::Result<()> {
        let tsrs_path = self.tsrs_cache_path();
        let use_mmap = self.spec.mmap || self.spec.mode.should_use_mmap();

        // 1. Try delta update if mmap and delta_update enabled, and base .tsrs exists
        #[allow(clippy::collapsible_if)]
        if use_mmap && self.spec.delta_update && tsrs_path.exists() {
            if let Ok(base_bytes) = std::fs::read(&tsrs_path) {
                if base_bytes.starts_with(b"TSRS") {
                    let base_sha = sha256_digest(&base_bytes);
                    let delta_url = format!("{}.delta", self.spec.url);
                    let mut delta_headers = Vec::new();
                    delta_headers.push(("X-Base-SHA256".to_string(), hex_encode(&base_sha)));
                    if let Some(etag) = &self.etag {
                        delta_headers.push(("If-None-Match".to_string(), etag.clone()));
                    }

                    #[allow(clippy::collapsible_if)]
                    if let Ok(delta_resp) = self
                        .spec
                        .client
                        .get(router, &delta_url, &delta_headers)
                        .await
                    {
                        if delta_resp.status == 200 && delta_resp.body.starts_with(b"TDLT") {
                            match crate::route::mmap_set::apply_delta(&base_bytes, &delta_resp.body)
                            {
                                Ok(new_bytes) => {
                                    let already_identical = tsrs_path.exists()
                                        && std::fs::read(&tsrs_path)
                                            .is_ok_and(|existing| existing == new_bytes);
                                    let write_ok = if !already_identical {
                                        let tmp_path = tsrs_path.with_extension("tmp");
                                        if let Some(parent) = tsrs_path.parent() {
                                            let _ = std::fs::create_dir_all(parent);
                                        }
                                        let _ = std::fs::write(&tmp_path, &new_bytes);
                                        std::fs::rename(&tmp_path, &tsrs_path).is_ok()
                                    } else {
                                        true
                                    };
                                    if write_ok {
                                        match crate::route::mmap_set::MmapRuleSet::open_with_mode(
                                            &tsrs_path,
                                            self.spec.mode,
                                        ) {
                                            Ok(mmap_set) => {
                                                self.set.replace_mmap(Arc::new(mmap_set));
                                                if let Some(etag) = delta_resp.header("etag") {
                                                    self.etag = Some(etag.to_string());
                                                }
                                                self.last_updated =
                                                    Some(std::time::SystemTime::now());
                                                logging::info(format_args!(
                                                    "atomically updated rule-set {} via delta patch ({} bytes)",
                                                    self.tag(),
                                                    delta_resp.body.len()
                                                ));
                                                return Ok(());
                                            }
                                            Err(e) => {
                                                logging::warn(format_args!(
                                                    "failed to open mmap after delta patch: {e}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    logging::warn(format_args!(
                                        "delta patch application failed: {e}, falling back to full fetch"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Full fetch
        let mut headers = Vec::new();
        if let Some(etag) = &self.etag {
            headers.push(("If-None-Match".to_string(), etag.clone()));
        }
        let response = self
            .spec
            .client
            .get(router, &self.spec.url, &headers)
            .await?;
        match response.status {
            200 => {}
            304 => {
                self.last_updated = Some(std::time::SystemTime::now());
                if let Some(cache) = cache {
                    self.touch_cache(cache);
                }
                logging::info(format_args!("update rule-set {}: not modified", self.tag()));
                return Ok(());
            }
            status => {
                return Err(io::Error::other(format!("unexpected status: {status}")));
            }
        }
        let _ = is_start;

        if response.body.starts_with(b"TSRS") {
            let already_identical = tsrs_path.exists()
                && std::fs::read(&tsrs_path).is_ok_and(|existing| existing == response.body);
            if !already_identical {
                if let Some(parent) = tsrs_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let tmp_path = tsrs_path.with_extension("tmp");
                std::fs::write(&tmp_path, &response.body)?;
                std::fs::rename(&tmp_path, &tsrs_path)?;
            }
            let mmap_set =
                crate::route::mmap_set::MmapRuleSet::open_with_mode(&tsrs_path, self.spec.mode)
                    .map_err(|e| io::Error::other(format!("open downloaded tsrs: {e}")))?;
            self.set.replace_mmap(Arc::new(mmap_set));
            logging::info(format_args!(
                "updated rule-set {} via TSRS binary",
                self.tag()
            ));
        } else {
            let rules = parse_payload(&response.body, self.spec.format.as_deref())?;
            if use_mmap {
                match self.compile_and_cache_mmap(&rules, &tsrs_path) {
                    Ok(mmap_set) => {
                        self.set.replace_mmap(Arc::new(mmap_set));
                        logging::info(format_args!(
                            "compiled and mmapped rule-set {} ({} rules)",
                            self.tag(),
                            rules.len()
                        ));
                    }
                    Err(e) => {
                        logging::warn(format_args!(
                            "failed to compile mmap: {e}, falling back to memory rules"
                        ));
                        self.set.replace_rules(rules);
                    }
                }
            } else {
                self.set.replace_rules(rules);
            }
        }

        if let Some(etag) = response.header("etag") {
            self.etag = Some(etag.to_string());
        }
        self.last_updated = Some(std::time::SystemTime::now());
        if let Some(cache) = cache {
            self.save_to_cache(cache, &response.body);
        }
        logging::info(format_args!("updated rule-set {}", self.tag()));
        Ok(())
    }

    /// 304 keeps the content; only the timestamp moves (reference behaviour).
    fn touch_cache(&self, cache: &SharedCacheFile) {
        let raw = {
            let guard = cache.lock().expect("cache file");
            guard.get(BUCKET_RULE_SET, self.tag().as_bytes())
        };
        let Some(mut saved) = raw.as_deref().and_then(saved_binary::unmarshal) else {
            return;
        };
        saved.last_updated = self
            .last_updated
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(saved_binary::now_unix);
        saved.url_hash = url_hash(&self.spec.url);
        let mut guard = cache.lock().expect("cache file");
        guard.put(
            BUCKET_RULE_SET,
            self.tag().as_bytes(),
            saved_binary::marshal(&saved),
        );
    }
}

/// Split out so the updater task can own the state without cloning the set.
#[derive(Debug, Default)]
pub struct RemoteRegistry {
    sets: Vec<Arc<Mutex<RemoteRuleSet>>>,
}

impl RemoteRegistry {
    pub fn new() -> Self {
        Self { sets: Vec::new() }
    }

    pub fn push(&mut self, set: RemoteRuleSet) {
        self.sets.push(Arc::new(Mutex::new(set)));
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Fetch every remote set once; a failure aborts the start unless
    /// `TACHYON_RULESET_SOFT_START` asks for the set to be filled later.
    pub async fn start_all(
        &self,
        router: &Arc<Router>,
        cache: Option<&SharedCacheFile>,
    ) -> anyhow::Result<()> {
        self.start_all_with(router, cache, soft_start_enabled())
            .await
    }

    async fn start_all_with(
        &self,
        router: &Arc<Router>,
        cache: Option<&SharedCacheFile>,
        soft: bool,
    ) -> anyhow::Result<()> {
        for set in &self.sets {
            if let Err(error) = set.lock().await.start(router, cache).await {
                if !soft {
                    return Err(error.into());
                }
                logging::warn(format_args!(
                    "{error}: starting with an empty rule-set, retrying in the background"
                ));
                let handle = spawn_recovery(Arc::clone(set), Arc::clone(router), cache.cloned());
                router.track_background_task(handle);
            }
        }
        Ok(())
    }

    /// Periodic refresh; the task ends with the process or when aborted on reload.
    pub fn spawn_updaters(&self, router: Arc<Router>, cache: Option<SharedCacheFile>) {
        for set in &self.sets {
            let state = Arc::clone(set);
            let router_c = Arc::clone(&router);
            let cache = cache.clone();
            let interval = {
                let guard = set.try_lock().expect("rule-set mutex");
                if !guard.spec.cache_interval.is_zero() {
                    guard.spec.cache_interval
                } else if !guard.spec.update_interval.is_zero() {
                    guard.spec.update_interval
                } else {
                    DEFAULT_UPDATE_INTERVAL
                }
            };
            let handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let mut guard = state.lock().await;
                    if let Err(error) = guard.fetch(&router_c, false, cache.as_ref()).await {
                        logging::error(format_args!("fetch rule-set {}: {error}", guard.tag()));
                    }
                }
            });
            router.track_background_task(handle);
        }
    }
}

/// Keep fetching a set that was empty at start: the recovery ladder until one
/// attempt lands, after which the periodic updater owns it again.
fn spawn_recovery(
    set: Arc<Mutex<RemoteRuleSet>>,
    router: Arc<Router>,
    cache: Option<SharedCacheFile>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for delay in RECOVERY_LADDER {
            tokio::time::sleep(delay).await;
            let mut guard = set.lock().await;
            match guard.fetch(&router, false, cache.as_ref()).await {
                Ok(()) => {
                    logging::info(format_args!(
                        "recovered rule-set {} after an empty start",
                        guard.tag()
                    ));
                    return;
                }
                Err(error) => {
                    logging::warn(format_args!("fetch rule-set {}: {error}", guard.tag()));
                }
            }
        }
        logging::warn(format_args!(
            "rule-set {} is still empty, the periodic updater will keep trying",
            set.lock().await.tag()
        ));
    })
}

/// `ruleSet.Read` for a downloaded payload: the pinned `format` wins, then the
/// SRS magic, then the URL/path extension (`ruleSetDefaultFormat`).
pub fn parse_payload(data: &[u8], format: Option<&str>) -> io::Result<Vec<Value>> {
    match format {
        Some("source") => parse_source(data),
        Some("binary") => parse_binary(data),
        Some("tsrs") => Ok(Vec::new()),
        Some(other) => Err(io::Error::other(format!(
            "unknown rule-set format: {other}"
        ))),
        None => {
            if data.starts_with(b"TSRS") {
                Ok(Vec::new())
            } else if data.starts_with(b"SRS") {
                parse_binary(data)
            } else {
                parse_source(data)
            }
        }
    }
}

fn parse_source(data: &[u8]) -> io::Result<Vec<Value>> {
    let value: Value = serde_json::from_slice(data)
        .map_err(|error| io::Error::other(format!("decode rule-set source: {error}")))?;
    let rules = value
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(rules)
}

fn parse_binary(data: &[u8]) -> io::Result<Vec<Value>> {
    core_config::srs::read(data)
        .map_err(|error| io::Error::other(format!("read rule-set: {error}")))
}
