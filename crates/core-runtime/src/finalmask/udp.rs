//! Datagram framing shared by mKCP, Hysteria 2 and WireGuard. Layers are stored wire-first.
use super::{Item, noise::NoisePacket, random, sudoku::Sudoku};
use crate::dns::transport::IpPrefix;
use crate::outbound::quic::{GECKO_MAX_CHUNKS, GECKO_MAX_ON_WIRE, GeckoReassembler, gecko_frames};
use crate::outbound::transport::xmux::IntRange;
use crate::outbound::vmess::kdf::fnv1a32;
use crate::panel::fields;
use crate::route::{Router, panel::geoip_rule, rule_set::RuleSetRegistry};
use aes_gcm::{Aes128Gcm, KeyInit, aead::AeadInPlace};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub(crate) const UDP_SIZE: usize = 4096;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum MaskTransport {
    Kcp(usize),
    Wireguard(usize),
    Hysteria,
}

pub(crate) struct DatagramMask {
    layers: Vec<Layer>,
    filters: Vec<SourceFilter>,
    router: OnceLock<Arc<Router>>,
    prefix: usize,
    overhead: usize,
    pub(crate) send_limit: usize,
    pub(crate) receive_limit: usize,
    pub(crate) wire_limit: usize,
    pub(crate) fragmenting: bool,
    pub(crate) noise: Vec<Noise>,
    pub(crate) realm: Option<Arc<super::realm::Realm>>,
}

pub(crate) struct Frames<'a> {
    frame: &'a [u8],
    fragments: Vec<Vec<u8>>,
}

pub(crate) trait FrameSender {
    fn send(&self, frames: Frames<'_>) -> impl Future<Output = io::Result<()>> + Send;
}

impl Frames<'_> {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.fragments
            .is_empty()
            .then_some(self.frame)
            .into_iter()
            .chain(self.fragments.iter().map(Vec::as_slice))
    }

    // Unwrapped noise can reach the UDP payload limit. A hop can change the IP family.
    pub(crate) fn iter_for(&self, destination: SocketAddr) -> impl Iterator<Item = &[u8]> {
        self.iter().filter(move |frame| {
            frame.len() <= 65_507
                || (frame.len() <= 65_527 && destination.ip().to_canonical().is_ipv6())
        })
    }
}

pub(crate) struct Opened {
    pub(crate) range: Range<usize>,
    pub(crate) joined: Option<Vec<u8>>,
}

// Each split needs at least one bit. Six bits bound recursion and output to 64 frames.
const GECKO_FANOUT_BITS: usize = 6;

struct Gecko {
    min: usize,
    max: usize,
    max_chunks: usize,
    id: AtomicU32,
    receiver: Mutex<GeckoReassembler>,
}

impl Gecko {
    fn parse(value: &Value, at: &str) -> Result<Option<Box<Self>>> {
        // Xray's Int32Range accepts signed endpoints and sorts them.
        let invalid = || format!("{at}.packetSize: invalid packet size");
        let (a, b) = super::signed_range(value, at).with_context(invalid)?;
        let (min, max) = (a.min(b), a.max(b));
        if max <= 0 {
            return Ok(None);
        }
        ensure!(
            min > 0 && max as usize <= GECKO_MAX_ON_WIRE,
            "{}",
            invalid()
        );
        Ok(Some(Box::new(Self {
            min: min as usize,
            max: max as usize,
            max_chunks: GECKO_MAX_CHUNKS,
            id: AtomicU32::new(1),
            receiver: Mutex::new(GeckoReassembler::new()),
        })))
    }
}

struct SourceFilter {
    blocked: SourceIps,
    allowed: SourceIps,
}

#[derive(Default)]
struct SourceIps {
    positive: Vec<IpPrefix>,
    negative: Vec<IpPrefix>,
    geoip: Vec<(bool, String)>,
}

impl SourceIps {
    fn parse(settings: &Value, field: &str, at: &str) -> Result<Self> {
        let mut rules = Self::default();
        let Some(list) = settings.get(field) else {
            return Ok(rules);
        };
        let list = list
            .as_array()
            .with_context(|| format!("{at}.{field}: expected an array"))?;
        for (i, value) in list.iter().enumerate() {
            let invalid = || format!("{at}.{field}[{i}]: expected IP, CIDR or GeoIP");
            let raw = value.as_str().with_context(invalid)?;
            if let Some((invert, _, tag)) = geoip_rule(raw).with_context(invalid)? {
                rules.geoip.push((invert, tag));
                continue;
            }
            let entry = raw.trim_start_matches('!');
            let (host, bits) = entry.split_once('/').unwrap_or((entry, ""));
            let host = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            let ip = host
                .trim()
                .parse::<IpAddr>()
                .with_context(invalid)?
                .to_canonical();
            let bits = match bits {
                "" if ip.is_ipv4() => 32,
                "" => 128,
                n if n.starts_with('+') => bail!("{}", invalid()),
                n => n.parse().with_context(invalid)?,
            };
            let prefix = IpPrefix::new(ip, bits).with_context(invalid)?;
            if (raw.len() - entry.len()) % 2 == 1 {
                rules.negative.push(prefix);
            } else {
                rules.positive.push(prefix);
            }
        }
        Ok(rules)
    }

    fn is_empty(&self) -> bool {
        self.positive.is_empty() && self.negative.is_empty() && self.geoip.is_empty()
    }

    fn matches(&self, ip: IpAddr, sets: Option<&RuleSetRegistry>) -> Option<bool> {
        // Xray inverts each union (GeoIP and literal CIDRs) separately, per family.
        let mut included = false;
        let mut excluded = None;
        for (invert, tag) in &self.geoip {
            if let Some(hit) = sets?.get(tag)?.match_geoip(ip) {
                if *invert {
                    *excluded.get_or_insert(false) |= hit;
                } else {
                    included |= hit;
                }
            }
        }
        if included || excluded == Some(false) || self.positive.iter().any(|net| net.contains(ip)) {
            return Some(true);
        }
        let mut listed = false;
        for net in &self.negative {
            if net.contains(ip) {
                return Some(false);
            }
            listed |= net.is_v4() == ip.is_ipv4();
        }
        Some(listed)
    }
}

impl std::fmt::Debug for DatagramMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramMask")
            .field("overhead", &self.overhead)
            .finish()
    }
}

enum Layer {
    Sudoku(Sudoku),
    Salamander(Box<[u8]>, Option<Box<Gecko>>),
    Aes(Box<Aes128Gcm>),
    Original,
    Dns(Vec<u8>),
    Dtls(AtomicU32),
    Srtp(AtomicU32),
    Utp,
    Wechat(AtomicU32),
    Wireguard,
    Custom { send: Vec<Item>, recv: Vec<Item> },
}

pub(crate) struct Noise {
    reset: IntRange,
    pub(crate) packets: Vec<(NoisePacket, IntRange)>,
    outer: usize,
    prefix: usize,
    limit: usize,
}

impl Noise {
    pub(crate) fn due(&self, deadline: Option<Instant>, now: Instant) -> bool {
        deadline.is_none_or(|t| self.reset.1 > 0 && t <= now)
    }

    pub(crate) fn deadline(&self, now: Instant) -> Option<Instant> {
        Some(now + Duration::from_secs(Self::roll(self.reset)))
    }

    // Xray's RandBetween excludes the upper bound except for a fixed value.
    pub(crate) fn roll(IntRange(lo, hi): IntRange) -> u64 {
        IntRange(lo, hi.saturating_sub(1).max(lo)).roll()
    }

    pub(crate) fn seal<'a>(
        &self,
        mask: &DatagramMask,
        item: &NoisePacket,
        counter: &AtomicU32,
        at: Option<Instant>,
        out: &'a mut Vec<u8>,
    ) -> io::Result<Option<Frames<'a>>> {
        // A noise datagram starts at this layer and passes only through outer wrappers.
        let layers = &mask.layers[..self.outer];
        let prefix = self.prefix;
        out.clear();
        out.reserve(prefix + item.max_size);
        out.resize(prefix, 0);
        item.append(out, counter, at)?;
        // Xray counts every segment and applies the delay even if the datagram cannot fit.
        if !layers.is_empty() && out.len() - prefix > self.limit {
            return Ok(None);
        }
        let fragments = DatagramMask::wrap(layers, prefix, out)?;
        Ok(Some(Frames {
            frame: out,
            fragments,
        }))
    }
}

fn items(v: &Value, at: &str) -> Result<Vec<Item>> {
    // A custom prefix may be set on only one side of the connection.
    if v.is_null() {
        return Ok(Vec::new());
    }
    v.as_array()
        .with_context(|| format!("{at}: expected array"))?
        .iter()
        .map(|item| {
            fields(item, &["type", "packet", "rand", "randRange"], at)?;
            Item::parse(item, false, UDP_SIZE, at)
        })
        .collect()
}

fn dns(domain: &str, at: &str) -> Result<Vec<u8>> {
    let domain = if domain.is_empty() {
        "www.baidu.com"
    } else {
        domain
    };
    ensure!(
        domain.len() <= 253 && domain.is_ascii(),
        "{at}: invalid domain"
    );
    let mut prefix = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in domain.split('.') {
        ensure!(
            (1..=63).contains(&label.len()) && !label.contains('\\'),
            "{at}: invalid domain label"
        );
        prefix.push(label.len() as u8);
        prefix.extend_from_slice(label.as_bytes());
    }
    prefix.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(prefix)
}

impl Layer {
    fn parse(kind: &str, cfg: &Value, server: bool, at: &str) -> Result<Self> {
        let optional = |key: &str| {
            cfg.get(key)
                .map(|x| x.as_str().with_context(|| format!("{at}.{key}")))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let aes = |password: &str| {
            let hash = Sha256::digest(password.as_bytes());
            Self::Aes(Box::new(
                Aes128Gcm::new_from_slice(&hash[..16]).expect("AES-128 key size"),
            ))
        };
        let header = match kind {
            "sudoku" => return Ok(Self::Sudoku(Sudoku::parse(cfg, at)?)),
            "salamander" => {
                fields(cfg, &["password", "packetSize"], at)?;
                let password = optional("password")?;
                ensure!(
                    password.len() >= 4,
                    "{at}.password: expected at least four bytes"
                );
                return Ok(Self::Salamander(
                    password.as_bytes().into(),
                    Gecko::parse(&cfg["packetSize"], at)?,
                ));
            }
            "header-custom" => {
                fields(cfg, &["mode", "client", "server"], at)?;
                ensure!(matches!(optional("mode")?, "" | "prefix"), "{at}.mode");
                let client = items(&cfg["client"], at)?;
                let service = items(&cfg["server"], at)?;
                ensure!(
                    !client.is_empty() || !service.is_empty(),
                    "{at}: empty UDP header"
                );
                let (send, recv) = if server {
                    (service, client)
                } else {
                    (client, service)
                };
                return Ok(Self::Custom { send, recv });
            }
            "mkcp-original" => {
                fields(cfg, &[], at)?;
                return Ok(Self::Original);
            }
            "mkcp-aes128gcm" => {
                fields(cfg, &["password"], at)?;
                return Ok(aes(cfg["password"]
                    .as_str()
                    .with_context(|| format!("{at}.password"))?));
            }
            "mkcp-legacy" => {
                fields(cfg, &["header", "value"], at)?;
                let value = optional("value")?;
                match optional("header")? {
                    "" if value.is_empty() => return Ok(Self::Original),
                    "" => return Ok(aes(value)),
                    name if name.eq_ignore_ascii_case("dns") => {
                        return Ok(Self::Dns(dns(value, at)?));
                    }
                    name => name,
                }
            }
            "header-dns" => {
                fields(cfg, &["domain"], at)?;
                return Ok(Self::Dns(dns(optional("domain")?, at)?));
            }
            name => {
                fields(cfg, &[], at)?;
                name.strip_prefix("header-")
                    .with_context(|| format!("{at}: unsupported UDP layer"))?
            }
        };
        Ok(match header.to_ascii_lowercase().as_str() {
            "dtls" => Self::Dtls(AtomicU32::new(0)),
            "srtp" => Self::Srtp(AtomicU32::new(1)),
            "utp" => Self::Utp,
            "wechat" => Self::Wechat(AtomicU32::new(0)),
            "wireguard" => Self::Wireguard,
            _ => bail!("{at}: unsupported mKCP header"),
        })
    }

    fn prefix(&self, sending: bool) -> usize {
        match self {
            Self::Sudoku(_) => 0,
            Self::Salamander(..) => 8,
            Self::Aes(_) => 12,
            Self::Original => 6,
            Self::Dns(header) => header.len(),
            Self::Wechat(_) | Self::Dtls(_) => 13,
            Self::Srtp(_) | Self::Utp | Self::Wireguard => 4,
            Self::Custom { send, recv } => (if sending { send } else { recv })
                .iter()
                .map(Item::size)
                .sum(),
        }
    }
}

// Work inward from the socket. Xray's header wrappers have 4 KiB buffers,
// while Sudoku can use the entire UDP payload and expands each inner layer.
fn payload_limit(layers: &[Layer], sending: bool, at: &str) -> Result<usize> {
    let mut limit = if matches!(layers.first(), Some(Layer::Sudoku(_))) {
        65_507
    } else {
        UDP_SIZE
    };
    for layer in layers {
        if let Layer::Sudoku(sudoku) = layer {
            limit = sudoku.max_packet_input(limit);
            continue;
        }
        limit = limit.min(UDP_SIZE);
        if let Layer::Salamander(_, Some(gecko)) = layer {
            ensure!(
                gecko.max <= limit,
                "{at}: outer layers exceed packet size limit"
            );
        }
        let tag = if matches!(layer, Layer::Aes(_)) {
            16
        } else {
            0
        };
        limit = limit.saturating_sub(layer.prefix(sending) + tag);
    }
    Ok(limit)
}

pub(crate) fn salamander(password: &[u8], packet: &mut [u8]) {
    let (salt, payload) = packet.split_at_mut(8);
    let mut hash = blake2::Blake2b::<blake2::digest::consts::U32>::new();
    hash.update(password);
    hash.update(salt);
    let key = hash.finalize();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= key[i % 32];
    }
}

impl DatagramMask {
    pub(crate) fn salamander(password: Box<[u8]>) -> Self {
        Self {
            layers: vec![Layer::Salamander(password, None)],
            filters: Vec::new(),
            router: OnceLock::new(),
            prefix: 8,
            overhead: 8,
            send_limit: UDP_SIZE - 8,
            receive_limit: UDP_SIZE - 8,
            wire_limit: UDP_SIZE,
            fragmenting: false,
            noise: Vec::new(),
            realm: None,
        }
    }

    pub(crate) fn parse(
        value: &Value,
        server: bool,
        transport: MaskTransport,
        at: &str,
    ) -> Result<Self> {
        let list = value
            .as_array()
            .with_context(|| format!("{at}: expected layers"))?;
        let payload = match transport {
            MaskTransport::Kcp(mtu) => mtu,
            // WireGuard adds a 16-byte transport header and a 16-byte tag.
            MaskTransport::Wireguard(mtu) => mtu.saturating_add(32),
            // Leave room for the larger of Xray’s initial QUIC datagrams.
            MaskTransport::Hysteria => 1280,
        };
        let mut layers = Vec::new();
        let mut filters = Vec::new();
        let mut noise = Vec::new();
        let mut realm = None;
        let mut legacy = false;
        let mut current = false;
        let mut prefix = 0;
        let mut tail = 0;
        let mut fragmenters = 0;
        let empty = json!({});
        for (i, layer) in list.iter().enumerate() {
            let at = &format!("{at}[{i}]");
            fields(layer, &["type", "settings"], at)?;
            let name = layer["type"]
                .as_str()
                .with_context(|| format!("{at}.type"))?
                .to_ascii_lowercase();
            let name = name.as_str();
            let settings = layer.get("settings").unwrap_or(&empty);
            legacy |= matches!(name, "mkcp-original" | "mkcp-aes128gcm")
                || (name.starts_with("header-") && name != "header-custom");
            current |= matches!(name, "mkcp-legacy" | "sudoku" | "realm");
            if name == "realm" {
                ensure!(
                    i + 1 == list.len(),
                    "{at}: realm must be the outermost layer"
                );
                realm = Some(Arc::new(super::realm::Realm::parse(settings, at)?));
                continue;
            }
            if name == "filter" {
                fields(settings, &["blockedSourceIPs", "allowedSourceIPs"], at)?;
                let blocked = SourceIps::parse(settings, "blockedSourceIPs", at)?;
                let allowed = SourceIps::parse(settings, "allowedSourceIPs", at)?;
                // Xray validates both roles but filters only the listener's reads.
                if server && !(blocked.is_empty() && allowed.is_empty()) {
                    filters.push(SourceFilter { blocked, allowed });
                }
                continue;
            }
            if name == "noise" {
                let at = &format!("{at}.settings");
                fields(settings, &["reset", "noise"], at)?;
                let reset = IntRange::parse(&settings["reset"], at)?;
                ensure!(reset.1 <= i32::MAX as u64, "{at}.reset");
                let mut packets = Vec::new();
                for data in settings["noise"]
                    .as_array()
                    .with_context(|| format!("{at}.noise"))?
                {
                    fields(data, &["type", "packet", "rand", "randRange", "delay"], at)?;
                    let delay = IntRange::parse(&data["delay"], at)?;
                    ensure!(delay.1 <= i32::MAX as u64, "{at}.delay");
                    packets.push((NoisePacket::parse(data, at)?, delay));
                }
                ensure!(!packets.is_empty(), "{at}.noise");
                noise.push(Noise {
                    reset,
                    packets,
                    outer: layers.len(),
                    prefix: 0,
                    limit: 0,
                });
                continue;
            }
            let parsed = Layer::parse(name, settings, server, at)?;
            if matches!(parsed, Layer::Salamander(_, Some(_))) {
                fragmenters += 1;
                ensure!(
                    fragmenters <= GECKO_FANOUT_BITS,
                    "{at}: at most {GECKO_FANOUT_BITS} fragmenting UDP layers"
                );
            }
            prefix += parsed.prefix(true);
            if matches!(parsed, Layer::Aes(_)) {
                tail += 16;
            }
            layers.push(parsed);
        }
        ensure!(!(legacy && current), "{at}: mixed mKCP mask dialects");
        if fragmenters > 2 {
            // Give each layer two chunks, then spend each remaining bit doubling one layer.
            let mut extra = GECKO_FANOUT_BITS - fragmenters;
            for layer in &mut layers {
                if let Layer::Salamander(_, Some(gecko)) = layer {
                    gecko.max_chunks = if extra > 0 { 4 } else { 2 };
                    extra = extra.saturating_sub(1);
                    gecko.receiver.get_mut().unwrap().share_limit(fragmenters);
                }
            }
        }
        // Xray 26.3.27 lists outermost first. 26.11.9 reverses its wrappers.
        if !legacy {
            layers.reverse();
            noise.reverse();
            for noise in &mut noise {
                noise.outer = layers.len() - noise.outer;
            }
        }
        let send_limit = payload_limit(&layers, true, at)?;
        let receive_limit = payload_limit(&layers, false, at)?;
        ensure!(
            payload <= send_limit.min(receive_limit),
            "{at}: UDP framing too large"
        );
        let wire_limit = if matches!(layers.first(), Some(Layer::Sudoku(_))) {
            u16::MAX as usize
        } else {
            UDP_SIZE
        };
        for noise in &mut noise {
            let outer = &layers[..noise.outer];
            noise.prefix = outer.iter().map(|layer| layer.prefix(true)).sum();
            noise.limit = payload_limit(outer, true, at)?;
            for (item, _) in &noise.packets {
                ensure!(
                    item.is_exp() || item.max_size <= noise.limit,
                    "{at}: noise packet too large"
                );
            }
        }
        Ok(Self {
            layers,
            filters,
            router: OnceLock::new(),
            prefix,
            overhead: prefix + tail,
            send_limit,
            receive_limit,
            wire_limit,
            fragmenting: fragmenters != 0,
            noise,
            realm,
        })
    }

    pub(crate) fn attach_router(&self, router: &Arc<Router>) {
        if self
            .filters
            .iter()
            .any(|f| !f.blocked.geoip.is_empty() || !f.allowed.geoip.is_empty())
        {
            self.router.get_or_init(|| Arc::clone(router));
        }
    }

    // Xray counts per noise layer on a socket, across all peers and resets.
    pub(crate) fn noise_counters(&self) -> Arc<[AtomicU32]> {
        self.noise.iter().map(|_| AtomicU32::new(0)).collect()
    }

    /// Keep a noise sequence and the following payload in order on asynchronous sockets.
    pub(crate) async fn send(
        &self,
        packet: &[u8],
        scratch: &mut Vec<u8>,
        deadlines: &mut [Option<Instant>],
        counters: &[AtomicU32],
        sender: impl FrameSender,
    ) -> io::Result<()> {
        for ((noise, deadline), counter) in self.noise.iter().zip(deadlines.iter()).zip(counters) {
            if !noise.due(*deadline, Instant::now()) {
                continue;
            }
            for (item, delay) in &noise.packets {
                if let Some(frames) = noise.seal(self, item, counter, None, scratch)? {
                    // A rejected noise packet must not suppress the application datagram.
                    if let Err(err) = sender.send(frames).await {
                        crate::logging::debug(format_args!("FinalMask noise send failed: {err}"));
                    }
                }
                let delay = Noise::roll(*delay);
                if delay != 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
        }
        for (noise, deadline) in self.noise.iter().zip(deadlines) {
            *deadline = noise.deadline(Instant::now());
        }
        sender.send(self.seal(packet, scratch)?).await
    }

    /// Encode directly from the transport when Sudoku is the innermost layer.
    pub(crate) fn seal<'a>(&self, packet: &[u8], out: &'a mut Vec<u8>) -> io::Result<Frames<'a>> {
        if packet.len() > self.send_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP frame too large",
            ));
        }
        out.clear();
        let layers = match self.layers.split_last() {
            Some((Layer::Sudoku(sudoku), outer)) => {
                out.reserve(self.overhead + sudoku.max_packet_len(packet.len()));
                out.resize(self.prefix, 0);
                sudoku.encode_packet(packet, out);
                outer
            }
            _ => {
                out.reserve(self.overhead + packet.len());
                out.resize(self.prefix, 0);
                out.extend_from_slice(packet);
                &self.layers[..]
            }
        };
        let fragments = Self::wrap(layers, self.prefix, out)?;
        Ok(Frames {
            frame: out,
            fragments,
        })
    }

    fn wrap(layers: &[Layer], mut start: usize, out: &mut Vec<u8>) -> io::Result<Vec<Vec<u8>>> {
        for (i, layer) in layers.iter().enumerate().rev() {
            let n = layer.prefix(true);
            start -= n;
            let bytes = &mut out[start..];
            let (header, body) = bytes.split_at_mut(n);
            match layer {
                Layer::Sudoku(sudoku) => {
                    let mut frame = Vec::with_capacity(start + sudoku.max_packet_len(body.len()));
                    frame.resize(start, 0);
                    sudoku.encode_packet(body, &mut frame);
                    *out = frame;
                }
                Layer::Salamander(password, gecko) => {
                    if let Some(gecko) = gecko
                        && body.first().is_some_and(|b| b & 0x80 != 0)
                    {
                        let id = gecko.id.fetch_add(1, Ordering::Relaxed) as u8;
                        let mut frames = Vec::new();
                        let chunks = gecko_frames(
                            body,
                            id,
                            gecko.min,
                            gecko.max,
                            start + n,
                            gecko.max_chunks,
                        );
                        for mut chunk in chunks {
                            random(&mut chunk[start..start + n])?;
                            salamander(password, &mut chunk[start..]);
                            let outer = Self::wrap(&layers[..i], start, &mut chunk)?;
                            if outer.is_empty() {
                                frames.push(chunk);
                            } else {
                                frames.extend(outer);
                            }
                        }
                        return Ok(frames);
                    }
                    random(header)?;
                    salamander(password, bytes);
                }
                Layer::Aes(key) => {
                    random(header)?;
                    let tag = key
                        .encrypt_in_place_detached(aes_gcm::Nonce::from_slice(header), &[], body)
                        .map_err(|_| io::Error::other("mKCP framing failed"))?;
                    out.extend_from_slice(&tag);
                }
                Layer::Original => {
                    header[4..].copy_from_slice(&(body.len() as u16).to_be_bytes());
                    let checksum = fnv1a32(&bytes[4..]);
                    bytes[..4].copy_from_slice(&checksum.to_be_bytes());
                    for i in 4..bytes.len() {
                        bytes[i] ^= bytes[i - 4];
                    }
                }
                Layer::Dns(template) => {
                    header.copy_from_slice(template);
                    random(&mut header[..2])?;
                }
                Layer::Dtls(seq) => {
                    header[..3].copy_from_slice(&[23, 254, 253]);
                    let sequence = seq.fetch_add(1, Ordering::Relaxed);
                    header[7..11].copy_from_slice(&sequence.to_be_bytes());
                    // Xray advances the synthetic length by 17, subtracting 50 above 100.
                    let length = u64::from(sequence) * 17;
                    let length = if length > 100 {
                        51 + (length - 51) % 50
                    } else {
                        length
                    };
                    header[12] = length as u8;
                }
                Layer::Wechat(seq) => {
                    header[..2].copy_from_slice(&[0xa1, 8]);
                    header[2..6].copy_from_slice(
                        &seq.fetch_add(1, Ordering::Relaxed)
                            .wrapping_add(1)
                            .to_be_bytes(),
                    );
                    header[6..].copy_from_slice(&[0, 16, 17, 24, 48, 34, 48]);
                }
                Layer::Srtp(seq) => {
                    header[2..].copy_from_slice(
                        &(seq.fetch_add(1, Ordering::Relaxed) as u16).to_be_bytes(),
                    );
                }
                // Xray's uTP fields and the first two SRTP bytes start at zero.
                Layer::Utp => {}
                Layer::Wireguard => header[0] = 4,
                Layer::Custom { send, .. } => {
                    let mut rest = header;
                    for item in send {
                        let (dst, tail) = rest.split_at_mut(item.size());
                        item.write(dst)?;
                        rest = tail;
                    }
                }
            }
        }
        Ok(Vec::new())
    }

    /// Decode in place. Malformed or unauthenticated packets never reach a session.
    pub(crate) fn open(&self, packet: &mut [u8], source: SocketAddr) -> Option<Opened> {
        let ip = source.ip().to_canonical();
        let sets = self.router.get().map(|router| router.rule_sets());
        for filter in &self.filters {
            if filter.blocked.matches(ip, sets.as_deref())?
                || !filter.allowed.is_empty() && !filter.allowed.matches(ip, sets.as_deref())?
            {
                return None;
            }
        }
        let mut data = 0..packet.len();
        let mut joined: Option<Vec<u8>> = None;
        for layer in &self.layers {
            let bytes = &mut joined.as_deref_mut().unwrap_or(packet)[data.clone()];
            let n = layer.prefix(false);
            if bytes.len() <= n || bytes.len() > UDP_SIZE && !matches!(layer, Layer::Sudoku(_)) {
                return None;
            }
            match layer {
                Layer::Sudoku(sudoku) => {
                    let len = sudoku.decode_packet(bytes)?;
                    if len == 0 {
                        return None;
                    }
                    data.end = data.start + len;
                }
                Layer::Salamander(password, gecko) => {
                    salamander(password, bytes);
                    if let Some(gecko) = gecko
                        && bytes[n] & 0x80 != 0
                    {
                        let whole = gecko
                            .receiver
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .accept(source, &bytes[n..])?;
                        data = 0..whole.len();
                        joined = Some(whole);
                        continue;
                    }
                }
                Layer::Aes(key) => {
                    let (nonce, body) = bytes.split_at_mut(n);
                    let (plain, tag) = body.split_last_chunk_mut::<16>()?;
                    key.decrypt_in_place_detached(
                        aes_gcm::Nonce::from_slice(nonce),
                        &[],
                        plain,
                        (&*tag).into(),
                    )
                    .ok()?;
                    data.end -= 16;
                }
                Layer::Original => {
                    for i in (4..bytes.len()).rev() {
                        bytes[i] ^= bytes[i - 4];
                    }
                    if ((bytes.len() - 6) as u16).to_be_bytes() != bytes[4..6]
                        || fnv1a32(&bytes[4..]).to_be_bytes() != bytes[..4]
                    {
                        return None;
                    }
                }
                Layer::Custom { recv, .. } => {
                    let mut rest = &bytes[..n];
                    for item in recv {
                        let (piece, tail) = rest.split_at(item.size());
                        if let Item::Bytes(expected) = item
                            && piece != expected.as_slice()
                        {
                            return None;
                        }
                        rest = tail;
                    }
                }
                _ => {}
            }
            data.start += n;
        }
        Some(Opened {
            range: data,
            joined,
        })
    }
}
