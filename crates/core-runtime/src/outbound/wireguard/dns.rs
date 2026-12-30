//! Resolve inner destinations through the tunnel. Peer endpoints use the node resolver.
use super::{Target, WireGuard, resolve_target};
use crate::dns::{codec, transport};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use lru::LruCache;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Cached {
    ips: Arc<[IpAddr]>,
    until: Instant,
}

pub(super) struct RemoteDns {
    servers: Vec<IpAddr>,
    cache: Mutex<LruCache<String, Cached>>,
}

impl RemoteDns {
    pub(super) fn new(mut servers: Vec<IpAddr>) -> Self {
        if servers.is_empty() {
            servers.extend(
                [
                    "1.1.1.1",
                    "1.0.0.1",
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001",
                ]
                .map(|s| s.parse::<IpAddr>().unwrap()),
            );
        }
        Self {
            servers,
            cache: Mutex::new(LruCache::new(1024.try_into().unwrap())),
        }
    }

    async fn lookup(&self, wg: &WireGuard, host: &str) -> io::Result<Arc<[IpAddr]>> {
        let host = codec::normalize_name(host);
        if let Some(hit) = self.cache.lock().unwrap().get(&host)
            && hit.until > Instant::now()
        {
            return Ok(hit.ips.clone());
        }

        let name = Name::from_utf8(format!("{host}.")).map_err(io::Error::other)?;
        let (v6, v4) = tokio::join!(
            self.query(wg, &name, RecordType::AAAA, wg.cfg.local_addr_v6.is_some()),
            self.query(wg, &name, RecordType::A, wg.cfg.local_addr_v4.is_some()),
        );
        let mut ips = Vec::new();
        let mut ttl = 300;
        // Xray's userspace stack tries IPv6 first when both families are configured.
        for answer in [v6, v4].into_iter().flatten() {
            for record in answer.answers {
                match record.data {
                    RData::A(a) if answer.queries[0].query_type() == RecordType::A => {
                        ips.push(IpAddr::V4(a.0))
                    }
                    RData::AAAA(a) if answer.queries[0].query_type() == RecordType::AAAA => {
                        ips.push(IpAddr::V6(a.0))
                    }
                    _ => continue,
                }
                ttl = ttl.min(record.ttl);
            }
        }
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "wireguard: no address from remote DNS",
            ));
        }
        let ips: Arc<[IpAddr]> = ips.into();
        if ttl > 0 {
            self.cache.lock().unwrap().put(
                host,
                Cached {
                    ips: ips.clone(),
                    until: Instant::now() + Duration::from_secs(ttl.into()),
                },
            );
        }
        Ok(ips)
    }

    async fn query(
        &self,
        wg: &WireGuard,
        name: &Name,
        kind: RecordType,
        enabled: bool,
    ) -> Option<Message> {
        if !enabled {
            return None;
        }
        let question = Query::query(name.clone(), kind);
        let id = getrandom::u32().ok()? as u16;
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(question);
        let wire = bytes::Bytes::from(request.to_vec().ok()?);
        for &ip in self.servers.iter().chain(&self.servers) {
            if (ip.is_ipv4() && wg.cfg.local_addr_v4.is_none())
                || (ip.is_ipv6() && wg.cfg.local_addr_v6.is_none())
            {
                continue;
            }
            let server = SocketAddr::new(ip, 53);
            if let Ok(reply) = wg.dns_exchange(server, &request, &wire).await {
                match reply.metadata.response_code {
                    ResponseCode::NoError if !lame_referral(&reply) => return Some(reply),
                    ResponseCode::NXDomain => return None,
                    _ => continue,
                }
            }
        }
        None
    }
}

fn lame_referral(reply: &Message) -> bool {
    reply.answers.is_empty() && !reply.metadata.authoritative && !reply.metadata.recursion_available
}

fn response(raw: &[u8], request: &Message) -> Option<Message> {
    let msg = codec::parse_message(raw).ok()?;
    (msg.metadata.id == request.metadata.id
        && msg.metadata.message_type == MessageType::Response
        && msg.metadata.op_code == OpCode::Query
        && msg.queries == request.queries)
        .then_some(msg)
}

impl WireGuard {
    async fn dns_exchange(
        &self,
        server: SocketAddr,
        request: &Message,
        wire: &bytes::Bytes,
    ) -> io::Result<Message> {
        const TIMEOUT: Duration = Duration::from_secs(5);
        let udp = async {
            let (tx, mut rx) = self.open_udp(server).await?;
            tx.send(wire.clone()).await?;
            loop {
                let raw = rx
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("wireguard: DNS session closed"))?;
                if let Some(reply) = response(&raw, request) {
                    return Ok::<_, io::Error>(reply);
                }
            }
        };
        let reply = tokio::time::timeout(TIMEOUT, udp).await??;
        if !reply.metadata.truncation {
            return Ok(reply);
        }
        // Xray gives the TCP retry a fresh deadline after a truncated UDP reply.
        let tcp = async {
            let stream = self.connect_tcp_ip(server).await?;
            let raw = transport::exchange_stream(stream, wire).await?;
            response(&raw, request)
                .filter(|r| !r.metadata.truncation)
                .ok_or_else(|| io::Error::other("wireguard: invalid TCP DNS response"))
        };
        tokio::time::timeout(TIMEOUT, tcp).await?
    }

    pub(super) async fn dial_target<T, F: Future<Output = io::Result<T>>>(
        &self,
        target: &Target,
        dial: impl Fn(SocketAddr) -> F,
    ) -> io::Result<T> {
        let (Some(dns), Target::Domain(host, port)) = (&self.remote_dns, target) else {
            return dial(resolve_target(target).await?).await;
        };
        if let Ok(ip) = host.parse() {
            return dial(SocketAddr::new(ip, *port)).await;
        }
        let ips = dns.lookup(self, host).await?;
        let mut error = io::Error::from(io::ErrorKind::NotFound);
        for &ip in ips.iter() {
            match dial(SocketAddr::new(ip, *port)).await {
                Ok(conn) => return Ok(conn),
                Err(e) => error = e,
            }
        }
        Err(error)
    }
}
