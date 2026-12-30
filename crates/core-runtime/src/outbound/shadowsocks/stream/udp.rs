use std::io;

use tokio::net::UdpSocket;

use super::{AEAD_TAG, Cipher, Method, Shadowsocks, Target, derive_subkey, uot};
use crate::inbound::shadowsocks::decode_target;
use crate::outbound::{
    dial,
    packet::udp_bridge_timeout,
    proxy::encode_target,
    quic::udp_loopback_pair,
    shadowsocks::{crypto::seal_datagram, udp2022},
};

fn open<'a>(method: Method, key: &[u8], packet: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let (salt, body) = packet
        .split_at_mut_checked(method.salt_len())
        .ok_or_else(|| io::Error::other("short Shadowsocks UDP salt"))?;
    let (subkey, len) = derive_subkey(method, key, salt);
    Cipher::new(method, &subkey[..len]).open_slice(0, body)?;
    Ok(&body[..body.len() - AEAD_TAG])
}

impl Shadowsocks {
    pub async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        if let Some(version) = self.uot_version {
            return uot::connect(self, target, version).await;
        }
        if self.tls.is_some() || (self.dial.detour.is_some() && self.dial.hop.is_none()) {
            return Err(io::Error::other(
                "native Shadowsocks UDP cannot bypass TLS or a detour",
            ));
        }
        let address = encode_target(target)?;
        let remote = if let Some(hop) = &self.dial.hop {
            let server = self.dial.proxy_target(&self.server, self.port).await?;
            hop.connect_udp(&server).await?
        } else {
            let server = dial::resolve_with(&self.server, self.port, self.dial.domain_strategy)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("no Shadowsocks server address"))?;
            dial::connect_udp(server, &self.dial).await?
        };
        let (local, peer) = udp_loopback_pair().await?;
        let idle = udp_bridge_timeout();
        let target = target.clone();
        let method = self.method;
        let key = self.master_key.clone();
        let mut session = method
            .is_2022()
            .then(|| udp2022::Client::new(method, key.clone(), self.identity.clone()))
            .transpose()?;
        tokio::spawn(async move {
            let mut input = vec![0; u16::MAX as usize];
            let mut out = Vec::with_capacity(1500);
            loop {
                // Both directions share a receive buffer and one idle timer.
                let upload = tokio::select! {
                    Ok(()) = peer.readable() => true,
                    Ok(()) = remote.readable() => false,
                    _ = tokio::time::sleep(idle) => break,
                };
                let source = if upload { &peer } else { &remote };
                let n = match source.try_recv(&mut input) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                };
                if upload {
                    out.clear();
                    let sealed = match &mut session {
                        Some(client) => client.seal(&mut out, &address, &input[..n]),
                        None => seal_datagram(method, &key, &address, &input[..n], &mut out),
                    };
                    if sealed.is_err() {
                        break;
                    }
                    if out.len() <= 65507 && remote.send(&out).await.is_err() {
                        break;
                    }
                } else {
                    let body = match &mut session {
                        Some(client) => client.open(&mut input[..n]),
                        None => open(method, &key, &mut input[..n]),
                    };
                    let Ok(body) = body else { continue };
                    let Ok((from, offset)) = decode_target(body) else {
                        continue;
                    };
                    if from != target
                        && (matches!(target, Target::Ip(_)) || from.port() != target.port())
                    {
                        continue;
                    }
                    if peer.send(&body[offset..]).await.is_err() {
                        break;
                    }
                }
            }
        });
        Ok(local)
    }
}
