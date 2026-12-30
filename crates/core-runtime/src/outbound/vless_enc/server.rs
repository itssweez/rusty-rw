//! Xray VLESS Encryption server. One instance per listener, with a shared
//! bounded ticket cache. No decrypted bytes reach VLESS before authentication.
use super::*;
use ml_kem::kem::DecapsulationKey;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

enum PrivateKey {
    X25519(x25519_dalek::StaticSecret),
    Mlkem(Box<DecapsulationKey<MlKem768Params>>),
}

struct Relay {
    secret: PrivateKey,
    public: Vec<u8>,
    hash: [u8; 32],
}

struct Session {
    pfs: [u8; 64],
    expires: Instant,
    used: HashSet<[u8; 32]>,
}

pub(crate) struct ServerInstance {
    relays: Vec<Relay>,
    xor_mode: u32,
    lifetime: (u16, u16),
    padding_lens: PaddingBlocks,
    padding_gaps: PaddingBlocks,
    sessions: Mutex<HashMap<[u8; 16], Session>>,
}

fn invalid() -> io::Error {
    io::Error::other("vless-enc: invalid client hello")
}

impl ServerInstance {
    pub(crate) fn from_config(obj: &Value, at: &str) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(value) = obj.get("decryption") else {
            return Ok(None);
        };
        let raw = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("{at}: expected decryption string"))?;
        if raw == "none" {
            return Ok(None);
        }
        let spec = core_config::vless_enc::parse_server_decryption(raw)
            .map_err(|e| anyhow::anyhow!("{at}: parse decryption: {e}"))?;
        let mut relays = Vec::new();
        for bytes in spec.keys {
            let (secret, public) = if bytes.len() == 32 {
                let key = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(bytes).unwrap());
                let public = x25519_dalek::PublicKey::from(&key).as_bytes().to_vec();
                (PrivateKey::X25519(key), public)
            } else {
                let d = ml_kem::B32::try_from(&bytes[..32]).map_err(|_| invalid())?;
                let z = ml_kem::B32::try_from(&bytes[32..]).map_err(|_| invalid())?;
                let (key, ek) = MlKem768::generate_deterministic(&d, &z);
                (PrivateKey::Mlkem(Box::new(key)), ek.as_bytes().to_vec())
            };
            relays.push(Relay {
                hash: blake3_sum256(&public),
                public,
                secret,
            });
        }
        let (padding_lens, padding_gaps) = split_padding(&spec.padding)?;
        let lifetime = match spec.seconds_to {
            Some(to) => (spec.seconds_from, to),
            None => (spec.seconds_from / 2, spec.seconds_from),
        };
        Ok(Some(Arc::new(Self {
            relays,
            xor_mode: spec.xor_mode,
            lifetime,
            padding_lens,
            padding_gaps,
            sessions: Mutex::default(),
        })))
    }

    fn issue_ticket(&self, pfs: [u8; 64]) -> [u8; 16] {
        let mut ticket = [0; 16];
        rand_fill(&mut ticket);
        let (from, to) = self.lifetime;
        let mut seconds = from + rand_int(usize::from(to - from) + 1) as u16;
        if seconds > 0 {
            let now = Instant::now();
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if sessions.len() >= 4096 {
                sessions.retain(|_, s| s.expires > now);
            }
            // At capacity, only offer a full handshake, never evict a live
            // ticket's replay history while still accepting that ticket.
            if sessions.len() >= 4096 {
                seconds = 0;
            } else {
                ticket[..2].copy_from_slice(&seconds.to_be_bytes());
                sessions.insert(
                    ticket,
                    Session {
                        pfs,
                        expires: now + Duration::from_secs(u64::from(seconds)),
                        used: HashSet::new(),
                    },
                );
            }
        }
        ticket[..2].copy_from_slice(&seconds.to_be_bytes());
        ticket
    }

    fn resume(&self, ticket: &[u8], nfs: [u8; 32]) -> Option<[u8; 64]> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions.get_mut(ticket)?;
        if session.expires <= Instant::now()
            || session.used.len() >= 1024
            || !session.used.insert(nfs)
        {
            return None;
        }
        Some(session.pfs)
    }

    async fn read_relays(&self, conn: &mut AnyStream, iv: &[u8; 16]) -> io::Result<[u8; 32]> {
        let mut nfs = [0; 32];
        for (index, relay) in self.relays.iter().enumerate() {
            let mut data = vec![
                0;
                match relay.secret {
                    PrivateKey::X25519(_) => 32,
                    PrivateKey::Mlkem(_) => MLKEM_CT_LEN,
                }
            ];
            if index > 0 {
                let mut ctr = new_ctr(&nfs, iv);
                let mut hash = [0; 32];
                conn.read_exact(&mut hash).await?;
                ctr.apply_keystream(&mut hash);
                if hash != relay.hash {
                    return Err(invalid());
                }
                conn.read_exact(&mut data).await?;
                ctr.apply_keystream(&mut data[..32]);
            } else {
                conn.read_exact(&mut data).await?;
            }
            if self.xor_mode > 0 {
                new_ctr(&relay.public, iv).apply_keystream(&mut data);
            }
            nfs = match &relay.secret {
                PrivateKey::X25519(sk) => {
                    let bytes: [u8; 32] = data.try_into().map_err(|_| invalid())?;
                    if bytes[31] > 127 {
                        return Err(invalid());
                    }
                    shared_key(sk, &bytes.into())?
                }
                PrivateKey::Mlkem(dk) => {
                    let bytes: [u8; MLKEM_CT_LEN] = data.try_into().map_err(|_| invalid())?;
                    dk.decapsulate(&bytes.into()).map_err(|_| invalid())?.0
                }
            };
        }
        Ok(nfs)
    }

    pub(crate) async fn handshake(&self, mut conn: AnyStream) -> io::Result<AnyStream> {
        let mut iv = [0; 16];
        conn.read_exact(&mut iv).await?;
        let nfs = self.read_relays(&mut conn, &iv).await?;
        let mut length = [0; 18];
        conn.read_exact(&mut length).await?;
        let mut nonce = [0; 12];
        increase_nonce(&mut nonce);
        let (aes, aead, len) = [true, false]
            .into_iter()
            .find_map(|aes| {
                let aead = RecordAead::new(&iv, &nfs, aes);
                let len = aead.open(&nonce, &length, &[]).ok()?;
                Some((aes, aead, decode_length(&len)))
            })
            .ok_or_else(invalid)?;
        increase_nonce(&mut nonce);

        if len == 32 && self.lifetime.1 > 0 {
            let mut encrypted = [0; 32];
            conn.read_exact(&mut encrypted).await?;
            let ticket = aead.open(&nonce, &encrypted, &[]).map_err(|_| invalid())?;
            let Some(pfs) = self.resume(&ticket, nfs) else {
                // A failed ticket must invalidate the client's cache. Xray
                // signals this with an invalid first record after the IV.
                let mut noise = vec![0; 1279 + rand_int(1001)];
                rand_fill(&mut noise);
                noise[16] |= 0x80;
                conn.write_all(&noise).await?;
                conn.flush().await?;
                return Err(invalid());
            };
            let united = [pfs.as_slice(), nfs.as_slice()].concat();
            let mut random = [0; 16];
            rand_fill(&mut random);
            let mut stream = EncryptedConn::new(
                conn,
                RecordAead::new(&random, &united, aes),
                Some(RecordAead::new(&encrypted, &united, aes)),
            );
            stream.pre_write = Some(random.to_vec());
            if self.xor_mode == 2 {
                stream.xor_out_ctr = Some(new_ctr(&united, &random));
                stream.xor_in_ctr = Some(new_ctr(&united, &iv));
            }
            return Ok(Box::new(stream));
        }
        if len != MLKEM_EK_LEN + 32 + 16 {
            return Err(invalid());
        }
        let mut client = vec![0; len];
        conn.read_exact(&mut client).await?;
        aead.open_region(&nonce, &[], &mut client)
            .map_err(|_| invalid())?;

        // Authenticate all client padding before allocating a session.
        increase_nonce(&mut nonce);
        conn.read_exact(&mut length).await?;
        let padding_len = aead.open(&nonce, &length, &[]).map_err(|_| invalid())?;
        let mut padding = vec![0; decode_length(&padding_len)];
        conn.read_exact(&mut padding).await?;
        increase_nonce(&mut nonce);
        aead.open_region(&nonce, &[], &mut padding)
            .map_err(|_| invalid())?;

        let ek = kem_public_key(&client[..MLKEM_EK_LEN])?;
        let (ct, k) = ek.encapsulate(&mut OsRngCore).map_err(|_| invalid())?;
        let peer: [u8; 32] = client[MLKEM_EK_LEN..].try_into().map_err(|_| invalid())?;
        let sk = x25519_dalek::StaticSecret::random_from_rng(OsRngCore);
        let mut pfs = [0; 64];
        pfs[..32].copy_from_slice(&k.0);
        pfs[32..].copy_from_slice(&shared_key(&sk, &peer.into())?);
        let united = [pfs.as_slice(), nfs.as_slice()].concat();
        let server = [ct.as_slice(), x25519_dalek::PublicKey::from(&sk).as_bytes()].concat();
        let down = RecordAead::new(&server, &united, aes);
        let up = RecordAead::new(&client, &united, aes);
        let ticket = self.issue_ticket(pfs);
        let (total, lens, gaps) = create_padding(&self.padding_lens, &self.padding_gaps);
        let mut hello = aead.seal(&MAX_NONCE, &server, &[]);
        let mut out_nonce = [0; 12];
        increase_nonce(&mut out_nonce);
        hello.extend(down.seal(&out_nonce, &ticket, &[]));
        increase_nonce(&mut out_nonce);
        hello.extend(down.seal(&out_nonce, &encode_length(total - 18), &[]));
        increase_nonce(&mut out_nonce);
        hello.extend(down.seal(&out_nonce, &vec![0; total - 34], &[]));
        send_hello(&mut conn, &hello, lens, gaps).await?;
        let mut stream = EncryptedConn::new(conn, down, Some(up));
        stream.out_nonce = out_nonce;
        if self.xor_mode == 2 {
            stream.xor_out_ctr = Some(new_ctr(&united, &ticket));
            stream.xor_in_ctr = Some(new_ctr(&united, &iv));
        }
        Ok(Box::new(stream))
    }
}
