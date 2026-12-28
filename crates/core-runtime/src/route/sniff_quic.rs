//! QUIC client Initial sniffer (reference `common/sniff/quic.go`): strip the
//! header protection, open the Initial with the keys anyone can derive from
//! the DCID, reassemble the CRYPTO frames by offset and read the SNI out of
//! the ClientHello.
//!
//! Header shape alone says nothing -- any UDP payload can start with 0xc0 --
//! so nothing is called QUIC before the AEAD tag checks out. A ClientHello
//! with a post-quantum key share (Chrome, Firefox) is ~1.8 KB and does not fit
//! one 1200-byte datagram: the caller hands every datagram of the flow seen so
//! far, and [`Quic::NeedMore`] asks for the next one.

use std::sync::OnceLock;

use core_tls::rustls::Side;
use core_tls::rustls::quic::{Suite, Version};

/// RFC 9000 14.1: a datagram carrying a client Initial is padded to 1200.
const MIN_INITIAL_DATAGRAM: usize = 1200;
/// More CRYPTO than any ClientHello needs is a flood, not a handshake.
const MAX_CRYPTO: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Quic {
    NoMatch,
    /// An authenticated Initial whose ClientHello is still incomplete.
    NeedMore,
    /// The whole ClientHello, and its SNI when it carried one.
    Hello(Option<String>),
}

pub(super) fn sniff(datagrams: &[&[u8]]) -> Quic {
    let mut crypto = Crypto::default();
    let Some((first, rest)) = datagrams.split_first() else {
        return Quic::NoMatch;
    };
    let Some(dcid) = open_datagram(first, None, &mut crypto) else {
        return Quic::NoMatch;
    };
    // later datagrams of the same client keep the original DCID until the
    // server answers; anything else in the flow (0-RTT, junk) is ignored
    for datagram in rest {
        open_datagram(datagram, Some(&dcid), &mut crypto);
    }
    crypto.client_hello()
}

fn suite() -> Option<&'static Suite> {
    static SUITE: OnceLock<Option<Suite>> = OnceLock::new();
    SUITE
        .get_or_init(|| {
            core_tls::quic::initial_suite_from_provider(&core_tls::quic::configured_provider())
        })
        .as_ref()
}

fn varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = b.get(*pos..pos.checked_add(len)?)?;
    let mut v = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        v = (v << 8) | u64::from(*byte);
    }
    *pos += len;
    Some(v)
}

fn varint_usize(b: &[u8], pos: &mut usize) -> Option<usize> {
    usize::try_from(varint(b, pos)?).ok()
}

/// Open every client Initial coalesced into one datagram and feed their
/// CRYPTO frames to `crypto`. Returns the DCID when at least one Initial
/// authenticated (and, with `want`, carried that DCID).
fn open_datagram(datagram: &[u8], want: Option<&[u8]>, crypto: &mut Crypto) -> Option<Vec<u8>> {
    if datagram.len() < MIN_INITIAL_DATAGRAM {
        return None;
    }
    let mut rest = datagram;
    let mut opened: Option<Vec<u8>> = None;
    // long headers only: a short header runs to the end of the datagram
    while rest.first().is_some_and(|b| b & 0x80 != 0) {
        let Some((len, dcid, initial)) = long_header(rest) else {
            break;
        };
        if let Some(initial) = initial {
            let ours = want.is_none_or(|w| w == dcid);
            if ours && open_initial(&rest[..len], &initial, dcid, crypto).is_some() {
                opened.get_or_insert_with(|| dcid.to_vec());
            } else if opened.is_none() {
                // an Initial that does not open is not QUIC, or not this flow
                return None;
            }
        }
        rest = &rest[len..];
    }
    opened
}

struct Initial {
    version: Version,
    /// offset of the packet number field
    pn_at: usize,
}

/// Length of the long-header packet at the front of `b`, its DCID, and the
/// Initial bookkeeping when it is a client Initial of a version we know.
fn long_header(b: &[u8]) -> Option<(usize, &[u8], Option<Initial>)> {
    let first = *b.first()?;
    if first & 0x40 == 0 {
        return None; // fixed bit: Initials never grease it (RFC 9287 3)
    }
    let wire = u32::from_be_bytes(b.get(1..5)?.try_into().ok()?);
    let ty = (first >> 4) & 3;
    // RFC 9369 3.2 shuffles the type bits: v2 Initial is 1, Retry is 0
    let (version, is_initial, is_retry) = match wire {
        1 => (Version::V1, ty == 0, ty == 3),
        0x6b33_43cf => (Version::V2, ty == 1, ty == 0),
        _ => return None,
    };
    if is_retry {
        return None; // never sent by a client
    }
    let dcid_len = usize::from(*b.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    let dcid = b.get(6..6 + dcid_len)?;
    let mut pos = 6 + dcid_len;
    let scid_len = usize::from(*b.get(pos)?);
    if scid_len > 20 {
        return None;
    }
    pos += 1 + scid_len;
    if is_initial {
        let token = varint_usize(b, &mut pos)?;
        pos = pos.checked_add(token)?;
    }
    let length = varint_usize(b, &mut pos)?;
    let end = pos.checked_add(length)?;
    b.get(..end)?;
    let initial = is_initial.then_some(Initial {
        version,
        pn_at: pos,
    });
    Some((end, dcid, initial))
}

fn open_initial(packet: &[u8], initial: &Initial, dcid: &[u8], crypto: &mut Crypto) -> Option<()> {
    let keys = suite()?.keys(dcid, Side::Server, initial.version);
    let pn_at = initial.pn_at;
    // RFC 9001 5.4.2: the sample starts 4 bytes into the packet number field
    let sample = packet.get(pn_at + 4..pn_at + 4 + keys.remote.header.sample_len())?;
    let hdr_len = pn_at + 4;
    if hdr_len > 64 {
        return None;
    }
    let mut header_buf = [0u8; 64];
    header_buf[..hdr_len].copy_from_slice(packet.get(..hdr_len)?);
    let (first, rest) = header_buf[..hdr_len].split_at_mut(1);
    keys.remote
        .header
        .decrypt_in_place(sample, &mut first[0], &mut rest[pn_at - 1..])
        .ok()?;
    if header_buf[0] & 0x0c != 0 {
        return None; // reserved bits must be zero once unmasked
    }
    let pn_len = usize::from(header_buf[0] & 3) + 1;
    // nothing has been received in this space yet, so the truncated packet
    // number decodes to itself (RFC 9000 A.3 with an expected number of 0)
    let pn = header_buf[pn_at..pn_at + pn_len]
        .iter()
        .fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let header = &header_buf[..pn_at + pn_len];
    let mut payload = packet.get(header.len()..)?.to_vec();
    let plain = keys
        .remote
        .packet
        .decrypt_in_place(pn, header, &mut payload)
        .ok()?;
    frames(plain, crypto)
}

/// RFC 9000 12.4: an Initial carries PADDING, PING, ACK, CRYPTO and
/// CONNECTION_CLOSE only; anything else is a protocol violation.
fn frames(b: &[u8], crypto: &mut Crypto) -> Option<()> {
    let mut pos = 0;
    while pos < b.len() {
        match varint(b, &mut pos)? {
            0x00 | 0x01 => {}
            ty @ (0x02 | 0x03) => {
                varint(b, &mut pos)?; // largest acknowledged
                varint(b, &mut pos)?; // delay
                let ranges = varint(b, &mut pos)?;
                varint(b, &mut pos)?; // first range
                for _ in 0..ranges {
                    varint(b, &mut pos)?; // gap
                    varint(b, &mut pos)?; // range length
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        varint(b, &mut pos)?; // ECT0, ECT1, ECN-CE
                    }
                }
            }
            0x06 => {
                let offset = varint_usize(b, &mut pos)?;
                let len = varint_usize(b, &mut pos)?;
                let data = b.get(pos..pos.checked_add(len)?)?;
                pos += len;
                crypto.add(offset, data)?;
            }
            0x1c => {
                varint(b, &mut pos)?; // error code
                varint(b, &mut pos)?; // frame type
                let reason = varint_usize(b, &mut pos)?;
                pos = pos.checked_add(reason)?;
                b.get(..pos)?;
            }
            _ => return None,
        }
    }
    Some(())
}

/// CRYPTO stream fragments, kept by offset: browsers deliberately send them
/// out of order and overlapping.
#[derive(Default)]
struct Crypto {
    fragments: Vec<(usize, Vec<u8>)>,
    total: usize,
}

impl Crypto {
    fn add(&mut self, offset: usize, data: &[u8]) -> Option<()> {
        if offset.checked_add(data.len())? > MAX_CRYPTO {
            return None;
        }
        self.total += data.len();
        if self.total > MAX_CRYPTO {
            return None;
        }
        self.fragments.push((offset, data.to_vec()));
        Some(())
    }

    /// The contiguous prefix of the stream from offset 0.
    fn prefix(&mut self) -> Vec<u8> {
        self.fragments.sort_by_key(|(offset, _)| *offset);
        let mut out = Vec::new();
        for (offset, data) in &self.fragments {
            if *offset > out.len() {
                break;
            }
            let skip = out.len() - offset;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }

    fn client_hello(&mut self) -> Quic {
        let stream = self.prefix();
        if stream.len() < 4 {
            return Quic::NeedMore;
        }
        if stream[0] != 0x01 {
            return Quic::NoMatch; // the first handshake message is ClientHello
        }
        let body =
            (usize::from(stream[1]) << 16) | (usize::from(stream[2]) << 8) | usize::from(stream[3]);
        let need = 4 + body;
        if stream.len() < need {
            return Quic::NeedMore;
        }
        // the TLS parser reads records, so give the message one
        let Ok(rec_len) = u16::try_from(need) else {
            return Quic::Hello(None);
        };
        let mut record = Vec::with_capacity(5 + need);
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&rec_len.to_be_bytes());
        record.extend_from_slice(&stream[..need]);
        let sni = core_tls::hello::parse_record(&record)
            .ok()
            .map(|hello| hello.sni)
            .filter(|sni| !sni.is_empty());
        Quic::Hello(sni)
    }
}
