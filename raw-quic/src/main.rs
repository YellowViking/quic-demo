//! QUIC by hand: a plain UDP socket, and every packet built, encrypted,
//! decrypted and parsed in this file. It performs a real QUIC v1 handshake
//! with a web server, sends one HTTP/3 GET, and prints every packet in both
//! directions together with what was done to process it.
//!
//! Run with: cargo run -- www.cloudflare.com /
//!
//! This is a teaching tool, not a safe client: it does NOT verify the server
//! certificate, never retransmits, and ignores flow control.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

use aes::cipher::{generic_array::GenericArray, BlockEncrypt};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f,
    0x0a,
];
const SPACE: [&str; 3] = ["Initial", "Handshake", "1-RTT"];
const BODY_CAP: usize = 16 * 1024;

// ---------------------------------------------------------------- helpers

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS randomness");
    b
}

/// QUIC variable-length integer: the top two bits of the first byte give the length.
fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend((v as u16 | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend((v as u32 | 0x8000_0000).to_be_bytes());
    } else {
        out.extend((v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, i: 0 }
    }
    fn done(&self) -> bool {
        self.i >= self.b.len()
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.i)?;
        self.i += 1;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.i..self.i.checked_add(n)?)?;
        self.i += n;
        Some(s)
    }
    fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let mut v = (first & 0x3f) as u64;
        for _ in 1..(1usize << (first >> 6)) {
            v = v << 8 | self.u8()? as u64;
        }
        Some(v)
    }
    /// HPACK/QPACK prefix integer whose first byte has already been read.
    fn prefix_int(&mut self, first: u8, bits: u32) -> Option<u64> {
        let max = (1u64 << bits) - 1;
        let mut v = first as u64 & max;
        if v == max {
            let mut shift = 0;
            loop {
                let b = self.u8()?;
                v += ((b & 0x7f) as u64) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
        }
        Some(v)
    }
}

/// Reassembles an ordered byte stream from (offset, data) pieces.
#[derive(Default)]
struct Reasm {
    buf: Vec<u8>,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl Reasm {
    fn push(&mut self, off: u64, data: &[u8]) {
        self.pending.insert(off, data.to_vec());
        while let Some((&o, _)) = self.pending.iter().next() {
            let have = self.buf.len() as u64;
            if o > have {
                break; // gap: wait for the missing piece
            }
            let d = self.pending.remove(&o).unwrap();
            let skip = (have - o) as usize;
            if skip < d.len() {
                self.buf.extend_from_slice(&d[skip..]);
            }
        }
    }
}

// ---------------------------------------------------------------- crypto

/// HKDF-Extract, which is just HMAC-SHA256(salt, input).
fn extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec()
}

/// TLS 1.3 HKDF-Expand-Label (RFC 8446, section 7.1).
fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend(full.as_bytes());
    info.push(context.len() as u8);
    info.extend(context);
    let mut out = vec![0u8; len];
    Hkdf::<Sha256>::from_prk(secret).expect("prk").expand(&info, &mut out).expect("expand");
    out
}

/// The three keys QUIC derives from each TLS secret (RFC 9001, section 5.1).
struct Keys {
    key: Vec<u8>, // AES-128-GCM key for the payload
    iv: Vec<u8>,  // XORed with the packet number to make the nonce
    hp: Vec<u8>,  // AES key that masks the packet number and flag bits
}

impl Keys {
    fn from_secret(secret: &[u8]) -> Keys {
        Keys {
            key: expand_label(secret, "quic key", &[], 16),
            iv: expand_label(secret, "quic iv", &[], 12),
            hp: expand_label(secret, "quic hp", &[], 16),
        }
    }
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n.copy_from_slice(&self.iv);
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }
    /// Header protection mask: AES-ECB of 16 bytes sampled from the ciphertext.
    fn hp_mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = GenericArray::clone_from_slice(sample);
        aes::Aes128::new_from_slice(&self.hp).unwrap().encrypt_block(&mut block);
        block.into()
    }
}

/// Encrypt a packet. `header` ends with a 4-byte packet number.
fn seal(k: &Keys, mut header: Vec<u8>, pn: u64, payload: &[u8]) -> Vec<u8> {
    let pn_off = header.len() - 4;
    let aead = Aes128Gcm::new_from_slice(&k.key).unwrap();
    let ct = aead
        .encrypt(Nonce::from_slice(&k.nonce(pn)), Payload { msg: payload, aad: &header })
        .expect("encrypt");
    let mask = k.hp_mask(&ct[..16]);
    header[0] ^= mask[0] & if header[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    for i in 0..4 {
        header[pn_off + i] ^= mask[1 + i];
    }
    header.extend(ct);
    header
}

/// Remove header protection and decrypt. Returns (packet number, pn length, plaintext).
fn open(k: &Keys, pkt: &[u8], pn_off: usize, largest: Option<u64>) -> Option<(u64, usize, Vec<u8>)> {
    if pkt.len() < pn_off + 20 {
        return None;
    }
    let mut p = pkt.to_vec();
    let mask = k.hp_mask(&p[pn_off + 4..pn_off + 20]);
    p[0] ^= mask[0] & if p[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    let pn_len = (p[0] & 3) as usize + 1;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        p[pn_off + i] ^= mask[1 + i];
        truncated = truncated << 8 | p[pn_off + i] as u64;
    }
    let pn = decode_pn(largest, truncated, pn_len);
    let (aad, ct) = p.split_at(pn_off + pn_len);
    let aead = Aes128Gcm::new_from_slice(&k.key).unwrap();
    let pt = aead.decrypt(Nonce::from_slice(&k.nonce(pn)), Payload { msg: ct, aad }).ok()?;
    Some((pn, pn_len, pt))
}

/// Recover a full packet number from its truncated form (RFC 9000, appendix A.3).
fn decode_pn(largest: Option<u64>, truncated: u64, len: usize) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << (len * 8);
    let candidate = (expected & !(win - 1)) | truncated;
    if candidate + win / 2 <= expected {
        candidate + win
    } else if candidate > expected + win / 2 && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

// ---------------------------------------------------------------- TLS ClientHello

fn ext(out: &mut Vec<u8>, id: u16, body: &[u8]) {
    out.extend(id.to_be_bytes());
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
}

fn transport_param(out: &mut Vec<u8>, id: u64, value: u64) {
    let mut v = Vec::new();
    put_varint(&mut v, value);
    put_varint(out, id);
    put_varint(out, v.len() as u64);
    out.extend(v);
}

fn client_hello(host: &str, public_key: &[u8; 32], scid: &[u8]) -> Vec<u8> {
    let mut exts = Vec::new();

    // server_name: which site we want (sent in the clear inside the Initial packet)
    let mut sni = ((host.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend((host.len() as u16).to_be_bytes());
    sni.extend(host.as_bytes());
    ext(&mut exts, 0, &sni);

    ext(&mut exts, 10, &[0, 2, 0x00, 0x1d]); // supported_groups: x25519
    ext(
        &mut exts,
        13, // signature_algorithms
        &[0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1],
    );
    ext(&mut exts, 16, &[0, 3, 2, b'h', b'3']); // ALPN: h3
    ext(&mut exts, 43, &[2, 3, 4]); // supported_versions: TLS 1.3

    let mut share = vec![0, 36, 0x00, 0x1d, 0, 32];
    share.extend(public_key);
    ext(&mut exts, 51, &share); // key_share: our x25519 public key

    // quic_transport_parameters: QUIC settings ride inside the TLS handshake
    let mut tp = Vec::new();
    transport_param(&mut tp, 0x01, 30_000); // max_idle_timeout (ms)
    transport_param(&mut tp, 0x04, 16 << 20); // initial_max_data
    transport_param(&mut tp, 0x05, 16 << 20); // initial_max_stream_data_bidi_local
    transport_param(&mut tp, 0x06, 16 << 20); // initial_max_stream_data_bidi_remote
    transport_param(&mut tp, 0x07, 16 << 20); // initial_max_stream_data_uni
    transport_param(&mut tp, 0x08, 16); // initial_max_streams_bidi
    transport_param(&mut tp, 0x09, 16); // initial_max_streams_uni
    put_varint(&mut tp, 0x0f); // initial_source_connection_id
    put_varint(&mut tp, scid.len() as u64);
    tp.extend(scid);
    ext(&mut exts, 0x39, &tp);

    let mut body = vec![3, 3]; // legacy_version
    body.extend(random::<32>());
    body.push(0); // legacy_session_id: empty in QUIC
    body.extend([0, 2, 0x13, 0x01]); // cipher_suites: TLS_AES_128_GCM_SHA256
    body.extend([1, 0]); // compression: none
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);

    let mut msg = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    msg.extend(body);
    msg
}

fn tls_name(t: u8) -> &'static str {
    match t {
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "NewSessionTicket",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        15 => "CertificateVerify",
        20 => "Finished",
        _ => "unknown message",
    }
}

// ---------------------------------------------------------------- frames

enum Frame {
    Crypto(u64, Vec<u8>),
    Stream { id: u64, off: u64, fin: bool, data: Vec<u8> },
    Close(String),
    Other,
}

/// Parse a decrypted payload into (description, frame, ack-eliciting?) triples.
fn parse_frames(payload: &[u8]) -> Vec<(String, Frame, bool)> {
    let mut r = Reader::new(payload);
    let mut out = Vec::new();
    while !r.done() {
        match parse_frame(&mut r) {
            Some(f) => out.push(f),
            None => {
                out.push(("(unparsed remainder)".into(), Frame::Other, false));
                break;
            }
        }
    }
    out
}

fn parse_frame(r: &mut Reader) -> Option<(String, Frame, bool)> {
    let ty = r.varint()?;
    let other = |s: String| Some((s, Frame::Other, true));
    match ty {
        0x00 => {
            let mut n = 1;
            while r.b.get(r.i) == Some(&0) {
                r.i += 1;
                n += 1;
            }
            Some((format!("PADDING x{n}"), Frame::Other, false))
        }
        0x01 => other("PING".into()),
        0x02 | 0x03 => {
            let largest = r.varint()?;
            let delay = r.varint()?;
            let count = r.varint()?;
            let first = r.varint()?;
            let mut lo = largest - first.min(largest);
            let mut ranges = format!("{lo}..={largest}");
            for _ in 0..count {
                let gap = r.varint()?;
                let len = r.varint()?;
                let hi = lo.saturating_sub(gap + 2);
                lo = hi.saturating_sub(len);
                ranges += &format!(", {lo}..={hi}");
            }
            if ty == 0x03 {
                for _ in 0..3 {
                    r.varint()?;
                }
            }
            Some((format!("ACK packets {ranges} (ack delay field {delay})"), Frame::Other, false))
        }
        0x04 => other(format!("RESET_STREAM id={} code={} final={}", r.varint()?, r.varint()?, r.varint()?)),
        0x05 => other(format!("STOP_SENDING id={} code={}", r.varint()?, r.varint()?)),
        0x06 => {
            let off = r.varint()?;
            let len = r.varint()? as usize;
            let data = r.take(len)?.to_vec();
            Some((format!("CRYPTO offset={off} len={len}"), Frame::Crypto(off, data), true))
        }
        0x07 => {
            let len = r.varint()? as usize;
            r.take(len)?;
            other(format!("NEW_TOKEN len={len}"))
        }
        0x08..=0x0f => {
            let id = r.varint()?;
            let off = if ty & 4 != 0 { r.varint()? } else { 0 };
            let data = if ty & 2 != 0 {
                let len = r.varint()? as usize;
                r.take(len)?.to_vec()
            } else {
                r.take(r.b.len() - r.i)?.to_vec() // no length: runs to the end of the packet
            };
            let fin = ty & 1 != 0;
            let desc = format!("STREAM id={id} offset={off} len={}{}", data.len(), if fin { " FIN" } else { "" });
            Some((desc, Frame::Stream { id, off, fin, data }, true))
        }
        0x10 => other(format!("MAX_DATA {}", r.varint()?)),
        0x11 => other(format!("MAX_STREAM_DATA id={} max={}", r.varint()?, r.varint()?)),
        0x12 | 0x13 => other(format!("MAX_STREAMS {} = {}", if ty == 0x12 { "bidi" } else { "uni" }, r.varint()?)),
        0x14 => other(format!("DATA_BLOCKED {}", r.varint()?)),
        0x15 => other(format!("STREAM_DATA_BLOCKED id={} at={}", r.varint()?, r.varint()?)),
        0x16 | 0x17 => other(format!("STREAMS_BLOCKED {}", r.varint()?)),
        0x18 => {
            let seq = r.varint()?;
            let retire = r.varint()?;
            let len = r.u8()? as usize;
            let cid = r.take(len)?;
            r.take(16)?; // stateless reset token
            other(format!("NEW_CONNECTION_ID seq={seq} retire_prior_to={retire} id={}", hex(cid)))
        }
        0x19 => other(format!("RETIRE_CONNECTION_ID seq={}", r.varint()?)),
        0x1a => other(format!("PATH_CHALLENGE {}", hex(r.take(8)?))),
        0x1b => other(format!("PATH_RESPONSE {}", hex(r.take(8)?))),
        0x1c | 0x1d => {
            let code = r.varint()?;
            if ty == 0x1c {
                r.varint()?; // offending frame type
            }
            let len = r.varint()? as usize;
            let reason = String::from_utf8_lossy(r.take(len)?).into_owned();
            let desc = format!("CONNECTION_CLOSE code=0x{code:x} reason=\"{reason}\"");
            Some((desc.clone(), Frame::Close(desc), false))
        }
        0x1e => other("HANDSHAKE_DONE".into()),
        _ => None,
    }
}

fn crypto_frame(data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x06, 0x00];
    put_varint(&mut f, data.len() as u64);
    f.extend(data);
    f
}

fn stream_frame(id: u64, fin: bool, data: &[u8]) -> Vec<u8> {
    let mut f = vec![if fin { 0x0b } else { 0x0a }]; // LEN bit set, offset 0
    put_varint(&mut f, id);
    put_varint(&mut f, data.len() as u64);
    f.extend(data);
    f
}

// ---------------------------------------------------------------- HTTP/3

/// A HEADERS frame using only QPACK static-table references and plain literals.
fn h3_request(host: &str, path: &str) -> Vec<u8> {
    let mut block = vec![0x00, 0x00]; // required insert count 0, base 0: no dynamic table
    block.push(0xc0 | 17); // :method GET     (static index 17)
    block.push(0xc0 | 23); // :scheme https   (static index 23)
    if path == "/" {
        block.push(0xc0 | 1); // :path /      (static index 1)
    } else {
        block.push(0x50 | 1); // :path, name from static index 1, literal value
        block.push(path.len() as u8);
        block.extend(path.as_bytes());
    }
    block.push(0x50); // :authority, name from static index 0, literal value
    block.push(host.len() as u8);
    block.extend(host.as_bytes());
    block.extend([0x5f, 95 - 15]); // user-agent, name from static index 95
    let ua = b"raw-quic-demo/0.1";
    block.push(ua.len() as u8);
    block.extend(ua);

    let mut frame = vec![0x01]; // HTTP/3 frame type: HEADERS
    put_varint(&mut frame, block.len() as u64);
    frame.extend(block);
    frame
}

fn static_field(idx: u64) -> String {
    match idx {
        4 => "content-length: 0".into(),
        24 => ":status: 103".into(),
        25 => ":status: 200".into(),
        26 => ":status: 304".into(),
        27 => ":status: 404".into(),
        28 => ":status: 503".into(),
        46 => "content-type: application/json".into(),
        52 => "content-type: text/html; charset=utf-8".into(),
        53 => "content-type: text/plain".into(),
        54 => "content-type: text/plain;charset=utf-8".into(),
        63 => ":status: 100".into(),
        64 => ":status: 204".into(),
        65 => ":status: 206".into(),
        66 => ":status: 302".into(),
        67 => ":status: 400".into(),
        68 => ":status: 403".into(),
        69 => ":status: 421".into(),
        70 => ":status: 425".into(),
        71 => ":status: 500".into(),
        n => format!("static-table entry {n}"),
    }
}

fn static_name(idx: u64) -> String {
    match idx {
        4 => "content-length".into(),
        6 => "date".into(),
        12 => "location".into(),
        14 => "set-cookie".into(),
        24..=28 | 63..=71 => ":status".into(),
        44..=54 => "content-type".into(),
        92 => "server".into(),
        n => format!("static-name {n}"),
    }
}

fn qpack_string(r: &mut Reader, first: u8, bits: u32, huffman: bool) -> Option<String> {
    let len = r.prefix_int(first, bits)? as usize;
    let raw = r.take(len)?;
    Some(if huffman { format!("<{len} Huffman-coded bytes>") } else { String::from_utf8_lossy(raw).into_owned() })
}

/// Decode what a static-only decoder can: indexed fields and non-Huffman literals.
fn print_headers(block: &[u8]) {
    let mut r = Reader::new(block);
    let (Some(ric), Some(_base)) = (r.u8(), r.u8()) else { return };
    if ric != 0 {
        println!("        (header block uses the dynamic table; not decoded)");
        return;
    }
    while let Some(b) = r.u8() {
        let line = if b & 0xc0 == 0xc0 {
            r.prefix_int(b, 6).map(static_field)
        } else if b & 0xc0 == 0x40 && b & 0x10 != 0 {
            let name = r.prefix_int(b, 4).map(static_name);
            let v = r.u8();
            match (name, v) {
                (Some(n), Some(v)) => qpack_string(&mut r, v, 7, v & 0x80 != 0).map(|s| format!("{n}: {s}")),
                _ => None,
            }
        } else if b & 0xe0 == 0x20 {
            let name = qpack_string(&mut r, b, 3, b & 0x08 != 0);
            let v = r.u8();
            match (name, v) {
                (Some(n), Some(v)) => qpack_string(&mut r, v, 7, v & 0x80 != 0).map(|s| format!("{n}: {s}")),
                _ => None,
            }
        } else {
            None
        };
        match line {
            Some(l) => println!("        {l}"),
            None => break,
        }
    }
}

/// Walk the HTTP/3 frames on the request stream. Returns the body received so far.
fn h3_response(stream: &[u8], print: bool) -> Vec<u8> {
    let mut r = Reader::new(stream);
    let mut body = Vec::new();
    while !r.done() {
        let (Some(ty), Some(len)) = (r.varint(), r.varint()) else { break };
        let avail = (len as usize).min(r.b.len() - r.i);
        let data = r.take(avail).unwrap();
        match ty {
            0x00 => body.extend(data),
            0x01 if print => {
                println!("      HTTP/3 HEADERS frame, {len} bytes of QPACK:");
                print_headers(data);
            }
            _ => {}
        }
    }
    body
}

// ---------------------------------------------------------------- connection

struct Conn {
    sock: UdpSocket,
    dcid: Vec<u8>, // where we address packets: random at first, then the server's choice
    scid: Vec<u8>, // our own connection ID
    got_server_cid: bool,
    rx: [Option<Keys>; 3],
    tx: [Option<Keys>; 3],
    next_pn: [u64; 3],
    seen: [BTreeSet<u64>; 3],
    ack_due: [bool; 3],
    crypto: [Reasm; 3],
    tls_pos: [usize; 3],
    transcript: Vec<u8>, // every TLS handshake message so far, for the key schedule
    private_key: [u8; 32],
    client_hs_secret: Vec<u8>,
    master_secret: Vec<u8>,
    client_finished: Option<Vec<u8>>,
    request_sent: bool,
    streams: BTreeMap<u64, (Reasm, Option<u64>)>,
    stash: Vec<(usize, Vec<u8>, usize)>, // packets that arrived before their keys
    closed: bool,
    sent: usize,
    received: usize,
    quiet: bool, // after the first response packets, print one line per packet
}

impl Conn {
    fn build(&mut self, space: usize, payload: &[u8], what: &str) -> Vec<u8> {
        let pn = self.next_pn[space];
        self.next_pn[space] += 1;
        let header = if space == 2 {
            let mut h = vec![0x43]; // short header, 4-byte packet number
            h.extend(&self.dcid);
            h.extend((pn as u32).to_be_bytes());
            h
        } else {
            let mut h = vec![if space == 0 { 0xc3 } else { 0xe3 }]; // long header: Initial / Handshake
            h.extend(1u32.to_be_bytes()); // version 1
            h.push(self.dcid.len() as u8);
            h.extend(&self.dcid);
            h.push(self.scid.len() as u8);
            h.extend(&self.scid);
            if space == 0 {
                h.push(0); // token length
            }
            h.extend(((4 + payload.len() + 16) as u16 | 0x4000).to_be_bytes()); // length
            h.extend((pn as u32).to_be_bytes());
            h
        };
        let header_hex = hex(&header);
        let pkt = seal(self.tx[space].as_ref().expect("send keys"), header, pn, payload);
        if self.quiet {
            println!("    {} packet, pn {pn}, {} bytes: {what}", SPACE[space], pkt.len());
        } else {
            println!("    {} packet, pn {pn}, {} bytes", SPACE[space], pkt.len());
            println!("      header before protection: {header_hex}");
            println!("      on the wire, first 32 bytes: {}", hex(&pkt[..32.min(pkt.len())]));
            println!("      frames: {what}");
        }
        pkt
    }

    fn send(&mut self, datagram: &[u8]) {
        self.sock.send(datagram).expect("send");
        self.sent += 1;
    }

    fn ack_frame(&self, space: usize) -> Vec<u8> {
        let mut ranges: Vec<(u64, u64)> = Vec::new(); // (high, low), descending
        for &pn in self.seen[space].iter().rev() {
            match ranges.last_mut() {
                Some((_, lo)) if *lo == pn + 1 => *lo = pn,
                _ => ranges.push((pn, pn)),
            }
        }
        ranges.truncate(16);
        let mut f = vec![0x02];
        put_varint(&mut f, ranges[0].0); // largest acknowledged
        put_varint(&mut f, 0); // ack delay
        put_varint(&mut f, ranges.len() as u64 - 1);
        put_varint(&mut f, ranges[0].0 - ranges[0].1);
        for w in ranges.windows(2) {
            put_varint(&mut f, w[0].1 - w[1].0 - 2); // gap
            put_varint(&mut f, w[1].0 - w[1].1); // range length
        }
        f
    }

    /// A UDP datagram can carry several QUIC packets back to back.
    fn on_datagram(&mut self, d: &[u8]) {
        self.received += 1;
        if !self.quiet {
            println!("\n<<< server -> client: datagram of {} bytes", d.len());
        }
        let mut off = 0;
        while off < d.len() {
            let first = d[off];
            if first & 0x80 != 0 {
                let mut r = Reader::new(&d[off..]);
                let parsed = (|| {
                    r.u8()?;
                    let version = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
                    let dlen = r.u8()? as usize;
                    r.take(dlen)?;
                    let slen = r.u8()? as usize;
                    let scid = r.take(slen)?.to_vec();
                    Some((version, scid))
                })();
                let Some((version, scid)) = parsed else { break };
                let ty = (first >> 4) & 3;
                if version == 0 {
                    println!("    Version Negotiation packet: the server does not speak QUIC v1");
                    self.closed = true;
                    return;
                }
                if ty == 3 {
                    println!("    Retry packet: the server wants an address-validation token (not handled here)");
                    self.closed = true;
                    return;
                }
                if ty == 0 {
                    let Some(token_len) = r.varint() else { break };
                    if r.take(token_len as usize).is_none() {
                        break;
                    }
                }
                let Some(length) = r.varint() else { break };
                let pn_off = r.i;
                let end = (off + pn_off + length as usize).min(d.len());
                let space = if ty == 0 { 0 } else { 1 };
                if ty == 1 {
                    println!("    0-RTT packet (unexpected), skipped");
                } else {
                    self.on_packet(space, &d[off..end], pn_off, Some(scid));
                }
                off = end;
            } else if first & 0x40 != 0 {
                // Short header: no length field, so it runs to the end of the datagram.
                let pn_off = 1 + self.scid.len();
                self.on_packet(2, &d[off..], pn_off, None);
                break;
            } else {
                break;
            }
        }
    }

    fn on_packet(&mut self, space: usize, pkt: &[u8], pn_off: usize, scid: Option<Vec<u8>>) {
        let Some(keys) = self.rx[space].as_ref() else {
            println!("    {} packet, {} bytes: keys not derived yet, buffered", SPACE[space], pkt.len());
            self.stash.push((space, pkt.to_vec(), pn_off));
            return;
        };
        let largest = self.seen[space].iter().next_back().copied();
        let Some((pn, pn_len, plain)) = open(keys, pkt, pn_off, largest) else {
            println!("    {} packet, {} bytes: authentication failed, dropped", SPACE[space], pkt.len());
            return;
        };
        self.seen[space].insert(pn);
        if let (0, false, Some(scid)) = (space, self.got_server_cid, scid) {
            println!("    (server chose connection ID {}; all later packets are addressed to it)", hex(&scid));
            self.dcid = scid;
            self.got_server_cid = true;
        }

        let frames = parse_frames(&plain);
        if self.quiet {
            let list: Vec<&str> = frames.iter().map(|f| f.0.as_str()).collect();
            println!("<<< {} pn {pn}, {} bytes: {}", SPACE[space], pkt.len(), list.join("; "));
        } else {
            println!("    {} packet, {} bytes", SPACE[space], pkt.len());
            println!("      on the wire, first 32 bytes: {}", hex(&pkt[..32.min(pkt.len())]));
            println!("      1. header protection removed -> packet number {pn} ({pn_len} byte(s) on the wire)");
            println!("      2. AES-128-GCM tag verified -> {} bytes of frames:", plain.len());
        }
        for (desc, frame, eliciting) in frames {
            if !self.quiet {
                println!("         {desc}");
            }
            self.ack_due[space] |= eliciting;
            match frame {
                Frame::Crypto(off, data) => {
                    self.crypto[space].push(off, &data);
                    self.process_tls(space);
                }
                Frame::Stream { id, off, fin, data } => {
                    let s = self.streams.entry(id).or_default();
                    if fin {
                        s.1 = Some(off + data.len() as u64);
                    }
                    let before = s.0.buf.len();
                    s.0.push(off, &data);
                    if id & 3 == 3 && before == 0 && !s.0.buf.is_empty() {
                        let kind = match s.0.buf[0] {
                            0 => "HTTP/3 control stream (carries SETTINGS)",
                            2 => "QPACK encoder stream",
                            3 => "QPACK decoder stream",
                            _ => "reserved/unknown stream type",
                        };
                        println!("         -> stream {id} is server-opened and one-way: {kind}");
                    }
                }
                Frame::Close(desc) => {
                    println!("    server closed the connection: {desc}");
                    self.closed = true;
                }
                Frame::Other => {}
            }
        }
    }

    /// Pull complete TLS handshake messages out of the CRYPTO stream and act on them.
    fn process_tls(&mut self, space: usize) {
        loop {
            let buf = &self.crypto[space].buf;
            let pos = self.tls_pos[space];
            if buf.len() < pos + 4 {
                return;
            }
            let len = (buf[pos + 1] as usize) << 16 | (buf[pos + 2] as usize) << 8 | buf[pos + 3] as usize;
            if buf.len() < pos + 4 + len {
                return; // message continues in a later CRYPTO frame
            }
            let msg = buf[pos..pos + 4 + len].to_vec();
            self.tls_pos[space] += 4 + len;
            println!("         -> TLS {} complete ({} bytes)", tls_name(msg[0]), msg.len());
            match msg[0] {
                2 => {
                    self.transcript.extend(&msg);
                    self.on_server_hello(&msg);
                }
                8 | 11 | 15 => self.transcript.extend(&msg),
                20 => {
                    self.transcript.extend(&msg);
                    self.on_server_finished();
                }
                _ => {}
            }
        }
    }

    fn on_server_hello(&mut self, msg: &[u8]) {
        let key_share = (|| {
            let mut r = Reader::new(msg);
            r.take(4 + 2 + 32)?; // header, legacy_version, random
            let sid = r.u8()? as usize;
            r.take(sid)?;
            let suite = r.take(2)?.to_vec();
            r.take(1 + 2)?; // compression, extensions length
            while !r.done() {
                let id = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
                let len = u16::from_be_bytes(r.take(2)?.try_into().ok()?) as usize;
                let body = r.take(len)?;
                if id == 51 && body.len() == 36 {
                    return Some((suite, <[u8; 32]>::try_from(&body[4..]).ok()?));
                }
            }
            None
        })();
        let Some((suite, server_public)) = key_share else {
            println!("    ServerHello without an x25519 key share (HelloRetryRequest?), giving up");
            self.closed = true;
            return;
        };
        println!("            cipher suite 0x{}, server x25519 key {}", hex(&suite), hex(&server_public));

        // TLS 1.3 key schedule (RFC 8446, section 7.1), then QUIC keys from each secret.
        let shared = x25519_dalek::x25519(self.private_key, server_public);
        let zero = [0u8; 32];
        let empty_hash = Sha256::digest(b"");
        let early = extract(&zero, &zero);
        let handshake = extract(&expand_label(&early, "derived", &empty_hash, 32), &shared);
        let th = Sha256::digest(&self.transcript); // ClientHello..ServerHello
        let client = expand_label(&handshake, "c hs traffic", &th, 32);
        let server = expand_label(&handshake, "s hs traffic", &th, 32);
        self.tx[1] = Some(Keys::from_secret(&client));
        self.rx[1] = Some(Keys::from_secret(&server));
        self.master_secret = extract(&expand_label(&handshake, "derived", &empty_hash, 32), &zero);
        self.client_hs_secret = client;
        println!("         -> x25519 shared secret computed; Handshake keys derived");
    }

    fn on_server_finished(&mut self) {
        let th = Sha256::digest(&self.transcript); // ClientHello..server Finished
        let client = expand_label(&self.master_secret, "c ap traffic", &th, 32);
        let server = expand_label(&self.master_secret, "s ap traffic", &th, 32);
        self.tx[2] = Some(Keys::from_secret(&client));
        self.rx[2] = Some(Keys::from_secret(&server));
        // Our Finished is an HMAC over the whole transcript, keyed from the handshake secret.
        let finished_key = expand_label(&self.client_hs_secret, "finished", &[], 32);
        let mut fin = vec![20, 0, 0, 32];
        fin.extend(extract(&finished_key, &th));
        self.client_finished = Some(fin);
        println!("         -> 1-RTT (application) keys derived; certificate NOT verified in this demo");
    }

    /// Reply to whatever the last datagram made possible.
    fn respond(&mut self, host: &str, path: &str) {
        // Packets that arrived before their keys can be processed now.
        for (space, pkt, pn_off) in std::mem::take(&mut self.stash) {
            self.on_packet(space, &pkt, pn_off, None);
        }

        if let (Some(fin), false) = (self.client_finished.clone(), self.request_sent) {
            println!("\n>>> client -> server: handshake finished, request sent");
            let mut hs = self.ack_frame(1);
            hs.extend(crypto_frame(&fin));
            let p1 = self.build(1, &hs, "ACK; CRYPTO [TLS Finished]");

            let mut app = Vec::new();
            if !self.seen[2].is_empty() {
                app.extend(self.ack_frame(2));
            }
            app.extend(stream_frame(2, false, &[0x00, 0x04, 0x00])); // control stream: type 0, empty SETTINGS
            app.extend(stream_frame(6, false, &[0x02])); // QPACK encoder stream
            app.extend(stream_frame(10, false, &[0x03])); // QPACK decoder stream
            app.extend(stream_frame(0, true, &h3_request(host, path)));
            let what = format!(
                "STREAM 2 [HTTP/3 control: SETTINGS]; STREAM 6, 10 [QPACK]; STREAM 0 FIN [HEADERS: GET https://{host}{path}]"
            );
            let p2 = self.build(2, &app, &what);
            println!("    datagram of {} bytes (two packets coalesced)", p1.len() + p2.len());
            self.send(&[p1, p2].concat());
            self.request_sent = true;
            self.ack_due = [false; 3];
            self.quiet = true;
            println!("\n--- from here on, one line per packet ---");
        } else if self.request_sent && self.ack_due[2] {
            let ack = self.ack_frame(2);
            let p = self.build(2, &ack, "ACK");
            self.send(&p);
            self.ack_due[2] = false;
        } else if !self.request_sent && self.ack_due[1] && self.tx[1].is_some() {
            // The server may be waiting for proof of our address before sending more.
            println!("\n>>> client -> server: acknowledge Handshake packets");
            let ack = self.ack_frame(1);
            let p = self.build(1, &ack, "ACK");
            self.send(&p);
            self.ack_due[1] = false;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = args.get(1).map(String::as_str).unwrap_or("www.cloudflare.com");
    let path = args.get(2).map(String::as_str).unwrap_or("/");

    let addr = (host, 443)
        .to_socket_addrs()
        .expect("DNS lookup")
        .find(|a| a.is_ipv4())
        .expect("an IPv4 address");
    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind");
    sock.connect(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    println!("GET https://{host}{path} over QUIC v1, UDP to {addr}");

    // Connection IDs are just random bytes. The first destination ID also seeds the Initial keys.
    let dcid: [u8; 8] = random();
    let scid: [u8; 8] = random();
    let private_key: [u8; 32] = random();
    let public_key = x25519_dalek::x25519(private_key, x25519_dalek::X25519_BASEPOINT_BYTES);

    // Initial keys come from a published salt and the destination connection ID,
    // so the server (and anyone watching) can derive them from the packet itself.
    let initial = extract(&INITIAL_SALT_V1, &dcid);
    let client_initial = expand_label(&initial, "client in", &[], 32);
    let server_initial = expand_label(&initial, "server in", &[], 32);
    println!("\nInitial secret = HKDF-Extract(v1 salt, destination connection ID {})", hex(&dcid));
    let tx0 = Keys::from_secret(&client_initial);
    println!("  client Initial key {}  iv {}  hp {}", hex(&tx0.key), hex(&tx0.iv), hex(&tx0.hp));

    let hello = client_hello(host, &public_key, &scid);
    let mut c = Conn {
        sock,
        dcid: dcid.to_vec(),
        scid: scid.to_vec(),
        got_server_cid: false,
        rx: [Some(Keys::from_secret(&server_initial)), None, None],
        tx: [Some(tx0), None, None],
        next_pn: [0; 3],
        seen: Default::default(),
        ack_due: [false; 3],
        crypto: Default::default(),
        tls_pos: [0; 3],
        transcript: hello.clone(),
        private_key,
        client_hs_secret: Vec::new(),
        master_secret: Vec::new(),
        client_finished: None,
        request_sent: false,
        streams: BTreeMap::new(),
        stash: Vec::new(),
        closed: false,
        sent: 0,
        received: 0,
        quiet: false,
    };

    // Datagram 1: an Initial packet with the ClientHello, padded so the datagram is 1,200 bytes.
    println!("\n>>> client -> server: datagram of 1200 bytes");
    let mut payload = crypto_frame(&hello);
    let overhead = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 4 + 16;
    let padding = 1200 - overhead - payload.len();
    payload.resize(1200 - overhead, 0);
    let what = format!("CRYPTO offset=0 len={} [TLS ClientHello: SNI {host}, ALPN h3, x25519 key]; PADDING x{padding}", hello.len());
    let pkt = c.build(0, &payload, &what);
    c.send(&pkt);

    let mut buf = [0u8; 65535];
    let mut outcome = "timed out waiting for the server";
    while !c.closed {
        let n = match c.sock.recv(&mut buf) {
            Ok(n) => n,
            Err(_) => break,
        };
        c.on_datagram(&buf[..n]);
        c.respond(host, path);

        if let Some((stream, fin)) = c.streams.get(&0) {
            let complete = *fin == Some(stream.buf.len() as u64);
            if complete || h3_response(&stream.buf, false).len() >= BODY_CAP {
                outcome = if complete { "response complete (FIN received)" } else { "stopped after 16 KB of body" };
                // CONNECTION_CLOSE (application): error code 0x100 = H3_NO_ERROR
                println!("\n>>> client -> server: close");
                let p = c.build(2, &[0x1d, 0x41, 0x00, 0x00], "CONNECTION_CLOSE code=0x100 (H3_NO_ERROR)");
                c.send(&p);
                break;
            }
        }
    }

    println!("\n=== {outcome}: {} datagrams sent, {} received ===", c.sent, c.received);
    if let Some((stream, _)) = c.streams.get(&0) {
        println!("\nStream 0, reassembled ({} bytes):", stream.buf.len());
        let body = h3_response(&stream.buf, true);
        let text = String::from_utf8_lossy(&body[..body.len().min(600)]).into_owned();
        println!("      HTTP/3 DATA, {} bytes of body. First 600:\n{text}", body.len());
    }
}
