//! Encrypted datagram protocol for the QFLTL "blast" UDP file transfer.
//!
//! Replaces the old plaintext blast path, which threw away the ML-KEM
//! ciphertext and sent files in the clear. Now:
//! ```text
//! sender -> receiver : "PK_REQ"
//! receiver -> sender : ML-KEM-768 public key (1184 B)
//! sender checks fingerprint(pk) == pinned fingerprint, else aborts
//! sender -> receiver : "CT" || Encaps(pk)            (1090 B)
//! both derive per-direction AES-256-GCM keys (HKDF, transcript-bound)
//! counter 0            : metadata (name, size, chunk size), sealed
//! counter 1..=N        : file chunk idx = counter - 1, sealed
//! counter 2^63 + seq   : control (META_ACK, END_TRANSFER, END_ACK), sealed
//! ```
//! Chunks carry their own index, so out-of-order delivery across lanes
//! lands at the right offset, and a duplicate or replayed chunk is dropped
//! by the receiver's bitmap. Receiver identity is pinned by fingerprint;
//! sender authentication is the receiver's IP allow-list (use ductei-sync's
//! v3 mutual handshake when sender identity must be cryptographic).

use crate::{encapsulate, fingerprint, DatagramChannel, KemKeypair, Role, PUBLIC_KEY_LEN};
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

pub const MAX_FNAME: usize = 255;
pub const MAX_FILE: u64 = 10 * 1024 * 1024 * 1024;
pub const MIN_CHUNK: usize = 512;
pub const MAX_CHUNK: usize = 60_000;
pub const DEFAULT_CHUNK: usize = 1200;
pub const CT_TAG: &[u8] = b"CT";
pub const CT_MSG_LEN: usize = 2 + 1088;
const CTRL_BASE: u64 = 1 << 63;
const AAD_META: &[u8] = b"qfltl blast meta v1";
const AAD_DATA: &[u8] = b"qfltl blast data v1";
const AAD_CTRL: &[u8] = b"qfltl blast ctrl v1";

pub fn fp_hex(fp: &[u8; 32]) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_fp_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Load the receiver's long-lived identity seed, creating it (owner-only on
/// Unix) the first time. Windows: plain file, protect the folder; the
/// DPAPI-wrapped store in ductei-sync is the stronger option.
pub fn load_or_create_identity(path: &Path) -> io::Result<KemKeypair> {
    match fs::read(path) {
        Ok(seed) => {
            let seed = Zeroizing::new(seed);
            KemKeypair::from_seed_bytes(&seed)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)?;
            }
            let kp = KemKeypair::generate();
            let seed = Zeroizing::new(kp.seed_bytes());
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            use std::io::Write;
            let mut f = o.open(path)?;
            f.write_all(&seed)?;
            f.sync_all()?;
            Ok(kp)
        }
        Err(e) => Err(e),
    }
}

/// Sender: verify the receiver's key against the pinned fingerprint, then
/// build the handshake message and the channel.
pub fn sender_begin(
    receiver_pub: &[u8],
    pinned_fp: &[u8; 32],
) -> Result<(Vec<u8>, DatagramChannel), &'static str> {
    if receiver_pub.len() != PUBLIC_KEY_LEN {
        return Err("receiver public key has wrong length");
    }
    let fp = fingerprint(receiver_pub);
    if &fp != pinned_fp {
        return Err("receiver public key does not match the pinned fingerprint");
    }
    let (ct, ss) = encapsulate(receiver_pub)?;
    let transcript = [&fp[..], &ct[..]].concat();
    let chan = DatagramChannel::from_secret(Role::Client, &*ss, &transcript)?;
    let mut msg = Vec::with_capacity(CT_MSG_LEN);
    msg.extend_from_slice(CT_TAG);
    msg.extend_from_slice(&ct);
    Ok((msg, chan))
}

/// Receiver: turn a handshake message into a channel.
pub fn receiver_accept(kp: &KemKeypair, msg: &[u8]) -> Result<DatagramChannel, &'static str> {
    if msg.len() != CT_MSG_LEN || &msg[..2] != CT_TAG {
        return Err("not a handshake message");
    }
    let ct = &msg[2..];
    let ss = kp.decapsulate(ct)?;
    let fp = kp.fingerprint();
    let transcript = [&fp[..], ct].concat();
    DatagramChannel::from_secret(Role::Server, &*ss, &transcript)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub size: u64,
    pub chunk: usize,
}

/// Strip any directory part (both separators, every OS) and refuse names
/// that could escape the output folder.
pub fn sanitize_name(raw: &str) -> Option<String> {
    let name = raw.rsplit(|c| c == '/' || c == '\\').next()?.to_string();
    if name.is_empty() || name == "." || name == ".." || name.contains([':', '\0']) {
        return None;
    }
    Some(name)
}

pub fn seal_meta(
    ch: &DatagramChannel,
    name: &str,
    size: u64,
    chunk: usize,
) -> Result<Vec<u8>, &'static str> {
    let n = name.as_bytes();
    if n.is_empty() || n.len() > MAX_FNAME {
        return Err("bad file name length");
    }
    if size == 0 || size > MAX_FILE {
        return Err("file size out of range");
    }
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk) {
        return Err("chunk size out of range");
    }
    let mut p = Vec::with_capacity(4 + n.len() + 12);
    p.extend_from_slice(&(n.len() as u32).to_be_bytes());
    p.extend_from_slice(n);
    p.extend_from_slice(&size.to_be_bytes());
    p.extend_from_slice(&(chunk as u32).to_be_bytes());
    ch.seal(0, AAD_META, &p)
}

pub fn open_meta(ch: &DatagramChannel, datagram: &[u8]) -> Option<Meta> {
    let (ctr, p) = ch.open(datagram, AAD_META).ok()?;
    if ctr != 0 || p.len() < 4 {
        return None;
    }
    let nl = u32::from_be_bytes(p[..4].try_into().ok()?) as usize;
    if nl == 0 || nl > MAX_FNAME || p.len() != 4 + nl + 8 + 4 {
        return None;
    }
    let name = sanitize_name(std::str::from_utf8(&p[4..4 + nl]).ok()?)?;
    let size = u64::from_be_bytes(p[4 + nl..4 + nl + 8].try_into().ok()?);
    let chunk = u32::from_be_bytes(p[4 + nl + 8..].try_into().ok()?) as usize;
    if size == 0 || size > MAX_FILE || !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk) {
        return None;
    }
    Some(Meta { name, size, chunk })
}

pub fn seal_chunk(ch: &DatagramChannel, idx: u64, chunk: &[u8]) -> Result<Vec<u8>, &'static str> {
    if idx >= CTRL_BASE - 1 {
        return Err("chunk index out of range");
    }
    ch.seal(idx + 1, AAD_DATA, chunk)
}

pub fn open_chunk(ch: &DatagramChannel, datagram: &[u8]) -> Option<(u64, Vec<u8>)> {
    let (ctr, p) = ch.open(datagram, AAD_DATA).ok()?;
    if ctr == 0 || ctr >= CTRL_BASE {
        return None;
    }
    Some((ctr - 1, p))
}

/// Control message (`seq` distinguishes message kinds; re-sending the same
/// `seq` with the same label is fine).
pub fn seal_ctrl(ch: &DatagramChannel, seq: u32, label: &[u8]) -> Result<Vec<u8>, &'static str> {
    ch.seal(CTRL_BASE + seq as u64, AAD_CTRL, label)
}

pub fn open_ctrl(ch: &DatagramChannel, datagram: &[u8]) -> Option<Vec<u8>> {
    let (ctr, p) = ch.open(datagram, AAD_CTRL).ok()?;
    if ctr < CTRL_BASE {
        return None;
    }
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (KemKeypair, DatagramChannel, DatagramChannel) {
        let kp = KemKeypair::generate();
        let fp = kp.fingerprint();
        let (msg, sender) = sender_begin(&kp.public_bytes(), &fp).unwrap();
        let recv = receiver_accept(&kp, &msg).unwrap();
        (kp, sender, recv)
    }

    #[test]
    fn full_transfer_roundtrip_out_of_order() {
        let (_kp, s, r) = pair();
        let m = seal_meta(&s, "a.bin", 3000, 1200).unwrap();
        assert_eq!(
            open_meta(&r, &m),
            Some(Meta { name: "a.bin".into(), size: 3000, chunk: 1200 })
        );
        let c2 = seal_chunk(&s, 2, b"third").unwrap();
        let c0 = seal_chunk(&s, 0, b"first").unwrap();
        assert_eq!(open_chunk(&r, &c2), Some((2, b"third".to_vec())));
        assert_eq!(open_chunk(&r, &c0), Some((0, b"first".to_vec())));
        let end = seal_ctrl(&s, 0, b"END_TRANSFER").unwrap();
        assert_eq!(open_ctrl(&r, &end), Some(b"END_TRANSFER".to_vec()));
        let ack = seal_ctrl(&r, 1, b"END_ACK").unwrap();
        assert_eq!(open_ctrl(&s, &ack), Some(b"END_ACK".to_vec()));
    }

    #[test]
    fn plaintext_is_not_on_the_wire() {
        let (_kp, s, _r) = pair();
        let c = seal_chunk(&s, 0, b"SECRETSECRETSECRET").unwrap();
        assert!(!c.windows(6).any(|w| w == b"SECRET"));
    }

    #[test]
    fn wrong_pin_is_refused() {
        let kp = KemKeypair::generate();
        assert!(sender_begin(&kp.public_bytes(), &[0u8; 32]).is_err());
    }

    #[test]
    fn tamper_reflection_and_type_confusion_fail() {
        let (_kp, s, r) = pair();
        let mut c = seal_chunk(&s, 0, b"x").unwrap();
        c[9] ^= 1;
        assert!(open_chunk(&r, &c).is_none());
        let c = seal_chunk(&s, 0, b"x").unwrap();
        assert!(open_chunk(&s, &c).is_none()); // sender cannot open its own (reflection)
        assert!(open_ctrl(&r, &c).is_none()); // data is not control
        let m = seal_meta(&s, "a", 10, 512).unwrap();
        assert!(open_chunk(&r, &m).is_none()); // meta is not data
    }

    #[test]
    fn other_receiver_cannot_decrypt() {
        let (_kp, s, _r) = pair();
        let (_kp2, _s2, r2) = pair();
        let c = seal_chunk(&s, 0, b"x").unwrap();
        assert!(open_chunk(&r2, &c).is_none());
    }

    #[test]
    fn meta_rejects_hostile_values() {
        let (_kp, s, _r) = pair();
        assert!(seal_meta(&s, "", 10, 1200).is_err());
        assert!(seal_meta(&s, "a", MAX_FILE + 1, 1200).is_err());
        assert!(seal_meta(&s, "a", 10, 1).is_err());
        assert_eq!(sanitize_name("..\\..\\evil.exe").as_deref(), Some("evil.exe"));
        assert_eq!(sanitize_name("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_name(".."), None);
        assert_eq!(sanitize_name("C:x"), None);
    }

    #[test]
    fn fp_hex_roundtrip() {
        let fp = KemKeypair::generate().fingerprint();
        assert_eq!(parse_fp_hex(&fp_hex(&fp)), Some(fp));
        assert_eq!(parse_fp_hex("zz"), None);
    }
}
