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

use crate::{encapsulate, fingerprint, keystore, DatagramChannel, KemKeypair, Role, PUBLIC_KEY_LEN};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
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
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Load the receiver's long-lived identity seed, creating it the first time.
///
/// `path` names the plain seed file (default `receiver.identity.seed`). Where
/// it is stored depends on the platform:
///
/// * Windows: DPAPI (Data Protection API) wrapped in user scope, next to
///   `path` as `<path>.dpapi`. A copied or backed-up file is useless to any
///   other user or machine. A legacy plain seed at `path` is migrated on
///   first load: the wrapped copy is read back and compared before the plain
///   file is removed, so a failure leaves the original untouched. The
///   fingerprint senders pinned does not change, the seed is the same. If the
///   plain file cannot be removed right then (an antivirus or backup handle),
///   the load still succeeds and the removal is retried at every later load.
/// * Elsewhere: `path` itself, created owner-only (0o600) from the first byte.
///
/// A new identity is generated only when neither stored form exists, and that
/// is decided by the two reads of the stored forms themselves. It is never
/// inferred from an error raised while migrating or writing, so a stray
/// "not found" cannot trigger a silent regenerate that would change the
/// fingerprint senders pinned.
///
/// Creation is atomic and never overwrites: the bytes go to a private temp
/// file, are flushed, then hard-linked into place. `hard_link` fails if the
/// target already exists, so two processes (or threads) racing to create the
/// identity cannot clobber each other (the loser reads the winner's seed),
/// and a crash mid-write can never leave a truncated seed behind. On a
/// filesystem without hard links the target is created exclusively and written
/// in place instead: it still never replaces an existing file, but a crash in
/// that window can leave a short file, which later loads report as an error
/// (never a regenerate) for the operator to deal with.
///
/// A seed that exists but is the wrong length or unreadable is an error, never
/// a silent regenerate, so a pinned fingerprint is not lost by accident.
pub fn load_or_create_identity(path: &Path) -> io::Result<KemKeypair> {
    if let Some(kp) = read_identity(path)? {
        return Ok(kp);
    }
    create_identity(path)
}

/// Where the seed is actually stored for a given plain path.
fn stored_path(path: &Path) -> PathBuf {
    if keystore::AVAILABLE {
        let mut s = path.as_os_str().to_owned();
        s.push(".dpapi");
        PathBuf::from(s)
    } else {
        path.to_path_buf()
    }
}

fn from_seed(seed: &[u8]) -> io::Result<KemKeypair> {
    KemKeypair::from_seed_bytes(seed).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// `Ok(None)` means exactly one thing: neither stored form exists. Every other
/// problem (unreadable, wrong length, failed unwrap, failed migration) is an
/// `Err`, so the caller can never mistake it for "no identity yet".
fn read_identity(path: &Path) -> io::Result<Option<KemKeypair>> {
    if keystore::AVAILABLE {
        match fs::read(stored_path(path)) {
            Ok(wrapped) => {
                let seed = keystore::unprotect(&wrapped)?;
                let kp = from_seed(&seed)?;
                retire_plain_seed(path, &seed);
                return Ok(Some(kp));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    // The plain seed: the only form off Windows, a legacy one on Windows.
    let seed = match fs::read(path) {
        Ok(s) => Zeroizing::new(s),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let kp = from_seed(&seed)?;
    if keystore::AVAILABLE {
        migrate_plain_seed(path, &seed)?;
    }
    Ok(Some(kp))
}

/// Windows: wrap a legacy plain seed, verify the wrapped copy, then remove
/// the plain file. Any failure before the final remove leaves the plain seed.
fn migrate_plain_seed(path: &Path, seed: &[u8]) -> io::Result<()> {
    let wrapped_path = stored_path(path);
    // Created now, or already there because another process migrated first.
    // Either way the wrapped copy is read back and compared below.
    write_new_atomic(&wrapped_path, &keystore::protect(seed)?)?;
    let wrapped = match fs::read(&wrapped_path) {
        Ok(w) => w,
        // Gone again between write and read (antivirus, backup tool). Reported
        // as a different error kind on purpose: it must never be read as
        // "no identity exists".
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::other(
                "wrapped identity vanished during migration; the plain seed was left in place",
            ))
        }
        Err(e) => return Err(e),
    };
    let back = keystore::unprotect(&wrapped)?;
    if back.as_slice() != seed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrapped identity does not match the plain seed; leaving the plain file in place",
        ));
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        // The wrapped copy is verified, so the identity is safe. A plain copy
        // that cannot be removed right now is retried at the next load.
        Err(e) => eprintln!(
            "qfltl: could not remove the plain identity seed {} ({e}); will retry at the next load",
            path.display()
        ),
    }
    Ok(())
}

/// Windows: a plain seed sitting next to the wrapped one is a leftover. If it
/// is the same seed, try again to remove it. If it differs, leave it alone and
/// say so. Never fails the load: the wrapped identity is already verified.
fn retire_plain_seed(path: &Path, wrapped_seed: &[u8]) {
    let plain = match fs::read(path) {
        Ok(p) => Zeroizing::new(p),
        // Absent (the normal case) or unreadable: nothing to retire.
        Err(_) => return,
    };
    if plain.as_slice() != wrapped_seed {
        eprintln!(
            "qfltl: {} differs from the wrapped identity and was left in place; remove it by hand if it is stale",
            path.display()
        );
        return;
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => eprintln!(
            "qfltl: could not remove the leftover plain identity seed {} ({e}); will retry at the next load",
            path.display()
        ),
    }
}

fn create_identity(path: &Path) -> io::Result<KemKeypair> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let kp = KemKeypair::generate();
    let seed = Zeroizing::new(kp.seed_bytes());
    let bytes = if keystore::AVAILABLE {
        let wrapped = Zeroizing::new(keystore::protect(&seed)?);
        // Prove the blob unwraps to this seed before it becomes the only copy.
        if keystore::unprotect(&wrapped)?.as_slice() != seed.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "freshly wrapped identity does not unwrap to the generated seed",
            ));
        }
        wrapped
    } else {
        Zeroizing::new(seed.to_vec())
    };
    match write_new_atomic(&stored_path(path), &bytes)? {
        Placed::Created => Ok(kp),
        // Someone else created it first: use theirs, not ours. Theirs is the
        // identity senders may already have pinned.
        Placed::Existed => read_identity(path)?.ok_or_else(|| {
            io::Error::other("identity file appeared and vanished again while it was being created")
        }),
    }
}

/// What a create-if-absent write did.
#[derive(Debug, PartialEq, Eq)]
enum Placed {
    /// This call created the file.
    Created,
    /// The file was already there; it was not touched.
    Existed,
}

/// A temp name next to `path`, unique per process, per call and per instant.
fn tmp_sibling(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut name = path.file_name().map(|s| s.to_os_string()).unwrap_or_default();
    name.push(format!(".{}.{n}.{t}.tmp", std::process::id()));
    path.with_file_name(name)
}

fn new_file_options() -> fs::OpenOptions {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Create `path` with `bytes` only if it does not exist yet; never replaces.
fn write_new_atomic(path: &Path, bytes: &[u8]) -> io::Result<Placed> {
    // A stale temp file from a crashed run that happened to reuse our process
    // id and counter would collide with the name. Pick a fresh name instead of
    // mistaking that for "the target already exists".
    for _ in 0..8 {
        if let Some(placed) = place_via_temp(&tmp_sibling(path), path, bytes)? {
            return Ok(placed);
        }
    }
    Err(io::Error::other("could not find an unused temp file name"))
}

/// Write `bytes` to `tmp`, flush, and link it into place at `path`.
/// `Ok(None)` means `tmp` was already taken and nothing was touched.
fn place_via_temp(tmp: &Path, path: &Path, bytes: &[u8]) -> io::Result<Option<Placed>> {
    use std::io::Write;
    let mut f = match new_file_options().open(tmp) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
        Err(e) => return Err(e),
    };
    // From here the temp file is ours alone, and ours to remove.
    let result = (|| -> io::Result<Placed> {
        f.write_all(bytes)?;
        f.sync_all()?;
        match fs::hard_link(tmp, path) {
            Ok(()) => Ok(Placed::Created),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Placed::Existed),
            // No hard links here (FAT, some network shares).
            Err(_) => create_exclusive(path, bytes),
        }
    })();
    drop(f);
    let _ = fs::remove_file(tmp);
    result.map(Some)
}

/// Fallback without hard links: create the target exclusively (so an existing
/// file is never replaced) and write it in place. A half-written target left by
/// a failed write is removed, since this call created it.
fn create_exclusive(path: &Path, bytes: &[u8]) -> io::Result<Placed> {
    use std::io::Write;
    let mut f = match new_file_options().open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(Placed::Existed),
        Err(e) => return Err(e),
    };
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(Placed::Created)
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
    let name = raw.rsplit(['/', '\\']).next()?.to_string();
    if name.is_empty()
        || name == "."
        || name == ".."
        // Windows silently drops trailing dots and spaces, so "evil." is "evil".
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        || is_reserved_device_name(&name)
    {
        return None;
    }
    Some(name)
}

/// Windows device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9) are reserved with
/// or without an extension, in any case. Opening one writes to a device, not a file.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let up = stem.to_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    // COM1-9 and LPT1-9, including the superscript digits Windows also reserves.
    let mut chars = up.chars();
    let head: String = chars.by_ref().take(3).collect();
    matches!(head.as_str(), "COM" | "LPT")
        && matches!(chars.next(), Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
        && chars.next().is_none()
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
    fn sanitize_name_refuses_windows_device_and_odd_names() {
        for bad in [
            "CON", "con", "nul.txt", "Aux.tar.gz", "COM1", "lpt9.log", "PRN", "evil.", "evil ",
            "a<b", "a>b", "a|b", "a?b", "a*b", "a\"b", "ctl\u{7}",
        ] {
            assert_eq!(sanitize_name(bad), None, "{bad:?} must be refused");
        }
        for bad in ["COM\u{b9}", "lpt\u{b2}.txt", "Com\u{b3}", "CONIN$", "conout$.log"] {
            assert_eq!(sanitize_name(bad), None, "{bad:?} must be refused");
        }
        for good in ["console.txt", "com10", "lpt0", "report.final.pdf", "a b.txt", "con-1.bin"] {
            assert_eq!(sanitize_name(good).as_deref(), Some(good), "{good:?} must be allowed");
        }
    }

    #[test]
    fn fp_hex_roundtrip() {
        let fp = KemKeypair::generate().fingerprint();
        assert_eq!(parse_fp_hex(&fp_hex(&fp)), Some(fp));
        assert_eq!(parse_fp_hex("zz"), None);
        // from_str_radix would accept a leading sign; a fingerprint is hex digits only.
        assert_eq!(parse_fp_hex(&"+a".repeat(32)), None);
        assert_eq!(parse_fp_hex(&"-1".repeat(32)), None);
        assert_eq!(parse_fp_hex(&fp_hex(&fp).to_uppercase()), Some(fp));
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("qfltl_id_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn stored_name(p: &Path) -> String {
        stored_path(p).file_name().unwrap().to_string_lossy().into_owned()
    }

    #[test]
    fn identity_is_created_once_and_reloads_identically() {
        let d = tmp_dir("once");
        let p = d.join("sub").join("receiver.identity.seed");
        let first = load_or_create_identity(&p).unwrap();
        let again = load_or_create_identity(&p).unwrap();
        assert_eq!(first.fingerprint(), again.fingerprint());

        let stored = fs::read(stored_path(&p)).unwrap();
        let seed = first.seed_bytes();
        if keystore::AVAILABLE {
            // DPAPI blob: bigger than the seed, and never contains it.
            assert!(stored.len() > seed.len());
            assert!(!stored.windows(seed.len()).any(|w| w == seed.as_slice()));
        } else {
            assert_eq!(stored, seed);
        }
        // Exactly one file, no temp files left behind.
        assert_eq!(names_in(p.parent().unwrap()), vec![stored_name(&p)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn existing_plain_seed_is_kept_as_the_identity() {
        // A seed from an earlier run (the fingerprint senders pinned) must
        // come back unchanged, never be replaced by a fresh one.
        let d = tmp_dir("keepold");
        let p = d.join("seed");
        let kp = KemKeypair::generate();
        fs::write(&p, kp.seed_bytes()).unwrap();
        let got = load_or_create_identity(&p).unwrap();
        assert_eq!(got.fingerprint(), kp.fingerprint());
        // Loading again (after any migration) still gives the same identity.
        assert_eq!(
            load_or_create_identity(&p).unwrap().fingerprint(),
            kp.fingerprint()
        );
        if keystore::AVAILABLE {
            // Migrated: plain file gone, wrapped file present.
            assert!(!p.exists());
            assert!(stored_path(&p).exists());
        } else {
            assert_eq!(fs::read(&p).unwrap(), kp.seed_bytes());
        }
        assert_eq!(names_in(&d), vec![stored_name(&p)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn racing_creators_end_up_with_one_identity() {
        let d = tmp_dir("race");
        let p = d.join("seed");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || load_or_create_identity(&p).unwrap().fingerprint())
            })
            .collect();
        let fps: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            fps.windows(2).all(|w| w[0] == w[1]),
            "threads disagreed on the identity"
        );
        assert_eq!(names_in(&d), vec![stored_name(&p)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn truncated_or_garbage_seed_is_an_error_not_a_silent_regenerate() {
        let d = tmp_dir("truncated");
        let p = d.join("seed");
        fs::write(&p, [7u8; 10]).unwrap();
        let err = load_or_create_identity(&p).err().expect("must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // The bad file is left in place for the operator to deal with.
        assert_eq!(fs::read(&p).unwrap(), vec![7u8; 10]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn taken_temp_name_is_retried_not_mistaken_for_an_existing_identity() {
        let d = tmp_dir("tmpclash");
        let target = d.join("seed");
        // A stale temp from a crashed run that happened to reuse our pid and counter.
        let stale = tmp_sibling(&target);
        fs::write(&stale, b"stale").unwrap();
        assert_eq!(place_via_temp(&stale, &target, b"new").unwrap(), None);
        assert_eq!(fs::read(&stale).unwrap(), b"stale"); // not ours: left untouched
        assert!(!target.exists());
        // The real entry point just picks another name.
        assert_eq!(write_new_atomic(&target, b"new").unwrap(), Placed::Created);
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read(&stale).unwrap(), b"stale");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn existing_identity_is_never_replaced() {
        let d = tmp_dir("noreplace");
        let target = d.join("seed");
        fs::write(&target, b"old").unwrap();
        assert_eq!(write_new_atomic(&target, b"new").unwrap(), Placed::Existed);
        assert_eq!(create_exclusive(&target, b"new").unwrap(), Placed::Existed);
        assert_eq!(fs::read(&target).unwrap(), b"old");
        // No temp file left behind.
        assert_eq!(names_in(&d), vec!["seed".to_string()]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn exclusive_fallback_creates_a_missing_file() {
        let d = tmp_dir("excl");
        let target = d.join("seed");
        assert_eq!(create_exclusive(&target, b"abc").unwrap(), Placed::Created);
        assert_eq!(fs::read(&target).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_stored_identity_is_an_error_and_is_not_replaced() {
        let d = tmp_dir("corrupt");
        let p = d.join("seed");
        load_or_create_identity(&p).unwrap();
        let sp = stored_path(&p);
        fs::write(&sp, [9u8; 33]).unwrap();
        let err = load_or_create_identity(&p).err().expect("must fail");
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&sp).unwrap(), vec![9u8; 33]);
        assert_eq!(names_in(&d), vec![stored_name(&p)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn plain_seed_that_cannot_be_removed_is_retired_at_the_next_load() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tmp_dir("lockedplain");
        let p = d.join("seed");
        let kp = KemKeypair::generate();
        fs::write(&p, kp.seed_bytes()).unwrap();
        // Share read only: nobody may delete the file while this handle is open.
        let guard = fs::OpenOptions::new().read(true).share_mode(1).open(&p).unwrap();
        let first = load_or_create_identity(&p).unwrap();
        assert_eq!(first.fingerprint(), kp.fingerprint());
        assert!(p.exists(), "removal was blocked, so the plain seed is still there");
        assert!(stored_path(&p).exists());
        drop(guard);
        let second = load_or_create_identity(&p).unwrap();
        assert_eq!(second.fingerprint(), kp.fingerprint());
        assert!(!p.exists(), "the leftover is removed once nothing holds it");
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn differing_plain_seed_is_left_alone_and_the_wrapped_identity_wins() {
        let d = tmp_dir("differ");
        let p = d.join("seed");
        let first = load_or_create_identity(&p).unwrap();
        let other = KemKeypair::generate();
        fs::write(&p, other.seed_bytes()).unwrap();
        let again = load_or_create_identity(&p).unwrap();
        assert_eq!(again.fingerprint(), first.fingerprint());
        assert_eq!(fs::read(&p).unwrap(), other.seed_bytes());
        let _ = fs::remove_dir_all(&d);
    }
}
