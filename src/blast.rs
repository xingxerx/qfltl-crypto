//! Encrypted datagram protocol for the QFLTL "blast" UDP file transfer.
//!
//! The blast tools (receiver, shred, Mission Control) now open every session
//! with handshake v2 in [`crate::blast_hybrid`]: X25519 + ML-KEM-1024 every
//! time, split into fragments that fit a 1232-byte tunnel datagram, with the
//! link pre-shared key (`QFLTL_LINK_PSK`) mixed in when a link has one and
//! cryptographic sender identity when the receiver sets `QFLTL_SENDER_KEYS`
//! (the sender sets `QFLTL_AUTH=1`). Without `QFLTL_SENDER_KEYS` the IP
//! allow-list is the only sender check.
//!
//! This module keeps what both handshakes share: the identity seed store
//! (DPAPI-wrapped on Windows), the pre-shared key loader, and the sealed
//! datagrams that follow the handshake:
//! ```text
//! counter 0            : metadata (name, size, chunk size), sealed
//! counter 1..=N        : file chunk idx = counter - 1, sealed
//! counter 2^63 + seq   : control (META_ACK, END_TRANSFER, END_ACK, NACK,
//!                        progress), sealed
//! ```
//! Chunks carry their own index, so out-of-order delivery across lanes
//! lands at the right offset, and a duplicate or replayed chunk is dropped
//! by the receiver's bitmap.
//!
//! The ML-KEM-768-only handshakes below ([`sender_begin`] /
//! [`receiver_accept`], and the mutual [`auth_sender_begin`] /
//! [`auth_receiver_accept`] pair) are kept for reference and their tests;
//! the blast tools no longer accept them and name an old peer that uses them
//! ([`crate::blast_hybrid::legacy_handshake`]).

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

// ---------------------------------------------------------------------------
// Repair: NACK (negative acknowledgement) rounds.
// ---------------------------------------------------------------------------
//
//   S -> R : END round r      (r = 0 is the legacy "END_TRANSFER", so an old
//                              receiver still acks it)
//   R -> S : END_ACK          when every chunk is in, or
//   R -> S : NACK parts       a bitmap of the chunks still missing, in windows
//                              of NACK_WINDOW_BITS chunks (windows with nothing
//                              missing are skipped)
//   S      : resends exactly those chunks, then sends END round r + 1
//
// Nonces: control messages use counter CTRL_BASE + seq, and each direction has
// its own key. Sender END uses seq 0 (round 0) or END_SEQ_BASE + r, so a round
// always reuses its own seq for the same bytes. The receiver gives every new
// NACK datagram a fresh seq from NACK_SEQ_BASE upward and re-sends a cached
// datagram byte for byte, so no seq ever seals two different messages.
// Re-sending a chunk reuses seal_chunk(idx) on the same bytes, which is the
// same datagram again, not a new nonce use.

/// Chunks covered by one NACK datagram (a 1 KiB bitmap, so a NACK stays well
/// under a 1280-byte tunnel MTU after sealing).
pub const NACK_WINDOW_BITS: usize = 8192;
/// First seq a receiver uses for NACK datagrams (one fresh seq per datagram).
pub const NACK_SEQ_BASE: u32 = 0x1000_0000;
const END_SEQ_BASE: u32 = 0x2000_0000;
/// Highest repair round the seq layout allows.
pub const MAX_ROUND: u32 = u32::MAX - END_SEQ_BASE;
const END_LEGACY: &[u8] = b"END_TRANSFER";
const END_ROUND_TAG: &[u8] = b"ER";
const NACK_TAG: &[u8] = b"NK";
const NACK_HEADER: usize = 2 + 4 + 2 + 2 + 4 + 2;

/// END for repair round `round` (0 = the first END after the initial send).
pub fn seal_end(ch: &DatagramChannel, round: u32) -> Result<Vec<u8>, &'static str> {
    if round == 0 {
        return seal_ctrl(ch, 0, END_LEGACY);
    }
    if round > MAX_ROUND {
        return Err("repair round out of range");
    }
    let mut p = Vec::with_capacity(6);
    p.extend_from_slice(END_ROUND_TAG);
    p.extend_from_slice(&round.to_be_bytes());
    seal_ctrl(ch, END_SEQ_BASE + round, &p)
}

/// The round an opened control label ends, if it is an END.
pub fn parse_end(label: &[u8]) -> Option<u32> {
    if label == END_LEGACY {
        return Some(0);
    }
    if label.len() == 6 && &label[..2] == END_ROUND_TAG {
        let r = u32::from_be_bytes(label[2..6].try_into().ok()?);
        return (1..=MAX_ROUND).contains(&r).then_some(r);
    }
    None
}

/// One NACK datagram: which chunks in `[base, base + nbits)` are still missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NackPart {
    pub round: u32,
    pub part: u16,
    pub parts: u16,
    pub base: u32,
    pub nbits: u16,
    /// Bit i set = chunk base + i is missing.
    pub bitmap: Vec<u8>,
}

impl NackPart {
    pub fn missing(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.nbits as usize)
            .filter(|i| (self.bitmap[i / 8] >> (i % 8)) & 1 == 1)
            .map(|i| self.base as u64 + i as u64)
    }
}

/// NACK plaintexts for round `round`: every chunk below `n_chunks` whose bit is
/// clear in `seen` (bit i of word i / 64 = chunk i received). Empty when
/// nothing is missing. Errors if the file has more chunks than the format holds.
pub fn nack_payloads(seen: &[u64], n_chunks: usize, round: u32) -> Result<Vec<Vec<u8>>, &'static str> {
    if n_chunks > u32::MAX as usize || seen.len() * 64 < n_chunks {
        return Err("chunk count out of range for a NACK");
    }
    let got = |i: usize| (seen[i / 64] >> (i % 64)) & 1 == 1;
    let mut windows: Vec<(u32, u16, Vec<u8>)> = Vec::new();
    let mut base = 0usize;
    while base < n_chunks {
        let nbits = NACK_WINDOW_BITS.min(n_chunks - base);
        let mut bitmap = vec![0u8; nbits.div_ceil(8)];
        let mut any = false;
        for i in 0..nbits {
            if !got(base + i) {
                bitmap[i / 8] |= 1 << (i % 8);
                any = true;
            }
        }
        if any {
            windows.push((base as u32, nbits as u16, bitmap));
        }
        base += nbits;
    }
    let parts = u16::try_from(windows.len()).map_err(|_| "too many NACK windows")?;
    Ok(windows
        .into_iter()
        .enumerate()
        .map(|(part, (base, nbits, bitmap))| {
            let mut p = Vec::with_capacity(NACK_HEADER + bitmap.len());
            p.extend_from_slice(NACK_TAG);
            p.extend_from_slice(&round.to_be_bytes());
            p.extend_from_slice(&(part as u16).to_be_bytes());
            p.extend_from_slice(&parts.to_be_bytes());
            p.extend_from_slice(&base.to_be_bytes());
            p.extend_from_slice(&nbits.to_be_bytes());
            p.extend_from_slice(&bitmap);
            p
        })
        .collect())
}

/// Parse an opened control label as a NACK part. Anything malformed is `None`.
pub fn parse_nack(label: &[u8]) -> Option<NackPart> {
    if label.len() < NACK_HEADER || &label[..2] != NACK_TAG {
        return None;
    }
    let round = u32::from_be_bytes(label[2..6].try_into().ok()?);
    let part = u16::from_be_bytes(label[6..8].try_into().ok()?);
    let parts = u16::from_be_bytes(label[8..10].try_into().ok()?);
    let base = u32::from_be_bytes(label[10..14].try_into().ok()?);
    let nbits = u16::from_be_bytes(label[14..16].try_into().ok()?);
    let bitmap = label[NACK_HEADER..].to_vec();
    if parts == 0
        || part >= parts
        || nbits == 0
        || nbits as usize > NACK_WINDOW_BITS
        || bitmap.len() != (nbits as usize).div_ceil(8)
        || base.checked_add(nbits as u32).is_none()
    {
        return None;
    }
    Some(NackPart { round, part, parts, base, nbits, bitmap })
}

// ---------------------------------------------------------------------------
// Rate feedback and verified completion (receiver -> sender).
// ---------------------------------------------------------------------------
//
//   R -> S : PROGRESS n     during the first pass, about every 100 ms: how many
//                           distinct chunks have arrived so far. The sender
//                           compares that delivery rate with its send rate and
//                           slows down or speeds up mid-transfer.
//   R -> S : END_OK n       sent next to END_ACK when every chunk is in. An old
//                           receiver only sends END_ACK, and some old builds
//                           send it with chunks missing, so a sender that never
//                           gets END_OK reports the transfer as unverified.
//
// Nonces (receiver direction): META_ACK seq 0, END_ACK seq 1, END_OK seq 2
// (sealed once and re-sent byte for byte), PROGRESS one fresh seq per datagram
// from PROGRESS_SEQ_BASE up to (not into) NACK_SEQ_BASE.

/// First seq a receiver uses for PROGRESS datagrams.
pub const PROGRESS_SEQ_BASE: u32 = 0x0100_0000;
/// Seq of the receiver's END_OK.
pub const END_OK_SEQ: u32 = 2;
const PROGRESS_TAG: &[u8] = b"PG";
const END_OK_TAG: &[u8] = b"OK";

fn tagged_u64(tag: &[u8], v: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(10);
    p.extend_from_slice(tag);
    p.extend_from_slice(&v.to_be_bytes());
    p
}

fn parse_tagged_u64(tag: &[u8], label: &[u8]) -> Option<u64> {
    if label.len() != 10 || &label[..2] != tag {
        return None;
    }
    Some(u64::from_be_bytes(label[2..10].try_into().ok()?))
}

/// PROGRESS for `seq` (must be in `PROGRESS_SEQ_BASE..NACK_SEQ_BASE`, fresh each time).
pub fn seal_progress(ch: &DatagramChannel, seq: u32, received_chunks: u64) -> Result<Vec<u8>, &'static str> {
    if !(PROGRESS_SEQ_BASE..NACK_SEQ_BASE).contains(&seq) {
        return Err("progress seq out of range");
    }
    seal_ctrl(ch, seq, &tagged_u64(PROGRESS_TAG, received_chunks))
}

/// Distinct chunks received so far, if an opened control label is a PROGRESS.
pub fn parse_progress(label: &[u8]) -> Option<u64> {
    parse_tagged_u64(PROGRESS_TAG, label)
}

/// END_OK: the receiver holds all `n_chunks` chunks.
pub fn seal_end_ok(ch: &DatagramChannel, n_chunks: u64) -> Result<Vec<u8>, &'static str> {
    seal_ctrl(ch, END_OK_SEQ, &tagged_u64(END_OK_TAG, n_chunks))
}

/// The chunk count an opened control label confirms, if it is an END_OK.
pub fn parse_end_ok(label: &[u8]) -> Option<u64> {
    parse_tagged_u64(END_OK_TAG, label)
}

#[cfg(test)]
mod feedback_tests {
    use super::*;

    fn pair() -> (DatagramChannel, DatagramChannel) {
        let kp = KemKeypair::generate();
        let (msg, s) = sender_begin(&kp.public_bytes(), &kp.fingerprint()).unwrap();
        (s, receiver_accept(&kp, &msg).unwrap())
    }

    #[test]
    fn progress_round_trips_receiver_to_sender() {
        let (s, r) = pair();
        let d = seal_progress(&r, PROGRESS_SEQ_BASE + 7, 12_345).unwrap();
        let label = open_ctrl(&s, &d).unwrap();
        assert_eq!(parse_progress(&label), Some(12_345));
        assert_eq!(parse_end_ok(&label), None);
        assert_eq!(parse_nack(&label), None);
        assert_eq!(parse_end(&label), None);
    }

    #[test]
    fn progress_seq_must_stay_in_its_range() {
        let (_, r) = pair();
        assert!(seal_progress(&r, PROGRESS_SEQ_BASE - 1, 1).is_err());
        assert!(seal_progress(&r, NACK_SEQ_BASE, 1).is_err());
        assert!(seal_progress(&r, END_OK_SEQ, 1).is_err());
    }

    #[test]
    fn end_ok_carries_the_chunk_count() {
        let (s, r) = pair();
        let d = seal_end_ok(&r, 8_738).unwrap();
        let label = open_ctrl(&s, &d).unwrap();
        assert_eq!(parse_end_ok(&label), Some(8_738));
        assert_eq!(parse_progress(&label), None);
        assert_ne!(label, b"END_ACK");
    }

    #[test]
    fn malformed_labels_are_rejected() {
        assert_eq!(parse_progress(b"PG"), None);
        assert_eq!(parse_progress(b"PG123456789"), None);
        assert_eq!(parse_end_ok(&b"OKxxxxxxxx"[..9]), None);
        assert_eq!(parse_end_ok(b"END_ACK"), None);
    }
}

#[cfg(test)]
mod repair_tests {
    use super::*;

    fn pair() -> (DatagramChannel, DatagramChannel) {
        let kp = KemKeypair::generate();
        let (msg, s) = sender_begin(&kp.public_bytes(), &kp.fingerprint()).unwrap();
        (s, receiver_accept(&kp, &msg).unwrap())
    }

    fn seen_except(n: usize, missing: &[usize]) -> Vec<u64> {
        let mut bits = vec![0u64; n.div_ceil(64)];
        for i in (0..n).filter(|i| !missing.contains(i)) {
            bits[i / 64] |= 1 << (i % 64);
        }
        bits
    }

    fn all_missing(payloads: &[Vec<u8>]) -> Vec<u64> {
        payloads.iter().flat_map(|p| parse_nack(p).unwrap().missing().collect::<Vec<_>>()).collect()
    }

    #[test]
    fn end_rounds_roundtrip_and_round_zero_is_the_legacy_label() {
        let (s, r) = pair();
        assert_eq!(open_ctrl(&r, &seal_end(&s, 0).unwrap()), Some(b"END_TRANSFER".to_vec()));
        for round in [0u32, 1, 2, 77, MAX_ROUND] {
            let label = open_ctrl(&r, &seal_end(&s, round).unwrap()).unwrap();
            assert_eq!(parse_end(&label), Some(round));
        }
        assert!(seal_end(&s, MAX_ROUND + 1).is_err());
        assert_eq!(parse_end(b"END_ACK"), None);
        assert_eq!(parse_end(b"ER\0\0\0\0"), None); // round 0 only as the legacy label
    }

    #[test]
    fn same_round_end_is_the_same_datagram() {
        let (s, _r) = pair();
        assert_eq!(seal_end(&s, 3).unwrap(), seal_end(&s, 3).unwrap());
        assert_ne!(seal_end(&s, 3).unwrap(), seal_end(&s, 4).unwrap());
    }

    #[test]
    fn nack_lists_exactly_the_missing_chunks_across_windows() {
        let n = NACK_WINDOW_BITS * 2 + 100;
        let missing = [0usize, 7, NACK_WINDOW_BITS - 1, NACK_WINDOW_BITS * 2 + 99];
        let p = nack_payloads(&seen_except(n, &missing), n, 5).unwrap();
        // Window 0 and window 2 have holes; window 1 has none and is skipped.
        assert_eq!(p.len(), 2);
        let parts: Vec<_> = p.iter().map(|x| parse_nack(x).unwrap()).collect();
        assert!(parts.iter().all(|x| x.round == 5 && x.parts == 2));
        assert_eq!(parts[0].part, 0);
        assert_eq!(parts[1].base as usize, NACK_WINDOW_BITS * 2);
        assert_eq!(parts[1].nbits, 100);
        let got = all_missing(&p);
        assert_eq!(got, missing.iter().map(|&i| i as u64).collect::<Vec<_>>());
    }

    #[test]
    fn nothing_missing_means_no_nack() {
        let n = 1000;
        assert!(nack_payloads(&seen_except(n, &[]), n, 0).unwrap().is_empty());
    }

    #[test]
    fn everything_missing_is_bounded_by_windows() {
        let n = NACK_WINDOW_BITS * 3;
        let p = nack_payloads(&vec![0u64; n.div_ceil(64)], n, 1).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(all_missing(&p).len(), n);
    }

    #[test]
    fn sealed_nack_fits_a_tunnel_mtu_and_roundtrips() {
        let (s, r) = pair();
        let n = NACK_WINDOW_BITS;
        let p = nack_payloads(&vec![0u64; n.div_ceil(64)], n, 2).unwrap();
        let d = seal_ctrl(&r, NACK_SEQ_BASE, &p[0]).unwrap();
        // 1280-byte MTU minus IPv6 (40) and UDP (8) headers.
        assert!(d.len() <= 1232, "sealed NACK is {} bytes", d.len());
        let back = parse_nack(&open_ctrl(&s, &d).unwrap()).unwrap();
        assert_eq!(back.missing().count(), n);
    }

    #[test]
    fn malformed_nacks_are_refused() {
        let n = 20;
        let p = nack_payloads(&seen_except(n, &[3]), n, 1).unwrap().remove(0);
        assert!(parse_nack(&p).is_some());
        assert!(parse_nack(&p[..p.len() - 1]).is_none()); // short bitmap
        let mut bad = p.clone();
        bad[6..8].copy_from_slice(&5u16.to_be_bytes()); // part >= parts
        assert!(parse_nack(&bad).is_none());
        let mut bad = p.clone();
        bad[14..16].copy_from_slice(&0u16.to_be_bytes()); // zero bits
        assert!(parse_nack(&bad).is_none());
        let mut bad = p.clone();
        bad[10..14].copy_from_slice(&u32::MAX.to_be_bytes()); // base overflows
        assert!(parse_nack(&bad).is_none());
        assert!(parse_nack(b"END_ACK").is_none());
        assert!(nack_payloads(&[0u64; 1], 65, 0).is_err()); // bitmap shorter than the count
    }
}

// ---------------------------------------------------------------------------
// Authenticated (mutual) handshake: cryptographic sender identity.
// ---------------------------------------------------------------------------
//
//   S -> R : "AH" || sender fp (32) || ct1 = Encaps(receiver_pk)          1122 B
//   R -> S : "AR" || ct2 = Encaps(sender_pk)                              1090 B
//   key    = HKDF(salt = H(label | fp_r | fp_s | ct1 | ct2), ikm = ss1 | ss2)
//
// Only the real receiver can recover ss1 and only the holder of the pinned
// sender key can recover ss2, so a channel that opens datagrams authenticates
// the sender. The reply is smaller than the hello, so it is no amplifier. A
// sender fingerprint that is not pinned gets a reply of the same shape made to
// a throwaway key and no channel, so an outsider cannot tell a pinned
// fingerprint from an unpinned one.
//
// Limits: no forward secrecy (ductei-sync's v3 adds an ephemeral key; datagram
// size is why this does not), and the receiver learns the sender is genuine
// only when the first datagram opens, not at the handshake.
//
// Link pre-shared key (optional third secret): a 32-byte key carried between
// the two machines by hand. When one is configured it is mixed into the key
// next to ss1 and ss2, so the session stays private even if ML-KEM itself were
// broken, as long as the pre-shared key stays secret. Nothing about it goes on
// the wire. A side that has one configured never falls back to a session
// without it: if only one side has the key, or the two keys differ, the two
// ends derive different session keys and no datagram opens.

pub const AUTH_HELLO_TAG: &[u8] = b"AH";
pub const AUTH_REPLY_TAG: &[u8] = b"AR";
const KEM_CT_LEN: usize = CT_MSG_LEN - 2;
pub const AUTH_HELLO_LEN: usize = 2 + 32 + KEM_CT_LEN;
pub const AUTH_REPLY_LEN: usize = 2 + KEM_CT_LEN;
const AUTH_LABEL: &[u8] = b"qfltl blast auth v1";
const AUTH_PSK_LABEL: &[u8] = b"qfltl blast auth v1 +psk";
/// Length of a link pre-shared key.
pub const LINK_PSK_LEN: usize = 32;
/// Environment variable naming the file that holds the link pre-shared key.
pub const LINK_PSK_ENV: &str = "QFLTL_LINK_PSK";

/// A link pre-shared key, wiped when dropped.
pub type LinkPsk = zeroize::Zeroizing<[u8; LINK_PSK_LEN]>;

/// Read a link pre-shared key file (exactly 32 raw bytes, as written by
/// `qfltl-seal pskgen`).
pub fn load_link_psk(path: &Path) -> io::Result<LinkPsk> {
    let raw = zeroize::Zeroizing::new(fs::read(path).map_err(|e| {
        io::Error::new(e.kind(), format!("link pre-shared key {}: {e}", path.display()))
    })?);
    let key: [u8; LINK_PSK_LEN] = raw[..].try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "link pre-shared key {} must be exactly {LINK_PSK_LEN} bytes, it is {}",
                path.display(),
                raw.len()
            ),
        )
    })?;
    Ok(zeroize::Zeroizing::new(key))
}

/// The link pre-shared key named by `QFLTL_LINK_PSK`, or `None` when the
/// variable is unset or empty. A set variable that cannot be read is an error,
/// never a silent "no key".
pub fn link_psk_from_env() -> io::Result<Option<LinkPsk>> {
    match std::env::var(LINK_PSK_ENV) {
        Ok(p) if !p.trim().is_empty() => load_link_psk(Path::new(p.trim())).map(Some),
        _ => Ok(None),
    }
}

/// Sender public keys a receiver accepts, pinned by fingerprint.
#[derive(Default, Clone)]
pub struct KnownSenders {
    keys: Vec<([u8; 32], Vec<u8>)>,
}

impl KnownSenders {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a sender public key and return its fingerprint.
    pub fn pin(&mut self, public: &[u8]) -> Result<[u8; 32], &'static str> {
        if public.len() != PUBLIC_KEY_LEN {
            return Err("sender public key has wrong length");
        }
        let fp = fingerprint(public);
        if !self.keys.iter().any(|(f, _)| *f == fp) {
            self.keys.push((fp, public.to_vec()));
        }
        Ok(fp)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn get(&self, fp: &[u8; 32]) -> Option<&[u8]> {
        self.keys.iter().find(|(f, _)| f == fp).map(|(_, k)| k.as_slice())
    }
}

/// Read every `*.pub` ML-KEM-768 public key in `dir` into a pin list. Files of
/// the wrong size are skipped. Re-read per handshake so a new pin needs no
/// restart.
pub fn load_sender_keys(dir: &Path) -> io::Result<KnownSenders> {
    let mut known = KnownSenders::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.extension().is_some_and(|x| x == "pub") {
            let bytes = fs::read(&p)?;
            if bytes.len() == PUBLIC_KEY_LEN {
                let _ = known.pin(&bytes);
            }
        }
    }
    Ok(known)
}

/// Write the public key next to an identity seed as `<seed file name>.pub`, so
/// it can be handed to the peer that has to pin it. Returns the path.
pub fn publish_public_key(kp: &KemKeypair, seed_path: &Path) -> io::Result<PathBuf> {
    let mut name = seed_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "identity path has no file name"))?
        .to_os_string();
    name.push(".pub");
    let out = seed_path.with_file_name(name);
    let public = kp.public_bytes();
    if fs::read(&out).map(|cur| cur == public).unwrap_or(false) {
        return Ok(out);
    }
    fs::write(&out, &public)?;
    Ok(out)
}

/// `%LOCALAPPDATA%\QFLTL\<file>` (or `$HOME/QFLTL/<file>`), the default home of
/// an identity seed.
pub fn default_identity_path(file: &str) -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    Path::new(&base).join("QFLTL").join(file)
}
/// Sender state between sending the hello and receiving the reply.
pub struct AuthPending {
    ss1: zeroize::Zeroizing<[u8; 32]>,
    ct1: Vec<u8>,
    fp_r: [u8; 32],
    fp_s: [u8; 32],
}

/// Receiver result: always a reply to send; a channel only for a pinned sender.
pub struct AuthAccept {
    pub reply: Vec<u8>,
    pub channel: Option<DatagramChannel>,
}

// Every argument is a separate handshake input bound into the key; packing
// them into a struct would only move the same eight values around.
#[allow(clippy::too_many_arguments)]
fn auth_channel(
    role: Role,
    ss1: &[u8; 32],
    ss2: &[u8; 32],
    fp_r: &[u8; 32],
    fp_s: &[u8; 32],
    ct1: &[u8],
    ct2: &[u8],
    psk: Option<&[u8; LINK_PSK_LEN]>,
) -> Result<DatagramChannel, &'static str> {
    // Without a pre-shared key the input is exactly what it always was, so
    // existing links keep working. With one, the key is appended and the label
    // changes, so a "with" and a "without" session can never match.
    let mut ikm = zeroize::Zeroizing::new([0u8; 64 + LINK_PSK_LEN]);
    ikm[..32].copy_from_slice(ss1);
    ikm[32..64].copy_from_slice(ss2);
    let (ikm_len, label) = match psk {
        Some(p) => {
            ikm[64..].copy_from_slice(p);
            (64 + LINK_PSK_LEN, AUTH_PSK_LABEL)
        }
        None => (64, AUTH_LABEL),
    };
    let mut transcript = Vec::with_capacity(label.len() + 64 + ct1.len() + ct2.len());
    transcript.extend_from_slice(label);
    transcript.extend_from_slice(fp_r);
    transcript.extend_from_slice(fp_s);
    transcript.extend_from_slice(ct1);
    transcript.extend_from_slice(ct2);
    DatagramChannel::from_secret(role, &ikm[..ikm_len], &transcript)
}

/// Sender: check the receiver against its pinned fingerprint and build the hello.
pub fn auth_sender_begin(
    sender: &KemKeypair,
    receiver_pub: &[u8],
    pinned_receiver_fp: &[u8; 32],
) -> Result<(Vec<u8>, AuthPending), &'static str> {
    if receiver_pub.len() != PUBLIC_KEY_LEN {
        return Err("receiver public key has wrong length");
    }
    let fp_r = fingerprint(receiver_pub);
    if &fp_r != pinned_receiver_fp {
        return Err("receiver public key does not match the pinned fingerprint");
    }
    let (ct1, ss1) = encapsulate(receiver_pub)?;
    let fp_s = sender.fingerprint();
    let mut hello = Vec::with_capacity(AUTH_HELLO_LEN);
    hello.extend_from_slice(AUTH_HELLO_TAG);
    hello.extend_from_slice(&fp_s);
    hello.extend_from_slice(&ct1);
    Ok((hello, AuthPending { ss1, ct1, fp_r, fp_s }))
}

/// Receiver: answer a hello. A malformed hello is an error with no reply; a
/// well-formed one always gets a reply of the same shape.
pub fn auth_receiver_accept(
    receiver: &KemKeypair,
    known: &KnownSenders,
    hello: &[u8],
) -> Result<AuthAccept, &'static str> {
    auth_receiver_accept_psk(receiver, known, hello, None)
}

/// [`auth_receiver_accept`] with an optional link pre-shared key mixed in.
pub fn auth_receiver_accept_psk(
    receiver: &KemKeypair,
    known: &KnownSenders,
    hello: &[u8],
    psk: Option<&[u8; LINK_PSK_LEN]>,
) -> Result<AuthAccept, &'static str> {
    if hello.len() != AUTH_HELLO_LEN || &hello[..2] != AUTH_HELLO_TAG {
        return Err("not an authenticated handshake hello");
    }
    let mut fp_s = [0u8; 32];
    fp_s.copy_from_slice(&hello[2..34]);
    let ct1 = &hello[34..];
    let ss1 = receiver.decapsulate(ct1)?;
    // Always make a throwaway key so a pinned and an unpinned fingerprint cost
    // the same.
    let throwaway = KemKeypair::generate().public_bytes();
    let pinned = known.get(&fp_s);
    let target: &[u8] = pinned.unwrap_or(&throwaway);
    let (ct2, ss2) = encapsulate(target)?;
    let mut reply = Vec::with_capacity(AUTH_REPLY_LEN);
    reply.extend_from_slice(AUTH_REPLY_TAG);
    reply.extend_from_slice(&ct2);
    let channel = match pinned {
        Some(_) => Some(auth_channel(
            Role::Server,
            &ss1,
            &ss2,
            &receiver.fingerprint(),
            &fp_s,
            ct1,
            &ct2,
            psk,
        )?),
        None => None,
    };
    Ok(AuthAccept { reply, channel })
}

/// Sender: finish with the receiver's reply. If the receiver does not have this
/// sender pinned, the channel built here will not open anything the receiver
/// sends, and nothing the sender seals will open at the receiver.
pub fn auth_sender_finish(
    pending: AuthPending,
    sender: &KemKeypair,
    reply: &[u8],
) -> Result<DatagramChannel, &'static str> {
    auth_sender_finish_psk(pending, sender, reply, None)
}

/// [`auth_sender_finish`] with an optional link pre-shared key mixed in.
pub fn auth_sender_finish_psk(
    pending: AuthPending,
    sender: &KemKeypair,
    reply: &[u8],
    psk: Option<&[u8; LINK_PSK_LEN]>,
) -> Result<DatagramChannel, &'static str> {
    if reply.len() != AUTH_REPLY_LEN || &reply[..2] != AUTH_REPLY_TAG {
        return Err("not an authenticated handshake reply");
    }
    let ct2 = &reply[2..];
    let ss2 = sender.decapsulate(ct2)?;
    auth_channel(
        Role::Client,
        &pending.ss1,
        &ss2,
        &pending.fp_r,
        &pending.fp_s,
        &pending.ct1,
        ct2,
        psk,
    )
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    struct World {
        rx: KemKeypair,
        tx: KemKeypair,
        known: KnownSenders,
    }

    fn world() -> World {
        let rx = KemKeypair::generate();
        let tx = KemKeypair::generate();
        let mut known = KnownSenders::new();
        known.pin(&tx.public_bytes()).unwrap();
        World { rx, tx, known }
    }

    fn handshake(w: &World) -> (DatagramChannel, DatagramChannel) {
        let (hello, pending) =
            auth_sender_begin(&w.tx, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        assert_eq!(hello.len(), AUTH_HELLO_LEN);
        let acc = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        assert_eq!(acc.reply.len(), AUTH_REPLY_LEN);
        let rx_ch = acc.channel.expect("pinned sender gets a channel");
        let tx_ch = auth_sender_finish(pending, &w.tx, &acc.reply).unwrap();
        (tx_ch, rx_ch)
    }

    fn handshake_psk(
        w: &World,
        tx_psk: Option<&[u8; LINK_PSK_LEN]>,
        rx_psk: Option<&[u8; LINK_PSK_LEN]>,
    ) -> (DatagramChannel, DatagramChannel) {
        let (hello, pending) =
            auth_sender_begin(&w.tx, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        let acc = auth_receiver_accept_psk(&w.rx, &w.known, &hello, rx_psk).unwrap();
        // The wire looks the same with or without a pre-shared key.
        assert_eq!(acc.reply.len(), AUTH_REPLY_LEN);
        let rx_ch = acc.channel.expect("pinned sender gets a channel");
        (auth_sender_finish_psk(pending, &w.tx, &acc.reply, tx_psk).unwrap(), rx_ch)
    }

    #[test]
    fn link_psk_must_match_on_both_ends() {
        let w = world();
        let (k, other) = ([0x42u8; LINK_PSK_LEN], [0x43u8; LINK_PSK_LEN]);
        let talks = |tx: &DatagramChannel, rx: &DatagramChannel| {
            let d = seal_chunk(tx, 1, b"data").unwrap();
            let c = seal_ctrl(rx, 1, b"ack").unwrap();
            (open_chunk(rx, &d).is_some(), open_ctrl(tx, &c).is_some())
        };
        let (tx, rx) = handshake_psk(&w, Some(&k), Some(&k));
        assert_eq!(talks(&tx, &rx), (true, true));
        // Sender has no key, receiver requires one: nothing opens either way.
        let (tx, rx) = handshake_psk(&w, None, Some(&k));
        assert_eq!(talks(&tx, &rx), (false, false));
        // Sender has a key, receiver has none.
        let (tx, rx) = handshake_psk(&w, Some(&k), None);
        assert_eq!(talks(&tx, &rx), (false, false));
        // Two different keys.
        let (tx, rx) = handshake_psk(&w, Some(&k), Some(&other));
        assert_eq!(talks(&tx, &rx), (false, false));
        // No key on either side is the old handshake and still works.
        let (tx, rx) = handshake_psk(&w, None, None);
        assert_eq!(talks(&tx, &rx), (true, true));
    }

    #[test]
    fn link_psk_file_must_be_exactly_32_bytes() {
        let dir = std::env::temp_dir().join(format!("qfltl-psk-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let (good, short) = (dir.join("good.psk"), dir.join("short.psk"));
        std::fs::write(&good, [7u8; LINK_PSK_LEN]).unwrap();
        std::fs::write(&short, [7u8; 31]).unwrap();
        assert_eq!(&load_link_psk(&good).unwrap()[..], &[7u8; LINK_PSK_LEN]);
        let e = load_link_psk(&short).unwrap_err().to_string();
        assert!(e.contains("exactly 32 bytes") && e.contains("it is 31"), "{e}");
        assert!(load_link_psk(&dir.join("missing.psk")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pinned_sender_and_receiver_talk_both_ways() {
        let w = world();
        let (tx, rx) = handshake(&w);
        let d = seal_chunk(&tx, 7, b"hello receiver").unwrap();
        assert_eq!(open_chunk(&rx, &d), Some((7, b"hello receiver".to_vec())));
        let c = seal_ctrl(&rx, 1, b"ack").unwrap();
        assert_eq!(open_ctrl(&tx, &c), Some(b"ack".to_vec()));
    }

    #[test]
    fn unpinned_sender_gets_a_same_shape_reply_and_no_channel() {
        let w = world();
        let stranger = KemKeypair::generate();
        let (hello, _p) =
            auth_sender_begin(&stranger, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        let acc = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        assert_eq!(acc.reply.len(), AUTH_REPLY_LEN);
        assert!(acc.channel.is_none());
    }

    #[test]
    fn impostor_claiming_a_pinned_fingerprint_cannot_open_or_forge() {
        let w = world();
        let attacker = KemKeypair::generate();
        // Attacker builds a hello that claims the pinned sender's fingerprint.
        let (mut hello, pending) =
            auth_sender_begin(&attacker, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        hello[2..34].copy_from_slice(&w.tx.fingerprint());
        let acc = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        let rx_ch = acc.channel.expect("receiver believes the fingerprint");
        // The attacker cannot decapsulate ct2, so its channel does not match.
        let atk_ch = auth_sender_finish(pending, &attacker, &acc.reply).unwrap();
        let forged = seal_chunk(&atk_ch, 0, b"forged").unwrap();
        assert!(open_chunk(&rx_ch, &forged).is_none());
        let from_rx = seal_ctrl(&rx_ch, 1, b"secret").unwrap();
        assert!(open_ctrl(&atk_ch, &from_rx).is_none());
    }

    #[test]
    fn replayed_hello_does_not_reopen_old_traffic() {
        let w = world();
        let (hello, pending) =
            auth_sender_begin(&w.tx, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        let first = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        let tx_ch = auth_sender_finish(pending, &w.tx, &first.reply).unwrap();
        let old = seal_chunk(&tx_ch, 1, b"first session").unwrap();
        let replay = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        assert_ne!(first.reply, replay.reply);
        assert!(open_chunk(&replay.channel.unwrap(), &old).is_none());
    }

    #[test]
    fn tampered_reply_leaves_a_channel_that_opens_nothing() {
        let w = world();
        let (hello, pending) =
            auth_sender_begin(&w.tx, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        let acc = auth_receiver_accept(&w.rx, &w.known, &hello).unwrap();
        let mut bad = acc.reply.clone();
        bad[100] ^= 0x01;
        let tx_ch = auth_sender_finish(pending, &w.tx, &bad).unwrap();
        let d = seal_chunk(&tx_ch, 0, b"x").unwrap();
        assert!(open_chunk(&acc.channel.unwrap(), &d).is_none());
    }

    #[test]
    fn wrong_receiver_pin_and_malformed_messages_are_refused() {
        let w = world();
        assert!(auth_sender_begin(&w.tx, &w.rx.public_bytes(), &[0u8; 32]).is_err());
        assert!(auth_receiver_accept(&w.rx, &w.known, &[1, 2, 3]).is_err());
        let (hello, pending) =
            auth_sender_begin(&w.tx, &w.rx.public_bytes(), &w.rx.fingerprint()).unwrap();
        let mut wrong_tag = hello.clone();
        wrong_tag[0] = b'X';
        assert!(auth_receiver_accept(&w.rx, &w.known, &wrong_tag).is_err());
        assert!(auth_sender_finish(pending, &w.tx, &[0u8; 5]).is_err());
    }

    // The reply must stay smaller than the hello so the receiver is no amplifier.
    const _: () = assert!(AUTH_REPLY_LEN < AUTH_HELLO_LEN);

    #[test]
    fn sender_keys_load_from_a_folder_and_junk_is_skipped() {
        let dir = std::env::temp_dir().join(format!("qfltl-auth-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = KemKeypair::generate();
        let b = KemKeypair::generate();
        fs::write(dir.join("a.pub"), a.public_bytes()).unwrap();
        fs::write(dir.join("b.seed.pub"), b.public_bytes()).unwrap();
        fs::write(dir.join("junk.pub"), [1u8, 2, 3]).unwrap();
        fs::write(dir.join("notes.txt"), b"ignore me").unwrap();
        let known = load_sender_keys(&dir).unwrap();
        assert_eq!(known.len(), 2);
        assert!(load_sender_keys(&dir.join("missing")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_public_key_writes_beside_the_seed_and_is_stable() {
        let dir = std::env::temp_dir().join(format!("qfltl-auth-pub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kp = KemKeypair::generate();
        let seed = dir.join("sender.identity.seed");
        let out = publish_public_key(&kp, &seed).unwrap();
        assert_eq!(out.file_name().unwrap(), "sender.identity.seed.pub");
        assert_eq!(fs::read(&out).unwrap(), kp.public_bytes());
        assert_eq!(publish_public_key(&kp, &seed).unwrap(), out);
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn pinning_is_idempotent_and_checks_length() {
        let mut k = KnownSenders::new();
        let tx = KemKeypair::generate();
        let a = k.pin(&tx.public_bytes()).unwrap();
        let b = k.pin(&tx.public_bytes()).unwrap();
        assert_eq!(a, b);
        assert_eq!(k.len(), 1);
        assert!(k.pin(&[0u8; 10]).is_err());
    }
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
