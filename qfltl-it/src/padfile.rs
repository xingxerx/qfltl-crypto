//! One-time pad files: the on-disk form of [`crate::otp::Pad`] that keeps its
//! own cursors, so a pad can be used across runs without ever reusing a slot.
//!
//! This is the one layer in QFLTL whose secrecy does not rest on any problem
//! being hard to compute. A faster computer, a quantum computer, a better
//! algorithm, an AI that finds new mathematics, even P = NP: none of them
//! helps against a one-time pad, because the ciphertext does not contain
//! enough information to pick the real message out of all possible messages.
//!
//! # What that guarantee depends on (read this)
//!
//! * The pad must be truly random. [`generate`] fills it from the operating
//!   system generator, which mixes hardware noise but stretches it with
//!   ordinary cryptography. So a pad made here is "as strong as the OS random
//!   generator", not unconditionally random. For the full guarantee the pad
//!   must come from a hardware true random source.
//! * The two pad files must reach the two machines by hand (USB). Sending a
//!   pad over the network makes it only as safe as that network encryption.
//! * A pad slot must never be used twice. This module moves the cursor on
//!   disk BEFORE it hands back any ciphertext, and wipes used slots.
//!   **Never restore a pad file from a backup or copy it back from another
//!   place: an old copy has an old cursor, and using it repeats slots, which
//!   exposes both messages.** Do not back pad files up at all.
//! * It protects the message in transit and at rest. It does nothing against
//!   someone who can read the pad file itself, so the pad needs the same care
//!   as a private key.
//! * A pad is used up: sending 1 MB consumes a little over 1 MB of pad, for
//!   good. Each direction owns half of the pad.
//!
//! # Files
//!
//! Pad file: `MAGIC "QFLPAD01" (8) | side (1: 0 = A, 1 = B) | slot payload
//! (u32 LE) | send cursor (u64 LE) | receive cursor (u64 LE) | pad id (16)
//! | pad material`.
//!
//! Sealed file: `MAGIC "QFLOTP01" (8) | pad id (16) | sender side (1) | frame
//! count (u32 LE) | frames`, each frame `length (u32 LE) | slot (8) |
//! ciphertext | tag (16)`. Every frame carries one flag byte in front of its
//! plaintext (1 on the last frame, 0 otherwise) under the authentication tag,
//! and frames must use consecutive slots, so frames cannot be dropped, cut
//! off, reordered or mixed between files without the open failing.

use crate::otp::{Pad, SealedMessage, Side};
use rand::{rngs::OsRng, RngCore};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const PAD_MAGIC: &[u8; 8] = b"QFLPAD01";
pub const SEALED_MAGIC: &[u8; 8] = b"QFLOTP01";
pub const HEADER_LEN: usize = 8 + 1 + 4 + 8 + 8 + 16;
const SEALED_HEADER_LEN: usize = 8 + 16 + 1 + 4;
/// Bytes of each slot that hold its authentication key (see [`crate::otp`]).
const SLOT_KEY_LEN: usize = 32;
/// Default plaintext bytes per slot (one flag byte is taken from this).
pub const DEFAULT_SLOT_PAYLOAD: u32 = 64 * 1024;
/// Largest pad one file may hold. The whole pad is read into memory.
pub const MAX_PAD_BYTES: u64 = 2 << 30;

/// What a pad file says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PadInfo {
    pub side: Side,
    pub slot_payload: u32,
    pub tx_next: u64,
    pub rx_next: u64,
    pub pad_id: [u8; 16],
    pub slots_per_direction: u64,
}

impl PadInfo {
    /// Plaintext bytes this side can still send.
    pub fn send_bytes_left(&self) -> u64 {
        (self.slots_per_direction - self.tx_next) * (u64::from(self.slot_payload) - 1)
    }
    /// Plaintext bytes this side can still receive.
    pub fn receive_bytes_left(&self) -> u64 {
        (self.slots_per_direction - self.rx_next) * (u64::from(self.slot_payload) - 1)
    }
}

fn side_byte(s: Side) -> u8 {
    match s {
        Side::A => 0,
        Side::B => 1,
    }
}

fn err<T>(path: &Path, what: impl AsRef<str>) -> Result<T, String> {
    Err(format!("{}: {}", path.display(), what.as_ref()))
}

fn io_err(path: &Path, e: io::Error) -> String {
    format!("{}: {e}", path.display())
}

fn header_bytes(side: Side, slot_payload: u32, tx: u64, rx: u64, pad_id: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(PAD_MAGIC);
    h[8] = side_byte(side);
    h[9..13].copy_from_slice(&slot_payload.to_le_bytes());
    h[13..21].copy_from_slice(&tx.to_le_bytes());
    h[21..29].copy_from_slice(&rx.to_le_bytes());
    h[29..45].copy_from_slice(pad_id);
    h
}

fn write_new(path: &Path, parts: &[&[u8]]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e} (refusing to overwrite)", path.display()))?;
    for p in parts {
        f.write_all(p).map_err(|e| io_err(path, e))?;
    }
    f.sync_all().map_err(|e| io_err(path, e))
}

/// Make a matching pair of pad files holding `material_bytes` of fresh pad.
/// Side A stays on this machine; carry side B to the other machine by hand.
/// Returns the pad id shared by both files.
pub fn generate(
    path_a: &Path,
    path_b: &Path,
    material_bytes: u64,
    slot_payload: u32,
) -> Result<[u8; 16], String> {
    if !(2..=(1 << 20)).contains(&slot_payload) {
        return Err(format!("slot payload must be between 2 bytes and 1 MiB, got {slot_payload}"));
    }
    let slot_len = SLOT_KEY_LEN as u64 + u64::from(slot_payload);
    if material_bytes > MAX_PAD_BYTES {
        return Err(format!("pad of {material_bytes} bytes is over the {MAX_PAD_BYTES} byte limit"));
    }
    if material_bytes / 2 < slot_len {
        return Err(format!(
            "pad of {material_bytes} bytes is too small: each direction needs at least one slot of {slot_len} bytes"
        ));
    }
    let len = usize::try_from(material_bytes - material_bytes % 2).map_err(|e| e.to_string())?;
    let mut material = Zeroizing::new(vec![0u8; len]);
    OsRng.fill_bytes(&mut material);
    let mut pad_id = [0u8; 16];
    OsRng.fill_bytes(&mut pad_id);
    write_new(path_a, &[&header_bytes(Side::A, slot_payload, 0, 0, &pad_id), &material])?;
    write_new(path_b, &[&header_bytes(Side::B, slot_payload, 0, 0, &pad_id), &material])?;
    Ok(pad_id)
}

struct Loaded {
    info: PadInfo,
    material: Zeroizing<Vec<u8>>,
}

impl Loaded {
    fn slot_len(&self) -> usize {
        SLOT_KEY_LEN + self.info.slot_payload as usize
    }
    fn half(&self) -> usize {
        self.material.len() / 2
    }
    /// Offset inside the material where this side's send (true) or receive half starts.
    fn base(&self, send: bool) -> usize {
        match (self.info.side, send) {
            (Side::A, true) | (Side::B, false) => 0,
            _ => self.half(),
        }
    }
}

fn load(path: &Path) -> Result<Loaded, String> {
    let meta = fs::metadata(path).map_err(|e| io_err(path, e))?;
    if meta.len() > MAX_PAD_BYTES + HEADER_LEN as u64 {
        return err(path, "pad file is larger than this tool accepts");
    }
    let mut raw = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .and_then(|mut f| f.read_to_end(&mut raw))
        .map_err(|e| io_err(path, e))?;
    if raw.len() < HEADER_LEN || &raw[..8] != PAD_MAGIC {
        return err(path, "not a QFLTL pad file");
    }
    let side = match raw[8] {
        0 => Side::A,
        1 => Side::B,
        n => return err(path, format!("pad file has unknown side byte {n}")),
    };
    let slot_payload = u32::from_le_bytes(raw[9..13].try_into().unwrap());
    let tx_next = u64::from_le_bytes(raw[13..21].try_into().unwrap());
    let rx_next = u64::from_le_bytes(raw[21..29].try_into().unwrap());
    let mut pad_id = [0u8; 16];
    pad_id.copy_from_slice(&raw[29..45]);
    if !(2..=(1 << 20)).contains(&slot_payload) {
        return err(path, format!("pad file has an impossible slot payload {slot_payload}"));
    }
    let material = Zeroizing::new(raw[HEADER_LEN..].to_vec());
    if material.len() % 2 != 0 {
        return err(path, "pad file is damaged: its pad length is odd");
    }
    let slot_len = SLOT_KEY_LEN as u64 + u64::from(slot_payload);
    let slots = (material.len() as u64 / 2) / slot_len;
    if tx_next > slots || rx_next > slots {
        return err(path, "pad file is damaged: a cursor points past the end of the pad");
    }
    Ok(Loaded {
        info: PadInfo { side, slot_payload, tx_next, rx_next, pad_id, slots_per_direction: slots },
        material,
    })
}

/// Read what a pad file says about itself without changing it.
pub fn info(path: &Path) -> Result<PadInfo, String> {
    load(path).map(|l| l.info)
}

/// Move a cursor forward on disk and wipe the slots it passed.
///
/// Order matters. The cursor is written and flushed FIRST: if the machine
/// dies after that, the slots are skipped but intact, which only wastes pad.
/// The other order could leave the cursor pointing at wiped (all-zero) slots,
/// and a zero pad encrypts nothing.
fn advance(path: &Path, l: &Loaded, send: bool, from: u64, to: u64) -> Result<(), String> {
    let (tx, rx) = if send { (to, l.info.rx_next) } else { (l.info.tx_next, to) };
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| io_err(path, e))?;
    f.write_all(&header_bytes(l.info.side, l.info.slot_payload, tx, rx, &l.info.pad_id))
        .and_then(|_| f.sync_all())
        .map_err(|e| io_err(path, e))?;
    let start = (HEADER_LEN + l.base(send)) as u64 + from * l.slot_len() as u64;
    let mut left = (to - from) * l.slot_len() as u64;
    f.seek(SeekFrom::Start(start)).map_err(|e| io_err(path, e))?;
    let zeros = vec![0u8; 1 << 16];
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n]).map_err(|e| io_err(path, e))?;
        left -= n as u64;
    }
    f.sync_all().map_err(|e| io_err(path, e))
}

fn resume(path: &Path, l: &Loaded) -> Result<Pad, String> {
    Pad::resume(
        l.material.to_vec(),
        l.info.side,
        l.info.slot_payload as usize,
        l.info.tx_next as usize,
        l.info.rx_next as usize,
    )
    .map_err(|e| format!("{}: {e}", path.display()))
}

/// Encrypt `plain` with the next unused slots of the pad at `pad_path`.
/// The pad file is updated on disk before this returns, so the returned bytes
/// can be written or sent safely.
pub fn seal(pad_path: &Path, plain: &[u8]) -> Result<Vec<u8>, String> {
    let l = load(pad_path)?;
    let per_slot = l.info.slot_payload as usize - 1;
    let need = plain.len().div_ceil(per_slot).max(1) as u64;
    let left = l.info.slots_per_direction - l.info.tx_next;
    if need > left {
        return err(
            pad_path,
            format!(
                "not enough pad left to send: this needs {need} slot(s) ({} bytes), the pad has {left} slot(s) ({} bytes) left in this direction. Make a new pad pair.",
                plain.len(),
                l.info.send_bytes_left()
            ),
        );
    }
    let frames_len = u32::try_from(need).map_err(|_| "file needs too many frames".to_string())?;
    // A wiped slot is all zeros. Using one would send the message unencrypted,
    // so refuse if the next slot looks wiped: the file is inconsistent.
    let (base, sl) = (l.base(true), l.slot_len());
    for s in l.info.tx_next..l.info.tx_next + need {
        let at = base + s as usize * sl;
        if l.material[at..at + SLOT_KEY_LEN].iter().all(|b| *b == 0) {
            return err(
                pad_path,
                format!("send slot {s} is already wiped but the cursor says it is unused. The pad file is damaged or was copied back from somewhere. Do not use it; make a new pad pair."),
            );
        }
    }
    let mut pad = resume(pad_path, &l)?;
    let mut out = Vec::with_capacity(SEALED_HEADER_LEN + plain.len() + need as usize * 40);
    out.extend_from_slice(SEALED_MAGIC);
    out.extend_from_slice(&l.info.pad_id);
    out.push(side_byte(l.info.side));
    out.extend_from_slice(&frames_len.to_le_bytes());
    let mut chunk = Zeroizing::new(Vec::with_capacity(per_slot + 1));
    for i in 0..need as usize {
        let piece = &plain[(i * per_slot).min(plain.len())..((i + 1) * per_slot).min(plain.len())];
        chunk.clear();
        chunk.push(u8::from(i + 1 == need as usize));
        chunk.extend_from_slice(piece);
        let frame = pad.seal(&chunk).map_err(|e| format!("{}: {e}", pad_path.display()))?.to_bytes();
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    // Burn the slots on disk before the ciphertext leaves this function.
    advance(pad_path, &l, true, l.info.tx_next, l.info.tx_next + need)?;
    Ok(out)
}

/// Decrypt a sealed file with the pad at `pad_path`. A file that fails any
/// check changes nothing on disk, so a forged file cannot use up the pad.
pub fn open(pad_path: &Path, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if sealed.len() < SEALED_HEADER_LEN || &sealed[..8] != SEALED_MAGIC {
        return Err("not a QFLTL one-time-pad sealed file".into());
    }
    let l = load(pad_path)?;
    if sealed[8..24] != l.info.pad_id {
        return err(pad_path, "this file was sealed with a different pad");
    }
    if sealed[24] == side_byte(l.info.side) {
        return err(
            pad_path,
            "this file was sealed by this same side of the pad; open it with the other machine's pad file",
        );
    }
    let count = u32::from_le_bytes(sealed[25..29].try_into().unwrap()) as usize;
    if count == 0 {
        return Err("sealed file holds no frames".into());
    }
    let mut pad = resume(pad_path, &l)?;
    let mut rest = &sealed[SEALED_HEADER_LEN..];
    let mut plain = Zeroizing::new(Vec::new());
    let mut prev_slot: Option<u64> = None;
    for i in 0..count {
        if rest.len() < 4 {
            return Err(format!("sealed file is cut off before frame {i} of {count}"));
        }
        let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if rest.len() < 4 + n {
            return Err(format!("sealed file is cut off inside frame {i} of {count}"));
        }
        let frame = SealedMessage::from_bytes(&rest[4..4 + n]).map_err(|e| format!("frame {i}: {e}"))?;
        rest = &rest[4 + n..];
        if let Some(p) = prev_slot {
            if frame.slot != p + 1 {
                return Err(format!("frame {i} uses slot {} but slot {} was expected: frames are missing or out of order", frame.slot, p + 1));
            }
        }
        prev_slot = Some(frame.slot);
        let piece = pad.open(&frame).map_err(|e| {
            format!("frame {i} (slot {}) was refused: {e}. The file was changed, was already opened, or belongs to an older point in the pad.", frame.slot)
        })?;
        let last = i + 1 == count;
        match piece.first().copied() {
            Some(1) if last => {}
            Some(0) if !last => {}
            _ => return Err(format!("frame {i} of {count} has the wrong end marker: the file was cut short or frames were removed")),
        }
        plain.extend_from_slice(&piece[1..]);
    }
    if !rest.is_empty() {
        return Err("sealed file has extra bytes after its last frame".into());
    }
    advance(pad_path, &l, false, l.info.rx_next, pad.rx_next_slot() as u64)?;
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    struct Pair {
        dir: PathBuf,
        a: PathBuf,
        b: PathBuf,
    }
    impl Drop for Pair {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
    /// A pad pair with `slots` slots per direction of `payload` bytes each.
    fn pair(slots: u64, payload: u32) -> Pair {
        let dir = std::env::temp_dir().join(format!(
            "qfltl-padfile-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.qpad"), dir.join("b.qpad"));
        generate(&a, &b, 2 * slots * (32 + u64::from(payload)), payload).unwrap();
        Pair { dir, a, b }
    }

    #[test]
    fn both_directions_round_trip_across_many_slots() {
        let p = pair(8, 17);
        let msg: Vec<u8> = (0..70u8).collect(); // 70 bytes at 16 per slot = 5 slots
        let s = seal(&p.a, &msg).unwrap();
        assert_eq!(&open(&p.b, &s).unwrap()[..], &msg[..]);
        assert_eq!(info(&p.a).unwrap().tx_next, 5);
        assert_eq!(info(&p.b).unwrap().rx_next, 5);
        let back = seal(&p.b, b"reply").unwrap();
        assert_eq!(&open(&p.a, &back).unwrap()[..], b"reply");
        // An empty file still takes one slot and comes back empty.
        let e = seal(&p.a, b"").unwrap();
        assert!(open(&p.b, &e).unwrap().is_empty());
        assert_eq!(info(&p.a).unwrap().send_bytes_left(), 2 * 16);
    }

    #[test]
    fn a_slot_is_never_used_twice_and_used_slots_are_wiped_on_disk() {
        let p = pair(4, 33);
        let before = fs::read(&p.a).unwrap();
        let one = seal(&p.a, b"same message").unwrap();
        let two = seal(&p.a, b"same message").unwrap();
        assert_ne!(one[SEALED_HEADER_LEN..], two[SEALED_HEADER_LEN..]);
        let after = fs::read(&p.a).unwrap();
        let slot = 32 + 33;
        // Side A sends from the first half: its first two slots are now zero.
        assert!(after[HEADER_LEN..HEADER_LEN + 2 * slot].iter().all(|b| *b == 0));
        assert!(before[HEADER_LEN..HEADER_LEN + 2 * slot].iter().any(|b| *b != 0));
        // The rest of the pad is untouched.
        assert_eq!(after[HEADER_LEN + 2 * slot..], before[HEADER_LEN + 2 * slot..]);
        assert_eq!(&open(&p.b, &one).unwrap()[..], b"same message");
        assert_eq!(&open(&p.b, &two).unwrap()[..], b"same message");
    }

    #[test]
    fn a_changed_file_is_refused_and_uses_up_nothing() {
        let p = pair(6, 17);
        let good = seal(&p.a, &[7u8; 40]).unwrap();
        let untouched = fs::read(&p.b).unwrap();
        for i in [SEALED_HEADER_LEN + 5, SEALED_HEADER_LEN + 14, good.len() - 1, good.len() - 20] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open(&p.b, &bad).is_err(), "flipping byte {i} must fail");
        }
        assert!(open(&p.b, &good[..good.len() - 3]).is_err());
        assert_eq!(fs::read(&p.b).unwrap(), untouched, "a refused file must not change the pad");
        assert_eq!(&open(&p.b, &good).unwrap()[..], &[7u8; 40][..]);
        // Opening the same file a second time is a replay and is refused.
        assert!(open(&p.b, &good).unwrap_err().contains("already opened"));
    }

    #[test]
    fn dropping_the_last_frame_is_caught() {
        let p = pair(6, 17);
        let good = seal(&p.a, &[1u8; 40]).unwrap(); // 3 frames
        let frame_len = 4 + 8 + 17 + 16;
        let mut cut = good[..good.len() - (4 + 8 + (40 - 32) + 1 + 16)].to_vec();
        assert_eq!(cut.len(), SEALED_HEADER_LEN + 2 * frame_len);
        cut[25..29].copy_from_slice(&2u32.to_le_bytes());
        assert!(open(&p.b, &cut).unwrap_err().contains("end marker"));
        // Dropping the middle frame is caught as a slot gap.
        let mut gap = good[..SEALED_HEADER_LEN + frame_len].to_vec();
        gap.extend_from_slice(&good[SEALED_HEADER_LEN + 2 * frame_len..]);
        gap[25..29].copy_from_slice(&2u32.to_le_bytes());
        assert!(open(&p.b, &gap).unwrap_err().contains("out of order"));
        assert_eq!(&open(&p.b, &good).unwrap()[..], &[1u8; 40][..]);
    }

    #[test]
    fn wrong_pad_same_side_and_a_full_pad_are_named() {
        let (p, q) = (pair(2, 17), pair(2, 17));
        let s = seal(&p.a, b"hello").unwrap();
        assert!(open(&q.b, &s).unwrap_err().contains("different pad"));
        assert!(open(&p.a, &s).unwrap_err().contains("same side"));
        assert!(open(&p.b, b"junk").is_err());
        // One slot left (16 bytes): 17 bytes needs two, and must consume nothing.
        let before = fs::read(&p.a).unwrap();
        let e = seal(&p.a, &[0u8; 17]).unwrap_err();
        assert!(e.contains("needs 2 slot(s)") && e.contains("has 1 slot(s)"), "{e}");
        assert_eq!(fs::read(&p.a).unwrap(), before);
        assert!(generate(&p.a, &p.b, 1 << 20, 64).unwrap_err().contains("refusing to overwrite"));
    }

    #[test]
    fn a_pad_copied_back_with_wiped_slots_is_refused() {
        let p = pair(4, 17);
        seal(&p.a, b"first").unwrap();
        // Put the old cursor back but keep the wiped slot: the tool must refuse
        // instead of encrypting with zeros.
        let mut raw = fs::read(&p.a).unwrap();
        raw[13..21].copy_from_slice(&0u64.to_le_bytes());
        fs::write(&p.a, &raw).unwrap();
        assert!(seal(&p.a, b"second").unwrap_err().contains("already wiped"));
    }
}
