//! Streaming triple seal (sealed format v3): the triple seal of format v2
//! ([`crate::seal2`]: X25519 + ML-KEM-1024 + optional pre-shared key, same keys,
//! same combiner) with a body sealed in numbered pieces, so a file of any size
//! is sealed and opened with a few megabytes of memory and can go through a
//! pipe (no plain copy on disk).
//!
//! # Layout
//!
//! ```text
//! MAGIC "QFLSEAL3" (8) | suite id (u16 LE) | flags (1) | recipient fingerprint (32)
//! | sender one-time X25519 public key (32) | ML-KEM-1024 ciphertext (1568)
//! | piece size (u32 LE)
//! | piece 0 | piece 1 | ... | last piece        (each: AES-256-GCM ciphertext + 16-byte tag)
//! ```
//!
//! Every piece but the last holds exactly `piece size` bytes of plain data; the
//! last holds 0 to `piece size` bytes (0 only when the whole input is empty).
//! The nonce of piece `i` is `i` as an 11-byte big-endian counter, then one
//! byte that is 1 for the last piece and 0 otherwise (the STREAM construction
//! of Hoang, Reyhanitabar, Rogaway and Vizar, as used by `age`). So a piece
//! that is changed, moved, repeated or dropped fails, and so does a file cut
//! short at a piece boundary or with pieces added after the last one.
//!
//! The file key is derived from every secret and the whole header (piece size
//! included) with HKDF-SHA384 under v3's own labels, so a v2 header can never
//! be replayed as v3 or the other way round. Each file gets a fresh one-time
//! X25519 key and a fresh ML-KEM encapsulation, so a key is never reused.
//!
//! # What this does not do
//!
//! Everything [`crate::seal2`] lists, except the memory limit. Opening also
//! writes each piece as soon as it checks out, so a reader that streams the
//! output on learns that the file was cut short only at the end: write to a
//! temporary file and keep it only when opening succeeds (qfltl-seal does).

use std::io::{self, Read, Write};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use zeroize::Zeroizing;

use crate::seal2::{
    self, fingerprint, hkdf384, mlkem1024_encapsulate, x25519, x25519_ephemeral, x25519_public_of,
    HybridKeypair, FLAG_PSK, MLKEM1024_CT_LEN, PSK_LEN, PUBLIC_LEN, SUITE_X25519_MLKEM1024,
};

pub const MAGIC: &[u8; 8] = b"QFLSEAL3";
/// Plain bytes per piece. Written into the header, so a later build can pick
/// another size and still open these files.
pub const PIECE: usize = 1 << 20;
/// Largest piece size this build accepts from a header (refuses absurd values).
pub const MAX_PIECE: usize = 16 << 20;
pub const TAG: usize = 16;
pub const HEADER_LEN: usize = seal2::HEADER_LEN + 4;
/// Flags bit 1: the sealed content is a zstd stream; the opener decompresses
/// it. Bound into the key like every header byte, so setting or clearing it
/// makes the file fail to open. This crate never compresses: the caller does.
pub const FLAG_ZSTD: u8 = 2;
const KNOWN_FLAGS: u8 = FLAG_PSK | FLAG_ZSTD;

/// True when `head` starts with the v3 magic.
pub fn is_v3(head: &[u8]) -> bool {
    head.len() >= 8 && &head[..8] == MAGIC
}

fn derive_key(
    header: &[u8],
    recipient_public: &[u8],
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    psk: Option<&[u8; PSK_LEN]>,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let no_psk = [0u8; PSK_LEN];
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf384(
        b"qfltl seal v3 salt",
        &[header, recipient_public],
        &[ss_x25519, ss_mlkem, psk.unwrap_or(&no_psk)],
        &mut [(b"qfltl seal v3 stream key", &mut key[..])],
    )?;
    Ok(key)
}

fn nonce(index: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&index.to_be_bytes());
    n[11] = u8::from(last);
    n
}

/// Fill `buf` from `r` until it is full or the input ends; returns the count.
fn read_full<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn io_err(what: &str, e: io::Error) -> String {
    format!("{what}: {e}")
}

/// Seal everything `input` yields to the holder of `recipient_public`, writing
/// the sealed file to `output` as it goes. Returns the plain byte count.
pub fn seal<R: Read + ?Sized, W: Write + ?Sized>(
    recipient_public: &[u8],
    psk: Option<&[u8; PSK_LEN]>,
    input: &mut R,
    output: &mut W,
) -> Result<u64, String> {
    seal_with(recipient_public, psk, false, input, output)
}

/// [`seal`], marking the content as a zstd stream (`zstd_content`) when the
/// caller has already compressed it.
pub fn seal_with<R: Read + ?Sized, W: Write + ?Sized>(
    recipient_public: &[u8],
    psk: Option<&[u8; PSK_LEN]>,
    zstd_content: bool,
    input: &mut R,
    output: &mut W,
) -> Result<u64, String> {
    if recipient_public.len() != PUBLIC_LEN {
        return Err("recipient key is not a v2/v3 seal public key (expected 1600 bytes)".into());
    }
    let (eph_secret, eph_public) = x25519_ephemeral();
    let ss_x = x25519(&eph_secret, &x25519_public_of(recipient_public)?)
        .map_err(|_| "recipient X25519 key is a weak point; refusing to seal to it")?;
    let (ct, ss_kem) = mlkem1024_encapsulate(recipient_public)?;
    if ct.len() != MLKEM1024_CT_LEN {
        return Err("unexpected ML-KEM ciphertext length".into());
    }

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&SUITE_X25519_MLKEM1024.to_le_bytes());
    header.push(if psk.is_some() { FLAG_PSK } else { 0 } | if zstd_content { FLAG_ZSTD } else { 0 });
    header.extend_from_slice(&fingerprint(recipient_public));
    header.extend_from_slice(&eph_public);
    header.extend_from_slice(&ct);
    header.extend_from_slice(&(PIECE as u32).to_le_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);

    let key = derive_key(&header, recipient_public, &ss_x, &ss_kem, psk)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    output.write_all(&header).map_err(|e| io_err("writing the header", e))?;

    // Two buffers: the current piece is only sealed once we know whether
    // another one follows (that decides its "last" byte).
    let mut cur = Zeroizing::new(vec![0u8; PIECE]);
    let mut next = Zeroizing::new(vec![0u8; PIECE]);
    let mut cur_len = read_full(input, &mut cur).map_err(|e| io_err("reading the input", e))?;
    let mut index: u64 = 0;
    let mut total: u64 = 0;
    loop {
        let next_len = if cur_len == PIECE {
            read_full(input, &mut next).map_err(|e| io_err("reading the input", e))?
        } else {
            0
        };
        let last = next_len == 0;
        let piece = cipher
            .encrypt(Nonce::from_slice(&nonce(index, last)), &cur[..cur_len])
            .map_err(|_| "encryption failed")?;
        output.write_all(&piece).map_err(|e| io_err("writing a sealed piece", e))?;
        total += cur_len as u64;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        index = index.checked_add(1).ok_or("input too long for the piece counter")?;
    }
    output.flush().map_err(|e| io_err("flushing the output", e))?;
    Ok(total)
}

/// The flags byte of a v3 header (bit 0 pre-shared key, bit 1 zstd content).
/// Not yet authenticated when read: [`open`] fails if it was changed.
pub fn header_flags(head: &[u8]) -> Option<u8> {
    (is_v3(head) && head.len() > 10).then(|| head[10])
}

/// Open a v3 sealed stream, writing the plain data to `output` piece by piece
/// as each one checks out. Returns the plain byte count. Any change, missing
/// piece, extra piece or cut-short file is an error (see the module notes on
/// what that means for data already written).
pub fn open<R: Read + ?Sized, W: Write + ?Sized>(
    keypair: &HybridKeypair,
    psk: Option<&[u8; PSK_LEN]>,
    input: &mut R,
    output: &mut W,
) -> Result<u64, String> {
    let mut header = vec![0u8; HEADER_LEN];
    let got = read_full(input, &mut header).map_err(|e| io_err("reading the header", e))?;
    if got < 8 || !is_v3(&header) {
        return Err("not a QFLTL v3 sealed file".into());
    }
    if got < HEADER_LEN {
        return Err("v3 sealed file is truncated (header cut short)".into());
    }
    let suite = u16::from_le_bytes([header[8], header[9]]);
    if suite != SUITE_X25519_MLKEM1024 {
        return Err("sealed with a suite id this build does not know; update qfltl-seal".into());
    }
    let flags = header[10];
    if flags & !KNOWN_FLAGS != 0 {
        return Err("sealed file has flag bits this build does not know; update qfltl-seal".into());
    }
    if header[11..43] != keypair.fingerprint() {
        return Err("sealed for a different key".into());
    }
    match (flags & FLAG_PSK != 0, psk.is_some()) {
        (true, false) => return Err("this file was sealed with a pre-shared key; supply it with --psk".into()),
        (false, true) => {
            return Err("a pre-shared key was supplied but this file was sealed without one; refusing it".into())
        }
        _ => {}
    }
    let piece = u32::from_le_bytes(header[HEADER_LEN - 4..].try_into().expect("4 bytes")) as usize;
    if piece == 0 || piece > MAX_PIECE {
        return Err(format!("sealed file names a piece size of {piece} bytes, which this build refuses"));
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&header[43..75]);
    let ss_x = keypair
        .x25519_with(&eph)
        .map_err(|_| "sealed file carries a weak X25519 point; refusing it")?;
    let ss_kem = keypair.mlkem_decapsulate(&header[75..75 + MLKEM1024_CT_LEN])?;
    let key = derive_key(&header, keypair.public_bytes(), &ss_x, &ss_kem, psk)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));

    let sealed_piece = piece + TAG;
    let mut cur = vec![0u8; sealed_piece];
    let mut next = vec![0u8; sealed_piece];
    let mut cur_len = read_full(input, &mut cur).map_err(|e| io_err("reading a sealed piece", e))?;
    let mut index: u64 = 0;
    let mut total: u64 = 0;
    loop {
        if cur_len < TAG {
            return Err(format!("sealed file is cut short (piece {index} is incomplete or missing)"));
        }
        let next_len = if cur_len == sealed_piece {
            read_full(input, &mut next).map_err(|e| io_err("reading a sealed piece", e))?
        } else {
            0
        };
        let last = next_len == 0;
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce(index, last)), &cur[..cur_len])
            .map(Zeroizing::new)
            .map_err(|_| {
                if last {
                    format!(
                        "piece {index} does not check out as the last piece: the file was changed, cut short or extended, \
                         or the pre-shared key is wrong"
                    )
                } else {
                    format!("piece {index} does not check out: the file was changed, or the pre-shared key is wrong")
                }
            })?;
        if !last && plain.len() != piece {
            return Err(format!("piece {index} has the wrong size"));
        }
        if last && plain.is_empty() && index > 0 {
            return Err("sealed file ends with an empty piece after data, which v3 never writes".into());
        }
        output.write_all(&plain).map_err(|e| io_err("writing opened data", e))?;
        total += plain.len() as u64;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        index += 1;
    }
    output.flush().map_err(|e| io_err("flushing the output", e))?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: [u8; 32] = [0x5a; 32];

    fn seal_vec(kp: &HybridKeypair, psk: Option<&[u8; 32]>, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        assert_eq!(seal(kp.public_bytes(), psk, &mut &plain[..], &mut out).unwrap(), plain.len() as u64);
        out
    }

    fn open_vec(kp: &HybridKeypair, psk: Option<&[u8; 32]>, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        open(kp, psk, &mut &sealed[..], &mut out).map(|_| out)
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8 ^ (i / 7919) as u8).collect()
    }

    #[test]
    fn round_trips_every_edge_size() {
        let kp = HybridKeypair::generate();
        for n in [0, 1, 17, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE, 2 * PIECE + 5, 3 * PIECE] {
            let plain = data(n);
            let s = seal_vec(&kp, None, &plain);
            let pieces = if n == 0 { 1 } else { n.div_ceil(PIECE) };
            assert_eq!(s.len(), HEADER_LEN + n + pieces * TAG, "size {n}");
            assert_eq!(open_vec(&kp, None, &s).unwrap(), plain, "size {n}");
        }
    }

    #[test]
    fn psk_rules_match_v2() {
        let kp = HybridKeypair::generate();
        let with = seal_vec(&kp, Some(&PSK), b"x");
        let without = seal_vec(&kp, None, b"x");
        assert_eq!(open_vec(&kp, Some(&PSK), &with).unwrap(), b"x");
        assert!(open_vec(&kp, None, &with).unwrap_err().contains("--psk"));
        assert!(open_vec(&kp, Some(&[0x11; 32]), &with).is_err());
        assert!(open_vec(&kp, Some(&PSK), &without).unwrap_err().contains("without one"));
        let mut stripped = with.clone();
        stripped[10] = 0;
        assert!(open_vec(&kp, None, &stripped).is_err());
    }

    #[test]
    fn cut_short_at_a_piece_boundary_is_caught() {
        let kp = HybridKeypair::generate();
        let s = seal_vec(&kp, None, &data(3 * PIECE + 10));
        // Drop the last piece, then the last two: every cut lands on a boundary.
        for drop in [1, 2] {
            let keep = s.len() - (10 + TAG) - (drop - 1) * (PIECE + TAG);
            let e = open_vec(&kp, None, &s[..keep]).unwrap_err();
            assert!(e.contains("last piece"), "{e}");
        }
        // Header only, and the middle of a piece.
        assert!(open_vec(&kp, None, &s[..HEADER_LEN]).is_err());
        assert!(open_vec(&kp, None, &s[..HEADER_LEN + 100]).is_err());
        assert!(open_vec(&kp, None, &s[..HEADER_LEN - 1]).unwrap_err().contains("truncated"));
    }

    #[test]
    fn swapped_repeated_and_extra_pieces_are_caught() {
        let kp = HybridKeypair::generate();
        let s = seal_vec(&kp, None, &data(2 * PIECE + 3));
        let p = PIECE + TAG;
        let (h, a, b, c) = (&s[..HEADER_LEN], &s[HEADER_LEN..HEADER_LEN + p], &s[HEADER_LEN + p..HEADER_LEN + 2 * p], &s[HEADER_LEN + 2 * p..]);
        let swapped = [h, b, a, c].concat();
        assert!(open_vec(&kp, None, &swapped).is_err());
        let repeated = [h, a, a, c].concat();
        assert!(open_vec(&kp, None, &repeated).is_err());
        let extra = [h, a, b, c, c].concat();
        assert!(open_vec(&kp, None, &extra).is_err());
    }

    #[test]
    fn every_header_byte_and_a_body_byte_are_bound() {
        let kp = HybridKeypair::generate();
        let good = seal_vec(&kp, Some(&PSK), &data(PIECE + 9));
        let mut spots = vec![0, 8, 9, 10, 11, 42, 43, 74, 75, HEADER_LEN - 4, HEADER_LEN - 1, HEADER_LEN, good.len() - 1];
        spots.extend((75..HEADER_LEN - 4).step_by(131));
        for i in spots {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open_vec(&kp, Some(&PSK), &bad).is_err(), "flipping byte {i} must fail");
        }
    }

    #[test]
    fn wrong_key_v2_files_and_bad_piece_sizes_are_named() {
        let kp = HybridKeypair::generate();
        let other = HybridKeypair::generate();
        let mut s = seal_vec(&kp, None, b"x");
        assert!(open_vec(&other, None, &s).unwrap_err().contains("different key"));
        let v2 = seal2::seal(kp.public_bytes(), None, b"x").unwrap();
        assert!(open_vec(&kp, None, &v2).unwrap_err().contains("not a QFLTL v3"));
        assert!(seal2::open(&kp, None, &s).is_err(), "a v3 file must not open as v2");
        s[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&0u32.to_le_bytes());
        assert!(open_vec(&kp, None, &s).unwrap_err().contains("piece size"));
        let mut out = Vec::new();
        assert!(seal(&[0u8; 1184], None, &mut &b"x"[..], &mut out).unwrap_err().contains("1600 bytes"));
    }

    #[test]
    fn zstd_flag_is_carried_and_bound() {
        let kp = HybridKeypair::generate();
        let mut s = Vec::new();
        seal_with(kp.public_bytes(), None, true, &mut &b"pretend zstd"[..], &mut s).unwrap();
        assert_eq!(header_flags(&s), Some(FLAG_ZSTD));
        assert_eq!(open_vec(&kp, None, &s).unwrap(), b"pretend zstd");
        let mut cleared = s.clone();
        cleared[10] = 0;
        assert!(open_vec(&kp, None, &cleared).is_err(), "clearing the zstd bit must fail");
        let plain = seal_vec(&kp, None, b"x");
        assert_eq!(header_flags(&plain), Some(0));
        let mut set = plain.clone();
        set[10] = FLAG_ZSTD;
        assert!(open_vec(&kp, None, &set).is_err(), "setting the zstd bit must fail");
        let mut unknown = plain;
        unknown[10] = 4;
        assert!(open_vec(&kp, None, &unknown).unwrap_err().contains("flag bits"));
    }

    #[test]
    fn same_key_opens_v2_and_v3_and_two_seals_differ() {
        let kp = HybridKeypair::generate();
        let a = seal_vec(&kp, None, b"same");
        let b = seal_vec(&kp, None, b"same");
        assert_ne!(a, b);
        assert_eq!(open_vec(&kp, None, &a).unwrap(), b"same");
        let v2 = seal2::seal(kp.public_bytes(), None, b"same").unwrap();
        assert_eq!(&seal2::open(&kp, None, &v2).unwrap()[..], b"same");
    }

    /// A reader that yields `n` bytes in odd-sized reads without holding them,
    /// to check that memory does not grow with input size.
    struct Gen {
        left: u64,
        state: u8,
    }
    impl Read for Gen {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(77_777).min(self.left as usize);
            for b in &mut buf[..n] {
                self.state = self.state.wrapping_mul(31).wrapping_add(7);
                *b = self.state;
            }
            self.left -= n as u64;
            Ok(n)
        }
    }
    struct Count(u64);
    impl Write for Count {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn large_input_streams_with_short_reads() {
        let kp = HybridKeypair::generate();
        let n: u64 = 64 * PIECE as u64 + 12_345;
        let mut out = Count(0);
        assert_eq!(seal(kp.public_bytes(), None, &mut Gen { left: n, state: 1 }, &mut out).unwrap(), n);
        let pieces = n.div_ceil(PIECE as u64);
        assert_eq!(out.0, HEADER_LEN as u64 + n + pieces * TAG as u64);
    }
}
