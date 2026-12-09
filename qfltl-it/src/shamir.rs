//! Shamir secret sharing over GF(2^8).
//!
//! A secret is split into `n` shares with threshold `k`: any `k` shares
//! reconstruct it, and any `k - 1` shares are consistent with every possible
//! secret equally (information-theoretic secrecy). That argument rests on no
//! hardness assumption, so it holds even against an adversary who can break
//! every computational cipher.
//!
//! Each byte of the secret is shared independently in GF(2^8) (the AES field,
//! reduction polynomial 0x11B). A [`Share`] carries its x-coordinate (1..=255)
//! and one y-byte per secret byte. The x-coordinate 0 is reserved for the
//! secret itself and is never handed out.
//!
//! # What the guarantee depends on
//!
//! The secrecy argument needs the polynomial coefficients to be uniformly
//! random and unpredictable. [`split`] draws them from the operating system
//! CSPRNG (`OsRng`), which is a computational construction and not a physical
//! entropy source. As implemented, a split is therefore exactly as strong as
//! the OS random generator. It is information-theoretic only to the extent
//! that generator's output is truly uniform and unpredictable. If you need the
//! full guarantee, supply coefficients from a true random source with
//! [`split_with_rng`].
//!
//! # `combine` does not authenticate
//!
//! Reconstruction cannot tell a right answer from a wrong one. A tampered
//! share, shares from two different splits, or fewer than `k` shares all
//! return `Ok` with plausible bytes that are simply not the secret. A hash
//! placed beside each share would leak information about the secret, so
//! [`split`] adds none. [`split_checked`] shares a tag inside the secret instead,
//! which leaks nothing below the threshold, and [`combine_checked`] then returns
//! an error on a bad set. That check is SHA-256, computational, not
//! information-theoretic.
//! The caller must verify the recovered secret itself. For the 64-byte ML-KEM
//! identity seed, rebuild the keypair and compare the fingerprint of its public
//! key with the one you recorded when you split it.
//!
//! Intended use in QFLTL: split the 64-byte ML-KEM seed `2`-of-`2` or
//! `2`-of-`3` across example-pc, the laptop, and (optionally) offline media, so
//! no single machine holds a recoverable private key.

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

/// Multiply two elements of GF(2^8) (reduction polynomial 0x11B).
///
/// Branch-free on the data bits (the `-((b & 1))` mask trick) so the running
/// time does not depend on the secret values being multiplied.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        // if low bit of b set, xor a into the product
        p ^= a & (0u8.wrapping_sub(b & 1));
        let hi = a & 0x80;
        a <<= 1;
        // if the carry out of bit 7 was set, reduce by 0x1B
        a ^= 0x1B & (0u8.wrapping_sub(hi >> 7));
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(2^8): a^(2^8 - 2) = a^254. inv(0) is defined
/// as 0 (0 has no inverse; it never appears as a denominator here because all
/// x-coordinates are distinct and non-zero).
fn ginv(a: u8) -> u8 {
    let mut result = 1u8;
    let mut base = a;
    // exponent 254 = 0b1111_1110
    let mut e = 254u32;
    while e > 0 {
        if e & 1 == 1 {
            result = gmul(result, base);
        }
        base = gmul(base, base);
        e >>= 1;
    }
    result
}

/// Evaluate a polynomial (coeffs low-degree first) at `x` in GF(2^8).
fn eval(coeffs: &[u8], x: u8) -> u8 {
    // Horner's method.
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gmul(acc, x) ^ c;
    }
    acc
}

/// One share of a split secret: an x-coordinate and the y-value per secret
/// byte. Clearing a [`Share`] zeroizes its y-bytes.
#[derive(Clone)]
pub struct Share {
    /// x-coordinate, 1..=255. Distinct per share, never 0.
    pub x: u8,
    /// One y-byte per byte of the original secret.
    pub y: Vec<u8>,
}

impl Zeroize for Share {
    fn zeroize(&mut self) {
        self.y.zeroize();
        self.x = 0;
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Share {
    /// Serialize to `[x][y...]`. The caller is responsible for distributing
    /// and protecting the bytes; a single share leaks nothing, but zeroize
    /// the buffer after use.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.y.len());
        out.push(self.x);
        out.extend_from_slice(&self.y);
        out
    }

    /// Parse a share from `[x][y...]`. Rejects a buffer shorter than two
    /// bytes (no y data) and x = 0.
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 2 {
            return Err("share too short");
        }
        if data[0] == 0 {
            return Err("share x-coordinate must not be 0");
        }
        Ok(Self {
            x: data[0],
            y: data[1..].to_vec(),
        })
    }
}

/// Split `secret` into `n` shares with reconstruction threshold `k`.
///
/// Requirements: `2 <= k <= n <= 255` and the secret non-empty. Randomness
/// for the polynomial coefficients comes from the OS CSPRNG, so the secrecy
/// is as strong as that generator (see the module docs). Use
/// [`split_with_rng`] to supply a true random source.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<Share>, &'static str> {
    split_with_rng(secret, k, n, &mut OsRng)
}

/// Like [`split`] but draws the polynomial coefficients from `rng`.
///
/// The information-theoretic guarantee holds only if `rng` yields uniform,
/// unpredictable bytes. A weak or reused generator breaks it, and nothing here
/// can detect that.
pub fn split_with_rng<R: RngCore>(
    secret: &[u8],
    k: u8,
    n: u8,
    rng: &mut R,
) -> Result<Vec<Share>, &'static str> {
    if secret.is_empty() {
        return Err("secret must not be empty");
    }
    if k < 2 {
        return Err("threshold k must be at least 2");
    }
    if n < k {
        return Err("n must be >= k");
    }
    // n <= 255 is guaranteed by u8; k <= n checked above.

    // x-coordinates 1..=n, all distinct and non-zero.
    let mut shares: Vec<Share> = (1..=n)
        .map(|x| Share {
            x,
            y: Vec::with_capacity(secret.len()),
        })
        .collect();

    // Reusable coefficient buffer: [secret_byte, r_1, ..., r_{k-1}].
    let mut coeffs = Zeroizing::new(vec![0u8; k as usize]);
    for &byte in secret {
        coeffs[0] = byte;
        rng.fill_bytes(&mut coeffs[1..]);
        for s in shares.iter_mut() {
            s.y.push(eval(&coeffs, s.x));
        }
    }
    Ok(shares)
}

/// Reconstruct the secret from `k` or more shares via Lagrange interpolation
/// at x = 0. All shares must have the same y-length and distinct x-coords.
///
/// This does NOT authenticate. With fewer than the original threshold, with a
/// tampered share, or with shares from two different splits, it returns `Ok`
/// with a value that has no relation to the real secret, because it cannot
/// tell how many shares the secret was split with or whether any were altered.
/// The caller must supply at least `k` genuine shares and must verify the
/// result (for an identity seed, compare the rebuilt public key fingerprint).
///
/// The returned buffer is zeroized on drop.
pub fn combine(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if shares.len() < 2 {
        return Err("need at least 2 shares");
    }
    let len = shares[0].y.len();
    if len == 0 {
        return Err("shares carry no data");
    }
    for s in shares {
        if s.y.len() != len {
            return Err("shares have mismatched lengths");
        }
        if s.x == 0 {
            return Err("share x-coordinate must not be 0");
        }
    }
    // Reject duplicate x-coordinates (would divide by zero below).
    for i in 0..shares.len() {
        for j in (i + 1)..shares.len() {
            if shares[i].x == shares[j].x {
                return Err("duplicate share x-coordinate");
            }
        }
    }

    // Precompute each share's Lagrange basis weight at x = 0:
    //   l_i = prod_{m != i} x_m / (x_m - x_i)      (subtraction is XOR here)
    let xs: Vec<u8> = shares.iter().map(|s| s.x).collect();
    let mut weights = vec![0u8; shares.len()];
    for i in 0..shares.len() {
        let mut num = 1u8;
        let mut den = 1u8;
        for m in 0..shares.len() {
            if m == i {
                continue;
            }
            num = gmul(num, xs[m]);
            den = gmul(den, xs[i] ^ xs[m]);
        }
        weights[i] = gmul(num, ginv(den));
    }

    let mut secret = Zeroizing::new(vec![0u8; len]);
    for (b, out) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, s) in shares.iter().enumerate() {
            acc ^= gmul(s.y[b], weights[i]);
        }
        *out = acc;
    }
    weights.zeroize();
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Checked layer: detect a wrong, tampered or too-few set of shares.
// ---------------------------------------------------------------------------

/// Length in bytes of the integrity tag that [`split_checked`] shares along
/// with the secret.
pub const CHECK_LEN: usize = 16;

const CHECK_DOMAIN: &[u8] = b"qfltl-it-shamir-check-v1\0";

fn check_tag(secret: &[u8]) -> [u8; CHECK_LEN] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(CHECK_DOMAIN);
    h.update((secret.len() as u64).to_le_bytes());
    h.update(secret);
    let full = h.finalize();
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&full[..CHECK_LEN]);
    out
}

/// Like [`split`], but the shares also carry a 16-byte integrity tag so that
/// [`combine_checked`] can tell a right answer from a wrong one.
///
/// The tag is part of the shared value, not stored beside it, so fewer than
/// `k` shares still reveal nothing about the secret or the tag. The secrecy
/// guarantee is unchanged. The integrity check is a SHA-256 truncation, so it
/// is a computational guarantee and not an information-theoretic one: it is
/// meant to catch corruption, wrong shares and too few shares, and an
/// adversary who knows nothing about the secret cannot pick an alteration
/// that keeps the tag valid without breaking SHA-256.
pub fn split_checked(secret: &[u8], k: u8, n: u8) -> Result<Vec<Share>, &'static str> {
    if secret.is_empty() {
        return Err("secret must not be empty");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(secret.len() + CHECK_LEN));
    buf.extend_from_slice(secret);
    buf.extend_from_slice(&check_tag(secret));
    split(&buf, k, n)
}

/// Reconstruct a secret from shares made by [`split_checked`], returning an
/// error instead of wrong bytes when the shares do not rebuild a valid secret
/// (a tampered share, shares from two splits, or fewer than `k` shares).
pub fn combine_checked(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use subtle::ConstantTimeEq;
    let raw = combine(shares)?;
    if raw.len() <= CHECK_LEN {
        return Err("shares are not a checked split");
    }
    let (secret, tag) = raw.split_at(raw.len() - CHECK_LEN);
    let want = check_tag(secret);
    if bool::from(want.ct_eq(tag)) {
        Ok(Zeroizing::new(secret.to_vec()))
    } else {
        Err("share check failed: wrong, tampered, mixed or too few shares")
    }
}

#[cfg(test)]
mod checked_tests {
    use super::*;

    const SEED: [u8; 64] = [7u8; 64];

    #[test]
    fn checked_roundtrip_any_two_of_three() {
        let shares = split_checked(&SEED, 2, 3).unwrap();
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let got = combine_checked(&[shares[a].clone(), shares[b].clone()]).unwrap();
            assert_eq!(&got[..], &SEED[..]);
        }
    }

    #[test]
    fn every_single_byte_flip_in_a_share_is_rejected() {
        let shares = split_checked(&SEED, 2, 3).unwrap();
        for byte in 0..shares[0].y.len() {
            let mut bad = shares[0].clone();
            bad.y[byte] ^= 0x01;
            assert!(combine_checked(&[bad, shares[1].clone()]).is_err(), "byte {byte}");
        }
    }

    #[test]
    fn fewer_than_threshold_is_rejected_not_wrong() {
        let shares = split_checked(&SEED, 3, 5).unwrap();
        let two = [shares[0].clone(), shares[1].clone()];
        assert!(combine_checked(&two).is_err());
    }

    #[test]
    fn shares_from_two_splits_are_rejected() {
        let a = split_checked(&SEED, 2, 3).unwrap();
        let b = split_checked(&SEED, 2, 3).unwrap();
        assert!(combine_checked(&[a[0].clone(), b[1].clone()]).is_err());
    }

    #[test]
    fn unchecked_shares_are_not_accepted_as_checked() {
        let plain = split(&[9u8; 8], 2, 3).unwrap();
        assert!(combine_checked(&[plain[0].clone(), plain[1].clone()]).is_err());
    }

    #[test]
    fn empty_secret_is_refused() {
        assert!(split_checked(&[], 2, 3).is_err());
    }

    #[test]
    fn single_checked_share_leaks_nothing_about_a_fixed_byte() {
        // With one share of a 2-of-3 split, each y-byte must look uniform
        // whatever the secret is. Count distinct values over many splits of a
        // constant secret: a constant output would mean a leak.
        let mut seen = [false; 256];
        for _ in 0..4000 {
            let s = split_checked(&[0u8; 8], 2, 3).unwrap();
            seen[s[0].y[0] as usize] = true;
        }
        let distinct = seen.iter().filter(|b| **b).count();
        assert!(distinct > 200, "only {distinct} distinct values");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn gf256_known_answers() {
        // FIPS-197 section 4.2: {57} x {83} = {c1}, and the classic AES
        // inverse pair {53} x {ca} = {01}. Independent of this implementation.
        assert_eq!(gmul(0x57, 0x83), 0xC1);
        assert_eq!(gmul(0x53, 0xCA), 0x01);
        assert_eq!(ginv(0x53), 0xCA);
        // x * (x^7 + x^2 + x + 1) reduces by 0x11B: checked with a separate
        // long-division implementation.
        assert_eq!(gmul(0x02, 0x87), 0x15);
        assert_eq!(gmul(0x00, 0xFF), 0x00);
        assert_eq!(gmul(0x01, 0xFF), 0xFF);
    }

    #[test]
    fn field_inverse_is_correct() {
        for a in 1u8..=255 {
            assert_eq!(gmul(a, ginv(a)), 1, "inv wrong for {a}");
        }
    }

    #[test]
    fn two_of_three_roundtrips_with_any_pair() {
        let secret = b"ml-kem-seed-stand-in-0123456789!";
        let shares = split(secret, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        // every 2-subset reconstructs
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let got = combine(&[shares[i].clone(), shares[j].clone()]).unwrap();
            assert_eq!(&got[..], &secret[..]);
        }
        // all three also reconstruct
        assert_eq!(&combine(&shares).unwrap()[..], &secret[..]);
    }

    #[test]
    fn three_of_five_needs_three() {
        let secret = b"\x00\x01\x02\xff\xfe applejack";
        let shares = split(secret, 3, 5).unwrap();
        // a correct 3-subset works
        assert_eq!(
            &combine(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]).unwrap()[..],
            &secret[..]
        );
        // a 2-subset (below threshold) does NOT yield the secret
        let under = combine(&[shares[0].clone(), shares[1].clone()]).unwrap();
        assert_ne!(&under[..], &secret[..]);
    }

    #[test]
    fn full_byte_range_roundtrips() {
        let secret: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        let shares = split(&secret, 3, 6).unwrap();
        assert_eq!(
            &combine(&[shares[1].clone(), shares[3].clone(), shares[5].clone()]).unwrap()[..],
            &secret[..]
        );
    }

    #[test]
    fn serialize_roundtrip() {
        let shares = split(b"recovery material", 2, 2).unwrap();
        let bytes = shares[0].to_bytes();
        let back = Share::from_bytes(&bytes).unwrap();
        assert_eq!(back.x, shares[0].x);
        assert_eq!(back.y, shares[0].y);
    }

    #[test]
    fn from_bytes_rejects_x_zero_and_short_buffers() {
        assert!(Share::from_bytes(&[]).is_err());
        // length 1: an x-coordinate and no y data
        assert!(Share::from_bytes(&[5]).is_err());
        // x = 0 is reserved for the secret itself
        assert!(Share::from_bytes(&[0, 1, 2, 3]).is_err());
        // smallest valid share: x = 1 plus one y byte
        let ok = Share::from_bytes(&[1, 9]).unwrap();
        assert_eq!((ok.x, ok.y.as_slice()), (1, &[9u8][..]));
    }

    #[test]
    fn rejects_bad_parameters() {
        assert!(split(b"", 2, 3).is_err());
        assert!(split(b"x", 1, 3).is_err());
        assert!(split(b"x", 4, 3).is_err());
        assert!(combine(&[]).is_err());
        let s = split(b"xy", 2, 3).unwrap();
        // duplicate x
        let dup = Share { x: s[0].x, y: s[1].y.clone() };
        assert!(combine(&[s[0].clone(), dup]).is_err());
    }

    #[test]
    fn tampered_share_returns_ok_but_wrong_secret() {
        // Documented behavior: combine does not authenticate. Flipping one y
        // byte of one share changes exactly that secret byte, silently.
        let secret = b"0123456789abcdef0123456789abcdef";
        let shares = split(secret, 2, 3).unwrap();
        let mut bad = shares[1].clone();
        bad.y[7] ^= 0x40;
        let got = combine(&[shares[0].clone(), bad]).expect("combine cannot detect tampering");
        assert_ne!(&got[..], &secret[..]);
        for (i, (g, s)) in got.iter().zip(secret.iter()).enumerate() {
            if i == 7 {
                assert_ne!(g, s, "tampered position must differ");
            } else {
                assert_eq!(g, s, "untouched position {i} must be unchanged");
            }
        }
    }

    #[test]
    fn shares_from_two_different_splits_do_not_rebuild_the_secret() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let first = split(secret, 2, 2).unwrap();
        let second = split(secret, 2, 2).unwrap();
        // Same secret, independent randomness: mixing them returns Ok with
        // garbage (2^-256 chance of an accidental match).
        let mixed = combine(&[first[0].clone(), second[1].clone()])
            .expect("combine cannot detect mixed splits");
        assert_ne!(&mixed[..], &secret[..]);
    }

    #[test]
    fn split_with_rng_is_deterministic_for_a_fixed_rng_and_still_rebuilds() {
        let secret = b"caller-supplied randomness";
        let a = split_with_rng(secret, 3, 4, &mut StdRng::seed_from_u64(7)).unwrap();
        let b = split_with_rng(secret, 3, 4, &mut StdRng::seed_from_u64(7)).unwrap();
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!((x.x, &x.y), (y.x, &y.y));
        }
        assert_eq!(&combine(&a[1..]).unwrap()[..], &secret[..]);
    }
}
