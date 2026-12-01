//! Triple seal (sealed format v2): encrypt a file for one recipient so that it
//! stays private unless EVERY one of up to three independent protections is
//! broken at the same time.
//!
//! The three parts ("legs") that feed the file key:
//!
//! 1. X25519, elliptic curves. Decades of public attack, but a large quantum
//!    computer would break it.
//! 2. ML-KEM-1024 (NIST FIPS 203), lattices. Believed safe against quantum
//!    computers, but younger, so a new mathematical attack is less unthinkable.
//! 3. An optional 32-byte pre-shared key, carried between machines by hand
//!    (for example on a USB stick). It is not public-key mathematics at all:
//!    if both legs above were broken tomorrow, a file sealed with it still
//!    needs the pre-shared key, and guessing 256 random bits is not possible.
//!
//! This is QFLTL's own construction, not new mathematics: every part is a
//! published, standard primitive, and what is ours is how they are combined
//! and bound together. The combiner follows the pattern NIST SP 800-227 and
//! the X-Wing design recommend: the key is derived from all the shared
//! secrets AND everything public (the whole header, including both
//! ciphertexts, plus the recipient's public key), so no part of a sealed file
//! can be swapped, stripped or replayed onto another file.
//!
//! # Layout
//!
//! ```text
//! MAGIC "QFLSEAL2" (8) | suite id (u16 LE) | flags (1) | recipient fingerprint (32)
//! | sender one-time X25519 public key (32) | ML-KEM-1024 ciphertext (1568)
//! | AES-256-GCM ciphertext and tag
//! ```
//!
//! Flags bit 0 is set when a pre-shared key was mixed in. The whole header is
//! both hashed into the key and authenticated by AES-GCM, so clearing that bit
//! (to pretend no pre-shared key is needed) makes the file fail to open.
//!
//! # What this does not do
//!
//! * No outside cryptographer has reviewed it. It is not FIPS validated.
//! * Everything here still depends on SHA-384 and AES-256 holding.
//! * It does not say who sealed the file: anyone with the public key can seal.
//!   With a pre-shared key, only holders of that key can.
//! * A pre-shared key protects only as long as it stays secret and was made
//!   from good randomness. Copy it by hand, never over the network.
//! * The whole file is held in memory, as in format v1.
//!
//! Format v1 ([`crate::seal`], ML-KEM-768 alone) is unchanged and still opens.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    DecapsulationKey, EncapsulationKey, Key as KemKey, MlKem1024,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QFLSEAL2";
/// Suite 2: X25519 + ML-KEM-1024 (+ optional pre-shared key), HKDF-SHA384, AES-256-GCM.
/// A future suite gets a new number; an unknown number is refused, never guessed at.
pub const SUITE_X25519_MLKEM1024: u16 = 2;
/// Flags bit 0: a pre-shared key was mixed into the file key.
pub const FLAG_PSK: u8 = 1;

pub const X25519_LEN: usize = 32;
pub const MLKEM1024_PUBLIC_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
/// Recipient public key: X25519 public key, then ML-KEM-1024 public key.
pub const PUBLIC_LEN: usize = X25519_LEN + MLKEM1024_PUBLIC_LEN;
/// Recipient private seed: X25519 secret (32), then ML-KEM seed (64).
pub const SEED_LEN: usize = 32 + 64;
pub const PSK_LEN: usize = 32;
pub const HEADER_LEN: usize = 8 + 2 + 1 + 32 + X25519_LEN + MLKEM1024_CT_LEN;
/// Refuse inputs above this size instead of exhausting memory.
pub const MAX_PLAIN: usize = 2 << 30;

/// Fingerprint of a v2 public key (SHA-384, first 32 bytes), for pinning and
/// for people to compare out of band.
pub fn fingerprint(public: &[u8]) -> [u8; 32] {
    let mut h = Sha384::new();
    h.update(b"qfltl seal v2 pubkey fp");
    h.update(public);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize()[..32]);
    out
}

/// A recipient keypair for the triple seal.
pub struct HybridKeypair {
    x_secret: StaticSecret,
    kem: DecapsulationKey<MlKem1024>,
    public: Vec<u8>,
}

impl HybridKeypair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        OsRng.fill_bytes(&mut seed[..]);
        // 96 bytes is always the right length, so this cannot fail.
        Self::from_seed_bytes(&seed[..]).expect("fixed-length seed")
    }

    /// Rebuild the keypair from its 96-byte seed.
    pub fn from_seed_bytes(seed: &[u8]) -> Result<Self, &'static str> {
        if seed.len() != SEED_LEN {
            return Err("v2 seal key seed must be 96 bytes");
        }
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&seed[..32]);
        let x_secret = StaticSecret::from(*x);
        let kem_seed =
            ml_kem::Seed::try_from(&seed[32..]).map_err(|_| "v2 seal key seed must be 96 bytes")?;
        let kem = DecapsulationKey::<MlKem1024>::from_seed(kem_seed);
        let mut public = Vec::with_capacity(PUBLIC_LEN);
        public.extend_from_slice(XPublic::from(&x_secret).as_bytes());
        public.extend_from_slice(&kem.encapsulation_key().to_bytes());
        Ok(Self { x_secret, kem, public })
    }

    /// The 96-byte private seed. The caller must protect and wipe it.
    pub fn seed_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SEED_LEN));
        out.extend_from_slice(&self.x_secret.to_bytes());
        out.extend_from_slice(&self.kem.to_bytes());
        out
    }

    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.public)
    }
}

/// HKDF-SHA384 over every secret and everything public, shared by the triple
/// seal and the blast hybrid handshake ([`crate::blast_hybrid`]).
///
/// salt = SHA-384(`salt_label` || each of `salt_parts`), ikm = each of
/// `ikm_parts` in order, then one expand per `(info, out)` pair. Callers pass
/// fixed-length secrets only, so they cannot run into each other.
pub(crate) fn hkdf384(
    salt_label: &[u8],
    salt_parts: &[&[u8]],
    ikm_parts: &[&[u8]],
    outputs: &mut [(&[u8], &mut [u8])],
) -> Result<(), &'static str> {
    let mut salt = Sha384::new();
    salt.update(salt_label);
    for part in salt_parts {
        salt.update(part);
    }
    let salt = salt.finalize();
    let mut ikm = Zeroizing::new(Vec::with_capacity(ikm_parts.iter().map(|p| p.len()).sum()));
    for part in ikm_parts {
        ikm.extend_from_slice(part);
    }
    let hk = Hkdf::<Sha384>::new(Some(&salt), &ikm[..]);
    for (info, out) in outputs.iter_mut() {
        hk.expand(info, out).map_err(|_| "hkdf expand failed")?;
    }
    Ok(())
}

/// Derive the one-time file key from every secret and everything public.
/// Each secret has a fixed length, so the three cannot run into each other.
/// Without a pre-shared key its 32 bytes are zero, exactly as format v2 was
/// first written (pinned by `derive_key_bytes_are_pinned`).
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
        b"qfltl seal v2 salt",
        &[header, recipient_public],
        &[ss_x25519, ss_mlkem, psk.unwrap_or(&no_psk)],
        &mut [(b"qfltl seal v2 aead key", &mut key[..])],
    )?;
    Ok(key)
}

/// X25519 with a check that the result is not the all-zero value a weak
/// (low-order) peer point produces.
pub(crate) fn x25519(
    secret: &StaticSecret,
    peer: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let ss = secret.diffie_hellman(&XPublic::from(*peer));
    if !ss.was_contributory() {
        return Err("peer X25519 key is a weak point; refusing it");
    }
    Ok(Zeroizing::new(*ss.as_bytes()))
}

/// A fresh one-time X25519 key and its public half.
pub(crate) fn x25519_ephemeral() -> (StaticSecret, [u8; 32]) {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut raw[..]);
    let secret = StaticSecret::from(*raw);
    let public = *XPublic::from(&secret).as_bytes();
    (secret, public)
}

/// ML-KEM-1024 encapsulation to the KEM half of a v2 public key.
pub fn mlkem1024_encapsulate(
    public: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    if public.len() != PUBLIC_LEN {
        return Err("not a hybrid public key (expected 1600 bytes)");
    }
    let kem_key = KemKey::<EncapsulationKey<MlKem1024>>::try_from(&public[X25519_LEN..])
        .map_err(|_| "ML-KEM key has wrong length")?;
    let ek = EncapsulationKey::<MlKem1024>::new(&kem_key).map_err(|_| "ML-KEM key is invalid")?;
    let (ct, ss) = ek.encapsulate();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    Ok((ct.to_vec(), out))
}

/// The X25519 half of a v2 public key.
pub fn x25519_public_of(public: &[u8]) -> Result<[u8; 32], &'static str> {
    if public.len() != PUBLIC_LEN {
        return Err("not a hybrid public key (expected 1600 bytes)");
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&public[..X25519_LEN]);
    Ok(x)
}

impl HybridKeypair {
    /// X25519 between this key's static half and a peer point.
    pub fn x25519_with(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        x25519(&self.x_secret, peer)
    }

    /// ML-KEM-1024 decapsulation with this key's KEM half.
    pub fn mlkem_decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        if ct.len() != MLKEM1024_CT_LEN {
            return Err("ML-KEM-1024 ciphertext has the wrong length");
        }
        let ss = self
            .kem
            .decapsulate_slice(ct)
            .map_err(|_| "ML-KEM decapsulation failed (bad ciphertext length)")?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        Ok(out)
    }
}

/// The file key is used for exactly one message (a fresh one-time X25519 key
/// and a fresh ML-KEM encapsulation go into every seal), so a fixed nonce
/// cannot repeat under a key.
const NONCE: [u8; 12] = [0u8; 12];

/// Encrypt `plain` to the holder of `recipient_public`. Pass `psk` to also
/// require a pre-shared key to open it.
pub fn seal(
    recipient_public: &[u8],
    psk: Option<&[u8; PSK_LEN]>,
    plain: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if plain.len() > MAX_PLAIN {
        return Err("input is larger than the 2 GiB seal limit");
    }
    if recipient_public.len() != PUBLIC_LEN {
        return Err("recipient key is not a v2 seal public key (expected 1600 bytes)");
    }
    let (x_pub, kem_pub) = recipient_public.split_at(X25519_LEN);

    // Leg 1: X25519 with a one-time sender key.
    let mut eph = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut eph[..]);
    let eph_secret = StaticSecret::from(*eph);
    let eph_public = XPublic::from(&eph_secret);
    let mut x_pub_arr = [0u8; 32];
    x_pub_arr.copy_from_slice(x_pub);
    let ss_x = eph_secret.diffie_hellman(&XPublic::from(x_pub_arr));
    if !ss_x.was_contributory() {
        return Err("recipient X25519 key is a weak point; refusing to seal to it");
    }

    // Leg 2: ML-KEM-1024.
    let kem_key = KemKey::<EncapsulationKey<MlKem1024>>::try_from(kem_pub)
        .map_err(|_| "recipient ML-KEM key has wrong length")?;
    let ek = EncapsulationKey::<MlKem1024>::new(&kem_key)
        .map_err(|_| "recipient ML-KEM key is invalid")?;
    let (ct, ss_kem) = ek.encapsulate();
    if ct.len() != MLKEM1024_CT_LEN {
        return Err("unexpected ML-KEM ciphertext length");
    }
    let mut ss_kem_arr = Zeroizing::new([0u8; 32]);
    ss_kem_arr.copy_from_slice(&ss_kem);

    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&SUITE_X25519_MLKEM1024.to_le_bytes());
    out.push(if psk.is_some() { FLAG_PSK } else { 0 });
    out.extend_from_slice(&fingerprint(recipient_public));
    out.extend_from_slice(eph_public.as_bytes());
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), HEADER_LEN);

    let key = derive_key(&out, recipient_public, ss_x.as_bytes(), &ss_kem_arr, psk)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    let body = cipher
        .encrypt(Nonce::from_slice(&NONCE), Payload { msg: plain, aad: &out })
        .map_err(|_| "encryption failed")?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// True when `sealed` starts with the v2 magic, so a caller can pick the
/// right opener without guessing.
pub fn is_v2(sealed: &[u8]) -> bool {
    sealed.len() >= 8 && &sealed[..8] == MAGIC
}

/// Decrypt a v2 sealed file. Any change to the header or body fails. A file
/// sealed with a pre-shared key needs that key; a file sealed without one is
/// refused when a key is supplied, so a recipient who expects the extra
/// protection can never be handed a file that lacks it.
pub fn open(
    keypair: &HybridKeypair,
    psk: Option<&[u8; PSK_LEN]>,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if !is_v2(sealed) {
        return Err("not a QFLTL v2 sealed file");
    }
    if sealed.len() < HEADER_LEN + 16 {
        return Err("v2 sealed file is truncated");
    }
    let (header, body) = sealed.split_at(HEADER_LEN);
    let suite = u16::from_le_bytes([header[8], header[9]]);
    if suite != SUITE_X25519_MLKEM1024 {
        return Err("sealed with a suite id this build does not know; update qfltl-seal");
    }
    let flags = header[10];
    if flags & !FLAG_PSK != 0 {
        return Err("sealed file has flag bits this build does not know; update qfltl-seal");
    }
    if header[11..43] != keypair.fingerprint() {
        return Err("sealed for a different key");
    }
    match (flags & FLAG_PSK != 0, psk.is_some()) {
        (true, false) => {
            return Err("this file was sealed with a pre-shared key; supply it with --psk")
        }
        (false, true) => {
            return Err("a pre-shared key was supplied but this file was sealed without one; refusing it")
        }
        _ => {}
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&header[43..75]);
    let ss_x = keypair.x_secret.diffie_hellman(&XPublic::from(eph));
    if !ss_x.was_contributory() {
        return Err("sealed file carries a weak X25519 point; refusing it");
    }
    let ss_kem = keypair
        .kem
        .decapsulate_slice(&header[75..])
        .map_err(|_| "ML-KEM decapsulation failed (bad ciphertext length)")?;
    let mut ss_kem_arr = Zeroizing::new([0u8; 32]);
    ss_kem_arr.copy_from_slice(&ss_kem);

    let key = derive_key(header, keypair.public_bytes(), ss_x.as_bytes(), &ss_kem_arr, psk)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    cipher
        .decrypt(Nonce::from_slice(&NONCE), Payload { msg: body, aad: header })
        .map(Zeroizing::new)
        .map_err(|_| "decryption failed (the file was changed, or the pre-shared key is wrong)")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the exact bytes derive_key produced before it was moved onto the
    /// shared [`hkdf384`] helper, so existing sealed files keep opening.
    #[test]
    fn derive_key_bytes_are_pinned() {
        let header = [0x11u8; HEADER_LEN];
        let public = [0x22u8; PUBLIC_LEN];
        let (sx, sk, p) = ([0x33u8; 32], [0x44u8; 32], [0x55u8; 32]);
        let hex = |k: &[u8]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let without = derive_key(&header, &public, &sx, &sk, None).unwrap();
        let with = derive_key(&header, &public, &sx, &sk, Some(&p)).unwrap();
        assert_eq!(hex(&without[..]), "14d4ec0ca4f856a70868ad4b702793ce77bfb06970558eb8646a15b153ebfdbf");
        assert_eq!(hex(&with[..]), "2c2db2996a36334334f5573b7213125044351e6239ab08450ad2acbbc92496d5");
    }

    const PSK: [u8; 32] = [0x5a; 32];

    #[test]
    fn round_trip_with_and_without_psk() {
        let kp = HybridKeypair::generate();
        let a = seal(kp.public_bytes(), None, b"render").unwrap();
        assert_eq!(&open(&kp, None, &a).unwrap()[..], b"render");
        let b = seal(kp.public_bytes(), Some(&PSK), b"render").unwrap();
        assert_eq!(&open(&kp, Some(&PSK), &b).unwrap()[..], b"render");
        assert_eq!(a.len(), HEADER_LEN + 6 + 16);
        // Empty input is fine too.
        let e = seal(kp.public_bytes(), None, b"").unwrap();
        assert!(open(&kp, None, &e).unwrap().is_empty());
    }

    #[test]
    fn psk_rules_are_enforced_both_ways() {
        let kp = HybridKeypair::generate();
        let with = seal(kp.public_bytes(), Some(&PSK), b"x").unwrap();
        let without = seal(kp.public_bytes(), None, b"x").unwrap();
        assert!(open(&kp, None, &with).unwrap_err().contains("--psk"));
        assert!(open(&kp, Some(&[0x11; 32]), &with).is_err());
        assert!(open(&kp, Some(&PSK), &without).unwrap_err().contains("without one"));
        // Clearing the flag to dodge the pre-shared key does not open the file.
        let mut stripped = with.clone();
        stripped[10] = 0;
        assert!(open(&kp, None, &stripped).is_err());
        // Setting the flag on a file sealed without one does not open either.
        let mut added = without.clone();
        added[10] = FLAG_PSK;
        assert!(open(&kp, Some(&PSK), &added).is_err());
    }

    #[test]
    fn every_part_of_the_file_is_bound() {
        let kp = HybridKeypair::generate();
        let good = seal(kp.public_bytes(), Some(&PSK), b"frame data").unwrap();
        // One byte in each header field, a sweep across the ML-KEM ciphertext, and the body.
        let mut spots = vec![0, 8, 9, 10, 11, 42, 43, 74, 75, HEADER_LEN - 1, HEADER_LEN, good.len() - 1];
        spots.extend((75..HEADER_LEN).step_by(97));
        for i in spots {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open(&kp, Some(&PSK), &bad).is_err(), "flipping byte {i} must fail");
        }
        assert!(open(&kp, Some(&PSK), &good[..good.len() - 1]).is_err());
        assert!(open(&kp, Some(&PSK), &good[..HEADER_LEN]).is_err());
        assert!(open(&kp, Some(&PSK), b"QFLSEAL2").is_err());
        assert!(open(&kp, Some(&PSK), b"nope").is_err());
    }

    #[test]
    fn wrong_recipient_and_unknown_suite_are_named() {
        let kp = HybridKeypair::generate();
        let other = HybridKeypair::generate();
        let mut s = seal(kp.public_bytes(), None, b"x").unwrap();
        assert_eq!(open(&other, None, &s).err(), Some("sealed for a different key"));
        s[8] = 9;
        assert!(open(&kp, None, &s).unwrap_err().contains("suite id"));
        assert!(seal(&[0u8; 1184], None, b"x").unwrap_err().contains("1600 bytes"));
    }

    #[test]
    fn the_key_depends_on_each_leg_on_its_own() {
        // Change exactly one input at a time: every one must change the key.
        // This is what "never alone" means here: knowing two legs is not enough.
        let (h, p) = ([1u8; HEADER_LEN], [2u8; PUBLIC_LEN]);
        let base = derive_key(&h, &p, &[3; 32], &[4; 32], Some(&[5; 32])).unwrap();
        let others = [
            derive_key(&h, &p, &[9; 32], &[4; 32], Some(&[5; 32])).unwrap(),
            derive_key(&h, &p, &[3; 32], &[9; 32], Some(&[5; 32])).unwrap(),
            derive_key(&h, &p, &[3; 32], &[4; 32], Some(&[9; 32])).unwrap(),
            derive_key(&h, &p, &[3; 32], &[4; 32], None).unwrap(),
            derive_key(&[7u8; HEADER_LEN], &p, &[3; 32], &[4; 32], Some(&[5; 32])).unwrap(),
            derive_key(&h, &[7u8; PUBLIC_LEN], &[3; 32], &[4; 32], Some(&[5; 32])).unwrap(),
        ];
        for (i, k) in others.iter().enumerate() {
            assert_ne!(&k[..], &base[..], "input {i} did not change the key");
        }
    }

    #[test]
    fn weak_x25519_points_are_refused() {
        let kp = HybridKeypair::generate();
        // An all-zero X25519 public key forces an all-zero shared secret.
        let mut weak = kp.public_bytes().to_vec();
        weak[..32].fill(0);
        assert!(seal(&weak, None, b"x").unwrap_err().contains("weak point"));
        let mut s = seal(kp.public_bytes(), None, b"x").unwrap();
        s[43..75].fill(0);
        assert!(open(&kp, None, &s).unwrap_err().contains("weak X25519"));
    }

    #[test]
    fn seed_rebuilds_the_same_key_and_two_seals_differ() {
        let kp = HybridKeypair::generate();
        let again = HybridKeypair::from_seed_bytes(&kp.seed_bytes()).unwrap();
        assert_eq!(kp.public_bytes(), again.public_bytes());
        assert_eq!(kp.public_bytes().len(), PUBLIC_LEN);
        assert!(HybridKeypair::from_seed_bytes(&[0u8; 64]).is_err());
        let s = seal(kp.public_bytes(), None, b"same").unwrap();
        assert_eq!(&open(&again, None, &s).unwrap()[..], b"same");
        assert_ne!(s, seal(kp.public_bytes(), None, b"same").unwrap());
    }

    #[test]
    fn v1_and_v2_files_do_not_cross() {
        let old = crate::KemKeypair::generate();
        let v1 = crate::seal::seal(&old.public_bytes(), b"old").unwrap();
        assert!(!is_v2(&v1));
        assert_eq!(&crate::seal::open(&old, &v1).unwrap()[..], b"old");
        let kp = HybridKeypair::generate();
        assert!(open(&kp, None, &v1).is_err());
        let v2 = seal(kp.public_bytes(), None, b"new").unwrap();
        assert!(crate::seal::open(&old, &v2).is_err());
    }
}
