//! Recovery of the receiver identity seed from a Shamir split.
//!
//! [`crate::blast::load_or_create_identity`] keeps the seed wrapped to one user
//! on one machine (DPAPI). That protects it at rest, but if the machine is
//! lost, every sender that pinned the fingerprint must re-pin. This module
//! splits the 64-byte seed `k`-of-`n` with [`qfltl_it::shamir`] so that no
//! single custodian holds a usable key and any `k` of them can rebuild it.
//!
//! Each share file records the fingerprint of the identity it belongs to and
//! `k` and `n`, none of which is secret. Restoring rebuilds the keypair and
//! checks its fingerprint against the recorded one (and a pinned one if given),
//! so a wrong, damaged or mixed set is an error, never a different identity.
//!
//! Limits: secrecy below `k` shares needs no hardness assumption, but the
//! restored seed still feeds ML-KEM-768, so this protects custody, not the
//! transport against a break of lattice assumptions.

use crate::KemKeypair;
use qfltl_it::shamir::{self, Share};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"QFLSHAR1";
const HEADER: usize = 8 + 2 + 32;

/// Split the identity seed into `n` share files, any `k` of which rebuild it.
/// Returns the serialized files; the caller writes each to a separate custodian.
pub fn split_identity(kp: &KemKeypair, k: u8, n: u8) -> Result<Vec<Vec<u8>>, &'static str> {
    let seed = Zeroizing::new(kp.seed_bytes());
    let fp = kp.fingerprint();
    let shares = shamir::split_checked(&seed, k, n)?;
    Ok(shares
        .iter()
        .map(|s| {
            let mut f = Vec::with_capacity(HEADER + 1 + s.y.len());
            f.extend_from_slice(MAGIC);
            f.push(k);
            f.push(n);
            f.extend_from_slice(&fp);
            f.extend_from_slice(&s.to_bytes());
            f
        })
        .collect())
}

/// Rebuild the identity from share files. If `pinned` is given, the rebuilt
/// fingerprint must equal it as well as the one recorded in the files.
pub fn restore_identity(
    files: &[Vec<u8>],
    pinned: Option<&[u8; 32]>,
) -> Result<KemKeypair, &'static str> {
    if files.is_empty() {
        return Err("no share files given");
    }
    let mut shares = Vec::with_capacity(files.len());
    let mut recorded: Option<([u8; 32], u8, u8)> = None;
    for f in files {
        if f.len() < HEADER + 2 || &f[..8] != MAGIC {
            return Err("not a QFLTL seed share file");
        }
        let (k, n) = (f[8], f[9]);
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&f[10..42]);
        match recorded {
            None => recorded = Some((fp, k, n)),
            Some(r) if r != (fp, k, n) => return Err("share files belong to different splits"),
            _ => {}
        }
        shares.push(Share::from_bytes(&f[HEADER..])?);
    }
    let (fp, k, _n) = recorded.ok_or("no share files given")?;
    if shares.len() < k as usize {
        return Err("not enough share files for the recorded threshold");
    }
    let seed = shamir::combine_checked(&shares)?;
    let kp = KemKeypair::from_seed_bytes(&seed)?;
    if kp.fingerprint() != fp {
        return Err("rebuilt identity does not match the recorded fingerprint");
    }
    if let Some(p) = pinned {
        if &kp.fingerprint() != p {
            return Err("rebuilt identity does not match the pinned fingerprint");
        }
    }
    Ok(kp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp() -> KemKeypair {
        KemKeypair::from_seed_bytes(&[42u8; 64]).unwrap()
    }

    #[test]
    fn any_two_of_three_rebuild_the_same_identity() {
        let k = kp();
        let files = split_identity(&k, 2, 3).unwrap();
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let r = restore_identity(&[files[a].clone(), files[b].clone()], Some(&k.fingerprint())).unwrap();
            assert_eq!(r.fingerprint(), k.fingerprint());
            assert_eq!(r.seed_bytes(), k.seed_bytes());
        }
    }

    #[test]
    fn one_share_is_not_enough() {
        let files = split_identity(&kp(), 2, 3).unwrap();
        assert!(restore_identity(&files[..1], None).is_err());
    }

    #[test]
    fn a_damaged_share_is_an_error_not_another_identity() {
        let files = split_identity(&kp(), 2, 3).unwrap();
        let mut bad = files[0].clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(restore_identity(&[bad, files[1].clone()], None).is_err());
    }

    #[test]
    fn a_wrong_pinned_fingerprint_is_refused() {
        let files = split_identity(&kp(), 2, 3).unwrap();
        assert!(restore_identity(&files[..2], Some(&[0u8; 32])).is_err());
    }

    #[test]
    fn files_from_two_identities_are_refused() {
        let a = split_identity(&kp(), 2, 3).unwrap();
        let other = KemKeypair::from_seed_bytes(&[43u8; 64]).unwrap();
        let b = split_identity(&other, 2, 3).unwrap();
        assert!(restore_identity(&[a[0].clone(), b[1].clone()], None).is_err());
    }

    #[test]
    fn junk_is_refused() {
        assert!(restore_identity(&[vec![1, 2, 3]], None).is_err());
    }
}
