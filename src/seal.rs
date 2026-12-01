//! Seal a file for one recipient (ML-KEM-768 + AES-256-GCM), so anything that
//! leaves the machine travels encrypted to a key that never left it.
//!
//! Sealed layout: `MAGIC (8) | recipient fingerprint (32) | KEM ciphertext length (u16 LE)
//! | KEM ciphertext | nonce (12) | AES-GCM ciphertext`. The key is derived with
//! [`QuantumSession::from_handshake`] over a transcript of the header, so the header
//! cannot be swapped onto another file without breaking authentication.
//! The whole file is held in memory: fine for clips and renders, not for multi-GB archives.

use crate::{encapsulate, fingerprint, EncryptedPayload, KemKeypair, QuantumSession};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QFLSEAL1";
/// Refuse inputs above this size instead of exhausting memory.
pub const MAX_PLAIN: usize = 2 << 30;

fn transcript(fp: &[u8; 32], ct: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(8 + 32 + ct.len());
    t.extend_from_slice(MAGIC);
    t.extend_from_slice(fp);
    t.extend_from_slice(ct);
    t
}

/// Encrypt `plain` to the holder of `recipient_public`.
pub fn seal(recipient_public: &[u8], plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    if plain.len() > MAX_PLAIN {
        return Err("input is larger than the 2 GiB seal limit");
    }
    let fp = fingerprint(recipient_public);
    let (ct, shared) = encapsulate(recipient_public)?;
    let ct_len = u16::try_from(ct.len()).map_err(|_| "KEM ciphertext too long")?;
    let session = QuantumSession::from_handshake(&shared[..], &[], &transcript(&fp, &ct))?;
    let body = session.encrypt_payload(plain)?.to_bytes();
    let mut out = Vec::with_capacity(8 + 32 + 2 + ct.len() + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&fp);
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypt a sealed file with the recipient keypair. Any change to header or body fails.
pub fn open(keypair: &KemKeypair, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if sealed.len() < 8 + 32 + 2 || &sealed[..8] != MAGIC {
        return Err("not a QFLTL sealed file");
    }
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&sealed[8..40]);
    if fp != keypair.fingerprint() {
        return Err("sealed for a different key");
    }
    let ct_len = u16::from_le_bytes([sealed[40], sealed[41]]) as usize;
    let rest = &sealed[42..];
    if rest.len() < ct_len + 12 {
        return Err("sealed file is truncated");
    }
    let (ct, body) = rest.split_at(ct_len);
    let shared = keypair.decapsulate(ct)?;
    let session = QuantumSession::from_handshake(&shared[..], &[], &transcript(&fp, ct))?;
    let payload = EncryptedPayload::from_bytes(body).ok_or("sealed file is truncated")?;
    Ok(Zeroizing::new(session.decrypt_payload(&payload)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let kp = KemKeypair::generate();
        let s = seal(&kp.public_bytes(), b"self.define render").unwrap();
        assert_eq!(&open(&kp, &s).unwrap()[..], b"self.define render");
    }

    #[test]
    fn wrong_key_and_tampering_fail() {
        let kp = KemKeypair::generate();
        let other = KemKeypair::generate();
        let mut s = seal(&kp.public_bytes(), b"frame data").unwrap();
        assert_eq!(open(&other, &s).err(), Some("sealed for a different key"));
        let last = s.len() - 1;
        s[last] ^= 1;
        assert!(open(&kp, &s).is_err());
        let mut h = seal(&kp.public_bytes(), b"frame data").unwrap();
        h[50] ^= 1; // inside the KEM ciphertext
        assert!(open(&kp, &h).is_err());
    }

    #[test]
    fn rejects_garbage() {
        let kp = KemKeypair::generate();
        assert!(open(&kp, b"nope").is_err());
        assert!(open(&kp, b"QFLSEAL1").is_err());
    }
}
