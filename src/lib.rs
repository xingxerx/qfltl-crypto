//! Post-quantum session crypto for QFLTL.
//!
//! Key encapsulation is ML-KEM-768 (NIST FIPS 203) via the maintained
//! RustCrypto `ml-kem` crate. The ML-KEM-768 shared secret is run through
//! HKDF-SHA256 (domain-separated) to derive the AES-256-GCM key rather than
//! being used raw, and the symmetric layer is AES-256-GCM.
//!
//! Nonces: [`SecureChannel`] and [`DatagramChannel`] use a counter, so a nonce
//! can never repeat under a key. The older [`QuantumSession`] uses a random
//! 96-bit nonce per message and therefore stops encrypting after
//! [`MAX_RANDOM_NONCE_MESSAGES`] messages under one key (the NIST SP 800-38D
//! limit for random nonces). Use it for one-shot keys (a sealed file) and use
//! the channels for anything long-lived.
//!
//! This replaced the unmaintained `pqc_kyber` crate (KyberSlash timing flaw,
//! RUSTSEC-2023-0079) for the session path. The wire format of
//! `EncryptedPayload` ([12-byte nonce][ciphertext]) is unchanged.
//!
//! This ML-KEM-768-only path is the older one (seal v1, blast v1, ductei-sync
//! v3). New links and files use the hybrid X25519 + ML-KEM-1024 modules:
//! [`seal2`], [`blast_hybrid`] and [`SecureChannel::from_hybrid`].

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    DecapsulationKey, EncapsulationKey, Key as KemKey, MlKem768,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
pub mod blast;
pub mod blast_hybrid;
pub mod keystore;
pub mod seedbackup;
pub mod seal;
pub mod seal2;
pub mod seal3;

use zeroize::{Zeroize, Zeroizing};

/// HKDF info label: binds derived keys to this protocol + version so the same
/// shared secret can never be reused as a key in another context.
const HKDF_INFO: &[u8] = b"qfltl ductei-sync aead v1";

/// Derive a 32-byte AES-256 key from a raw KEM shared secret via HKDF-SHA256.
fn derive_key(shared_secret: &[u8]) -> Result<[u8; 32], &'static str> {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key)
        .map_err(|_| "hkdf expand failed")?;
    Ok(key)
}

/// Encrypted payload with nonce prepended for transmission.
pub struct EncryptedPayload {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedPayload {
    /// Serialize to bytes: [12-byte nonce][ciphertext...]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Deserialize from bytes.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 12 {
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&data[..12]);
        Some(Self {
            nonce,
            ciphertext: data[12..].to_vec(),
        })
    }
}

/// A long-lived ML-KEM-768 keypair for a node. The decapsulation (private)
/// side is persisted as a 64-byte seed; the encapsulation (public) side is
/// published and pinned by peers.
pub struct KemKeypair {
    dk: DecapsulationKey<MlKem768>,
    ek: EncapsulationKey<MlKem768>,
}

impl KemKeypair {
    /// Generate a fresh keypair using the crate's internal OS RNG.
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        Self { dk, ek }
    }

    /// Rebuild a keypair from a persisted 64-byte seed.
    pub fn from_seed_bytes(seed_bytes: &[u8]) -> Result<Self, &'static str> {
        let seed = ml_kem::Seed::try_from(seed_bytes).map_err(|_| "seed must be 64 bytes")?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek = dk.encapsulation_key().clone();
        Ok(Self { dk, ek })
    }

    /// The 64-byte private seed, for secure at-rest storage. Caller must
    /// protect and zeroize this.
    pub fn seed_bytes(&self) -> Vec<u8> {
        self.dk.to_bytes().to_vec()
    }

    /// The public encapsulation key bytes, to publish and let peers pin.
    pub fn public_bytes(&self) -> Vec<u8> {
        self.ek.to_bytes().to_vec()
    }

    /// Receiver side of the handshake: turn an incoming ciphertext into a
    /// session by decapsulating the shared secret.
    pub fn accept(&self, ciphertext: &[u8]) -> Result<QuantumSession, &'static str> {
        let shared = self
            .dk
            .decapsulate_slice(ciphertext)
            .map_err(|_| "decapsulation failed (bad ciphertext length)")?;
        QuantumSession::from_shared_secret(&shared)
    }

    /// Raw decapsulation for multi-secret handshakes (see
    /// [`QuantumSession::from_handshake`]). A ciphertext made for a different
    /// key does not error (ML-KEM implicit rejection); it yields an unrelated
    /// secret, so a session built from it simply fails to decrypt anything.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let shared = self
            .dk
            .decapsulate_slice(ciphertext)
            .map_err(|_| "decapsulation failed (bad ciphertext length)")?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&shared);
        Ok(out)
    }

    /// SHA-256 fingerprint of this keypair's public key.
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.public_bytes())
    }
}

/// Length in bytes of an ML-KEM-768 public (encapsulation) key.
pub const PUBLIC_KEY_LEN: usize = 1184;

/// SHA-256 fingerprint of a public key, for pin lookup and for humans to
/// compare out of band (like an SSH host key fingerprint).
pub fn fingerprint(public: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"qfltl pubkey fp v1");
    h.update(public);
    h.finalize().into()
}

/// Raw encapsulation to a peer's public key, for multi-secret handshakes.
/// Returns the ciphertext to send and the shared secret to keep.
pub fn encapsulate(peer_public: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    let key = KemKey::<EncapsulationKey<MlKem768>>::try_from(peer_public)
        .map_err(|_| "peer public key has wrong length")?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| "peer public key is invalid")?;
    let (ct, shared) = ek.encapsulate();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&shared);
    Ok((ct.to_vec(), out))
}

/// Most messages one [`QuantumSession`] key may encrypt. With random 96-bit
/// nonces, NIST SP 800-38D allows at most 2^32 encryptions per key before the
/// chance of two messages sharing a nonce stops being negligible, and a shared
/// nonce under AES-GCM exposes both messages and the authentication key.
pub const MAX_RANDOM_NONCE_MESSAGES: u64 = 1 << 32;

/// An established symmetric session: a derived AES-256-GCM key over one
/// KEM handshake. One handshake per connection; the key is wiped on drop.
///
/// Nonces are random, so the session counts what it encrypts and refuses to go
/// past [`MAX_RANDOM_NONCE_MESSAGES`]. For a long-lived link use
/// [`SecureChannel`] (counter nonces, one key per direction) instead.
pub struct QuantumSession {
    aes_key: [u8; 32],
    encrypted: AtomicU64,
}

impl Drop for QuantumSession {
    fn drop(&mut self) {
        self.aes_key.zeroize();
    }
}

impl QuantumSession {
    /// Sender side of the handshake: encapsulate a secret to the peer's pinned
    /// public key. Returns the ciphertext to send and the local session.
    pub fn initiate(peer_public: &[u8]) -> Result<(Vec<u8>, Self), &'static str> {
        let key = KemKey::<EncapsulationKey<MlKem768>>::try_from(peer_public)
            .map_err(|_| "peer public key has wrong length")?;
        let ek = EncapsulationKey::<MlKem768>::new(&key)
            .map_err(|_| "peer public key is invalid")?;
        let (ct, shared) = ek.encapsulate();
        let session = Self::from_shared_secret(&shared)?;
        Ok((ct.to_vec(), session))
    }

    /// Build a session from an already-agreed raw KEM shared secret.
    pub fn from_shared_secret(shared_secret: &[u8]) -> Result<Self, &'static str> {
        let aes_key = derive_key(shared_secret)?;
        Ok(Self { aes_key, encrypted: AtomicU64::new(0) })
    }

    /// Mutually authenticated session: combine the secret the client
    /// encapsulated to the server's key with the one the server encapsulated
    /// to the client's key. Only a party holding BOTH private keys' worth of
    /// secrets (i.e. the real client talking to the real server) derives the
    /// right key. `transcript` (fingerprints + both ciphertexts) is hashed
    /// into the HKDF salt so a handshake can't be spliced from parts of
    /// another one.
    pub fn from_handshake(
        client_to_server: &[u8],
        server_to_client: &[u8],
        transcript: &[u8],
    ) -> Result<Self, &'static str> {
        let mut salt = Sha256::new();
        salt.update(b"qfltl ductei-sync handshake v2");
        salt.update(transcript);
        let salt: [u8; 32] = salt.finalize().into();

        let mut ikm = Zeroizing::new(Vec::with_capacity(
            client_to_server.len() + server_to_client.len(),
        ));
        ikm.extend_from_slice(client_to_server);
        ikm.extend_from_slice(server_to_client);

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut aes_key = [0u8; 32];
        hk.expand(b"qfltl ductei-sync aead v2", &mut aes_key)
            .map_err(|_| "hkdf expand failed")?;
        Ok(Self { aes_key, encrypted: AtomicU64::new(0) })
    }

    /// Encrypt a payload with a fresh random nonce. Returns an error instead of
    /// panicking so a malformed input cannot take down a serve loop.
    pub fn encrypt_payload(&self, data: &[u8]) -> Result<EncryptedPayload, &'static str> {
        // Claim a slot first, and never hand it back: a failed encryption still
        // counts, so the total can only be over-counted, never under-counted.
        // A plain compare-exchange loop: same behavior as `fetch_update`, which
        // Rust 1.100 deprecated (renamed `try_update`), and it builds on older
        // toolchains too.
        let mut current = self.encrypted.load(Ordering::SeqCst);
        loop {
            if current >= MAX_RANDOM_NONCE_MESSAGES {
                return Err("random-nonce limit reached for this key (2^32 messages); start a new session");
            }
            match self.encrypted.compare_exchange_weak(current, current + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let key = Key::<Aes256Gcm>::from_slice(&self.aes_key);
        let cipher = Aes256Gcm::new(key);

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, data)
            .map_err(|_| "encryption failed")?;
        Ok(EncryptedPayload {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Decrypt a payload. Authentication failure (tampering, wrong key) returns
    /// an error.
    pub fn decrypt_payload(&self, encrypted: &EncryptedPayload) -> Result<Vec<u8>, &'static str> {
        let key = Key::<Aes256Gcm>::from_slice(&self.aes_key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&encrypted.nonce);
        cipher
            .decrypt(nonce, encrypted.ciphertext.as_slice())
            .map_err(|_| "decryption failed (authentication)")
    }
}

/// Which end of a connection a [`SecureChannel`] is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Client,
    Server,
}

/// Record protection for one connection: a separate AES-256-GCM key per
/// direction and a strictly increasing sequence number as the nonce.
///
/// Compared with [`QuantumSession`] (one key, random nonces) this closes
/// reflection (a record sent one way never opens the other way), replay,
/// reordering and dropped-record detection (the receiver only accepts the
/// next expected sequence number), and removes the random-nonce collision
/// bound. Nothing about the sequence goes on the wire: both ends count.
/// A clean truncation at a record boundary is still the caller's job to
/// detect (ductei-sync does it with per-envelope acks).
pub struct SecureChannel {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_seq: u64,
    recv_seq: u64,
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

impl SecureChannel {
    /// Channel from every shared secret the handshake agreed, in protocol
    /// order (ductei-sync v3: static client-to-server, static
    /// server-to-client, then the ephemeral one that gives forward secrecy).
    /// `transcript` (fingerprints, ciphertexts, the ephemeral public key) is
    /// hashed into the HKDF salt so a handshake can't be spliced from parts
    /// of another. Both ends must pass the same secrets and transcript;
    /// `role` picks which derived key sends and which receives.
    pub fn from_handshake(
        role: Role,
        secrets: &[&[u8]],
        transcript: &[u8],
    ) -> Result<Self, &'static str> {
        if secrets.is_empty() {
            return Err("no handshake secrets");
        }
        let mut salt = Sha256::new();
        salt.update(b"qfltl ductei-sync handshake v3");
        salt.update(transcript);
        let salt: [u8; 32] = salt.finalize().into();

        let mut ikm = Zeroizing::new(Vec::with_capacity(secrets.iter().map(|s| s.len()).sum()));
        for s in secrets {
            ikm.extend_from_slice(s);
        }

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut c2s = Zeroizing::new([0u8; 32]);
        let mut s2c = Zeroizing::new([0u8; 32]);
        hk.expand(b"qfltl ductei-sync aead c2s v3", &mut *c2s)
            .map_err(|_| "hkdf expand failed")?;
        hk.expand(b"qfltl ductei-sync aead s2c v3", &mut *s2c)
            .map_err(|_| "hkdf expand failed")?;
        let (send_key, recv_key) = match role {
            Role::Client => (c2s, s2c),
            Role::Server => (s2c, c2s),
        };
        Ok(Self {
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
        })
    }

    /// Channel for a hybrid (X25519 + ML-KEM-1024) handshake such as
    /// ductei-sync v4: every secret, in protocol order, then the link
    /// pre-shared key if there is one, through HKDF-SHA384 (the triple seal's
    /// combiner, [`seal2`]) with a salt over `label`, a pre-shared-key flag and
    /// every `transcript` part. Both ends must pass the same values.
    pub fn from_hybrid(
        role: Role,
        label: &[u8],
        transcript: &[&[u8]],
        secrets: &[&[u8; 32]],
        psk: Option<&[u8; 32]>,
    ) -> Result<Self, &'static str> {
        if secrets.is_empty() {
            return Err("no handshake secrets");
        }
        let flag = [u8::from(psk.is_some())];
        let mut salt_parts: Vec<&[u8]> = vec![&flag];
        salt_parts.extend_from_slice(transcript);
        let mut ikm: Vec<&[u8]> = secrets.iter().map(|s| &s[..]).collect();
        if let Some(p) = psk {
            ikm.push(&p[..]);
        }
        let mut c2s = Zeroizing::new([0u8; 32]);
        let mut s2c = Zeroizing::new([0u8; 32]);
        seal2::hkdf384(
            label,
            &salt_parts,
            &ikm,
            &mut [(b"qfltl hybrid stream c2s", &mut c2s[..]), (b"qfltl hybrid stream s2c", &mut s2c[..])],
        )?;
        let (send_key, recv_key) = match role {
            Role::Client => (c2s, s2c),
            Role::Server => (s2c, c2s),
        };
        Ok(Self { send_key, recv_key, send_seq: 0, recv_seq: 0 })
    }

    /// Encrypt one record. Output is ciphertext plus 16-byte tag.
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.send_seq == u64::MAX {
            return Err("send sequence exhausted; reconnect");
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.send_key));
        let nonce_bytes = seq_nonce(self.send_seq);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), data)
            .map_err(|_| "encryption failed")?;
        self.send_seq += 1;
        Ok(ct)
    }

    /// Decrypt the next record. Fails (and does not advance) on tampering,
    /// replay, reordering, a dropped record, or a record from the wrong
    /// direction.
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, &'static str> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.recv_key));
        let nonce_bytes = seq_nonce(self.recv_seq);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), record)
            .map_err(|_| "decryption failed (authentication, order or direction)")?;
        self.recv_seq += 1;
        Ok(pt)
    }
}


/// Per-datagram AEAD for lossy transports (UDP), where records can be lost
/// or reordered and a strict in-order [`SecureChannel`] cannot be used.
///
/// One key per direction. The 64-bit counter is the nonce and is sent in the
/// clear in front of the ciphertext; the caller owns the counter and MUST NOT
/// seal two different plaintexts under the same counter with the same
/// channel (re-sending the identical plaintext is harmless). The counter is
/// authenticated by the AEAD (it is the nonce), and `aad` binds the message
/// type so a data datagram can never be replayed as a control datagram. The
/// receiver is responsible for de-duplicating counters (replay).
pub struct DatagramChannel {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
}

impl DatagramChannel {
    /// Derive both directional keys from one KEM shared secret. `transcript`
    /// (receiver fingerprint + handshake ciphertext) is hashed into the salt.
    pub fn from_secret(role: Role, secret: &[u8], transcript: &[u8]) -> Result<Self, &'static str> {
        if secret.is_empty() {
            return Err("empty secret");
        }
        let mut salt = Sha256::new();
        salt.update(b"qfltl datagram v1");
        salt.update(transcript);
        let salt: [u8; 32] = salt.finalize().into();
        let hk = Hkdf::<Sha256>::new(Some(&salt), secret);
        let mut c2s = Zeroizing::new([0u8; 32]);
        let mut s2c = Zeroizing::new([0u8; 32]);
        hk.expand(b"qfltl datagram c2s v1", &mut *c2s)
            .map_err(|_| "hkdf expand failed")?;
        hk.expand(b"qfltl datagram s2c v1", &mut *s2c)
            .map_err(|_| "hkdf expand failed")?;
        let (send_key, recv_key) = match role {
            Role::Client => (c2s, s2c),
            Role::Server => (s2c, c2s),
        };
        Ok(Self { send_key, recv_key })
    }

    /// Channel from two directional keys a handshake already derived
    /// (client-to-server, server-to-client). Used by the blast hybrid
    /// handshake, which derives them with HKDF-SHA384.
    pub(crate) fn from_keys(role: Role, c2s: Zeroizing<[u8; 32]>, s2c: Zeroizing<[u8; 32]>) -> Self {
        let (send_key, recv_key) = match role {
            Role::Client => (c2s, s2c),
            Role::Server => (s2c, c2s),
        };
        Self { send_key, recv_key }
    }

    /// Seal one datagram: `[8-byte BE counter][ciphertext + 16-byte tag]`.
    pub fn seal(&self, counter: u64, aad: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        use aes_gcm::aead::Payload;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.send_key));
        let nonce_bytes = seq_nonce(counter);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: data, aad })
            .map_err(|_| "encryption failed")?;
        let mut out = Vec::with_capacity(8 + ct.len());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open one datagram, returning its counter and plaintext. Any
    /// authentication failure (tamper, wrong key, wrong direction, wrong
    /// `aad`) is an error.
    pub fn open(&self, datagram: &[u8], aad: &[u8]) -> Result<(u64, Vec<u8>), &'static str> {
        use aes_gcm::aead::Payload;
        if datagram.len() < 8 + 16 {
            return Err("datagram too short");
        }
        let counter = u64::from_be_bytes(datagram[..8].try_into().map_err(|_| "bad counter")?);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.recv_key));
        let nonce_bytes = seq_nonce(counter);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &datagram[8..], aad },
            )
            .map_err(|_| "decryption failed (authentication, direction or type)")?;
        Ok((counter, pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel_pair() -> (SecureChannel, SecureChannel) {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        (
            SecureChannel::from_handshake(Role::Client, &[&a[..], &b[..]], b"t").unwrap(),
            SecureChannel::from_handshake(Role::Server, &[&a[..], &b[..]], b"t").unwrap(),
        )
    }

    #[test]
    fn channel_roundtrips_both_directions_in_order() {
        let (mut c, mut s) = channel_pair();
        for i in 0..5u8 {
            assert_eq!(s.open(&c.seal(&[i; 7]).unwrap()).unwrap(), vec![i; 7]);
            assert_eq!(c.open(&s.seal(&[i; 3]).unwrap()).unwrap(), vec![i; 3]);
        }
    }

    #[test]
    fn channel_rejects_replay_reorder_and_drop() {
        let (mut c, mut s) = channel_pair();
        let r0 = c.seal(b"zero").unwrap();
        let r1 = c.seal(b"one").unwrap();
        let r2 = c.seal(b"two").unwrap();
        // reorder / dropped record: r1 before r0 is not the next sequence
        assert!(s.open(&r1).is_err());
        assert_eq!(s.open(&r0).unwrap(), b"zero");
        // replay of an already-accepted record
        assert!(s.open(&r0).is_err());
        assert_eq!(s.open(&r1).unwrap(), b"one");
        // skipping ahead (r2 is next here, but a gap would also fail)
        assert_eq!(s.open(&r2).unwrap(), b"two");
    }

    #[test]
    fn channel_rejects_reflection() {
        let (mut c, mut s) = channel_pair();
        let (mut c2, mut s2) = channel_pair();
        // a client record fed back into another client-role channel
        assert!(c2.open(&c.seal(b"x").unwrap()).is_err());
        // a server record fed back into another server-role channel
        assert!(s2.open(&s.seal(b"y").unwrap()).is_err());
    }

    #[test]
    fn channel_rejects_tamper_and_wrong_transcript() {
        let (mut c, mut s) = channel_pair();
        let mut r = c.seal(b"hello").unwrap();
        r[0] ^= 1;
        assert!(s.open(&r).is_err());

        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut other = SecureChannel::from_handshake(Role::Server, &[&a[..], &b[..]], b"other").unwrap();
        let (mut c, _) = channel_pair();
        assert!(other.open(&c.seal(b"hello").unwrap()).is_err());

        // Missing the third (ephemeral) secret gives a different key.
        let e = [3u8; 32];
        let mut with_eph = SecureChannel::from_handshake(Role::Server, &[&a[..], &b[..], &e[..]], b"t").unwrap();
        let (mut c, _) = channel_pair();
        assert!(with_eph.open(&c.seal(b"hello").unwrap()).is_err());
        assert!(SecureChannel::from_handshake(Role::Client, &[], b"t").is_err());
    }

    #[test]
    fn handshake_roundtrip_and_aead() {
        let server = KemKeypair::generate();
        let pin = server.public_bytes();

        let (ct, client_sess) = QuantumSession::initiate(&pin).expect("initiate");
        let server_sess = server.accept(&ct).expect("accept");

        let msg = b"correction envelope bytes";
        let enc = client_sess.encrypt_payload(msg).expect("encrypt");
        let dec = server_sess
            .decrypt_payload(&EncryptedPayload::from_bytes(&enc.to_bytes()).unwrap())
            .expect("decrypt");
        assert_eq!(&dec, msg);
    }

    #[test]
    fn session_refuses_to_encrypt_past_the_random_nonce_limit() {
        let s = QuantumSession::from_shared_secret(&[9u8; 32]).unwrap();
        s.encrypted.store(MAX_RANDOM_NONCE_MESSAGES - 1, Ordering::SeqCst);
        // The last allowed message still works and still decrypts.
        let last = s.encrypt_payload(b"last").unwrap();
        assert_eq!(s.decrypt_payload(&last).unwrap(), b"last");
        // The next one is refused, and stays refused.
        assert!(s.encrypt_payload(b"over").is_err());
        assert!(s.encrypt_payload(b"over").is_err());
        assert_eq!(s.encrypted.load(Ordering::SeqCst), MAX_RANDOM_NONCE_MESSAGES);
        // Decrypting is not limited.
        assert_eq!(s.decrypt_payload(&last).unwrap(), b"last");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let server = KemKeypair::generate();
        let (ct, client_sess) = QuantumSession::initiate(&server.public_bytes()).unwrap();
        let server_sess = server.accept(&ct).unwrap();

        let mut enc = client_sess.encrypt_payload(b"hello").unwrap();
        enc.ciphertext[0] ^= 0xFF;
        assert!(server_sess.decrypt_payload(&enc).is_err());
    }

    #[test]
    fn wrong_key_cannot_decrypt() {
        let server = KemKeypair::generate();
        let (_ct, client_sess) = QuantumSession::initiate(&server.public_bytes()).unwrap();
        let other = QuantumSession::from_shared_secret(&[7u8; 32]).unwrap();

        let enc = client_sess.encrypt_payload(b"secret").unwrap();
        assert!(other.decrypt_payload(&enc).is_err());
    }

    #[test]
    fn seed_roundtrip_rebuilds_same_public_key() {
        let kp = KemKeypair::generate();
        let seed = kp.seed_bytes();
        let rebuilt = KemKeypair::from_seed_bytes(&seed).expect("from seed");
        assert_eq!(kp.public_bytes(), rebuilt.public_bytes());
    }

    #[test]
    fn bad_public_key_length_errors() {
        assert!(QuantumSession::initiate(&[0u8; 10]).is_err());
    }

    #[test]
    fn public_key_len_and_fingerprint_are_stable() {
        let kp = KemKeypair::generate();
        assert_eq!(kp.public_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(kp.fingerprint(), fingerprint(&kp.public_bytes()));
        assert_ne!(kp.fingerprint(), KemKeypair::generate().fingerprint());
    }

    #[test]
    fn two_secret_handshake_agrees_and_needs_both_private_keys() {
        let client = KemKeypair::generate();
        let server = KemKeypair::generate();

        let (ct1, ss1_c) = encapsulate(&server.public_bytes()).unwrap();
        let (ct2, ss2_s) = encapsulate(&client.public_bytes()).unwrap();
        let ss1_s = server.decapsulate(&ct1).unwrap();
        let ss2_c = client.decapsulate(&ct2).unwrap();
        let transcript = [ct1.as_slice(), ct2.as_slice()].concat();

        let c = QuantumSession::from_handshake(&*ss1_c, &*ss2_c, &transcript).unwrap();
        let s = QuantumSession::from_handshake(&*ss1_s, &*ss2_s, &transcript).unwrap();
        let enc = c.encrypt_payload(b"mutual").unwrap();
        assert_eq!(s.decrypt_payload(&enc).unwrap(), b"mutual");

        // An impostor who knows the client's PUBLIC key but not its private
        // key can't recover ss2, so its session key differs.
        let impostor = KemKeypair::generate();
        let ss2_bad = impostor.decapsulate(&ct2).unwrap();
        let bad = QuantumSession::from_handshake(&*ss1_c, &*ss2_bad, &transcript).unwrap();
        assert!(s.decrypt_payload(&bad.encrypt_payload(b"x").unwrap()).is_err());

        // A different transcript gives a different key even with the same secrets.
        let spliced = QuantumSession::from_handshake(&*ss1_c, &*ss2_c, b"other").unwrap();
        assert!(s.decrypt_payload(&spliced.encrypt_payload(b"x").unwrap()).is_err());
    }
}
