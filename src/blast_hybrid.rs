//! Blast handshake v2: X25519 + ML-KEM-1024 every time, split into fragments.
//!
//! Every blast session (anonymous or with `QFLTL_SENDER_KEYS` sender pinning)
//! now runs this handshake. The old ML-KEM-768-only handshake in
//! [`crate::blast`] is refused by the blast tools with a clear error.
//!
//! # Messages
//! ```text
//! S -> R : "PK_REQ"
//! R -> S : PublicKey  = receiver X25519 pub (32) || ML-KEM-1024 pub (1568)     1600 B
//! S      : checks fingerprint(PublicKey) == pinned QFLTL_RECEIVER_FP
//! S -> R : Hello      = e_s (32) || ct1 = Encaps(receiver kem) (1568)          1600 B
//!      or  AuthHello  = sender fp (32) || e_s (32) || ct1 (1568)               1632 B
//! R -> S : Reply      = e_r (32)                                                 32 B
//!      or  AuthReply  = e_r (32) || ct2 = Encaps(sender kem) (1568)            1600 B
//! ```
//! Secrets, anonymous: ss1 (ML-KEM to the receiver), x1 = DH(e_s, receiver),
//! x3 = DH(e_s, e_r). Authenticated adds ss2 (ML-KEM to the pinned sender) and
//! x2 = DH(e_r, sender). With a link pre-shared key it is appended last.
//! All of them go through HKDF-SHA384 ([`crate::seal2::hkdf384`], the same
//! combiner as the triple seal) with a salt over the version, a flags byte
//! (authenticated, pre-shared key), both public keys and every handshake
//! fragment byte for byte, so changing any fragment changes the session keys.
//! The receiver's one-time e_r means a replayed hello gets fresh keys, so
//! recorded datagrams from the old session never open again.
//!
//! # Fragments
//! A 1600-byte message does not fit one 1232-byte tunnel datagram, so every
//! handshake message travels as fragments:
//! ```text
//! "QH" (2) | version 2 (1) | kind (1) | message id (16, random) | index (1)
//! | count (1) | message length (u16 BE) | message hash (32) | payload
//! ```
//! The message hash is SHA-384 over the kind, id, count, length and the whole
//! message. Each kind has one fixed length, so the count and every fragment
//! size are fixed too. Refused: a wrong length or count (oversize), an index
//! past the count, a fragment of the wrong size, a fragment that disagrees
//! with the others of its message, a duplicate (the half-built message is
//! dropped), a message whose hash does not match, and a message that is still
//! missing fragments when its time runs out (a gap, reported by index).
//!
//! # Limits
//! * The receiver's static keys still have to stay secret: anonymous mode has
//!   no sender identity, only the IP allow-list.
//! * Identities are derived from the existing 64-byte identity seed with
//!   HKDF-SHA384, so no new secret file is needed, but the fingerprint and the
//!   `.pub` file change: re-pin `QFLTL_RECEIVER_FP` and copy the new sender
//!   `.pub` files once after the upgrade.
//! * Own construction from standard parts, not reviewed by an outside
//!   cryptographer.

use crate::seal2::{self, MLKEM1024_CT_LEN, PUBLIC_LEN, X25519_LEN};
pub use crate::seal2::HybridKeypair;
use crate::{blast, DatagramChannel, KemKeypair, Role};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha384};
use std::time::{Duration, Instant};
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Handshake version carried in every fragment.
pub const VERSION: u8 = 2;
/// First two bytes of every fragment.
pub const FRAG_TAG: &[u8; 2] = b"QH";
/// Largest datagram the handshake sends: 1280-byte IPv6 minimum MTU minus the
/// IPv6 (40) and UDP (8) headers, so it fits a Tailscale tunnel.
pub const MAX_DATAGRAM: usize = 1232;
/// Fragment header length.
pub const FRAG_HEADER_LEN: usize = 2 + 1 + 1 + 16 + 1 + 1 + 2 + 32;
/// Largest payload in one fragment.
pub const MAX_FRAG_PAYLOAD: usize = MAX_DATAGRAM - FRAG_HEADER_LEN;
/// Most fragments any message may have.
pub const MAX_FRAGMENTS: u8 = 4;
/// What a sender sends to ask for the receiver's public key (unchanged, so an
/// old receiver answers and can be recognised).
pub const PK_REQ: &[u8] = b"PK_REQ";
/// How long a half-built message may wait for its missing fragments.
pub const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// What a refused old peer is told, and what the log says.
pub const LEGACY_SENDER: &str = "the sender runs the old ML-KEM-768-only blast handshake (v1); this receiver only accepts X25519 + ML-KEM-1024 (v2): upgrade QFLTL on the sender";
pub const LEGACY_RECEIVER: &str = "the receiver answered with a 1184-byte ML-KEM-768 key: it runs the old ML-KEM-768-only blast handshake (v1), which this sender refuses: upgrade QFLTL on the receiver";

/// The kind of a handshake message. Each has one fixed length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    PublicKey = 1,
    Hello = 2,
    AuthHello = 3,
    Reply = 4,
    AuthReply = 5,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Kind::PublicKey,
            2 => Kind::Hello,
            3 => Kind::AuthHello,
            4 => Kind::Reply,
            5 => Kind::AuthReply,
            _ => return None,
        })
    }

    /// The exact length of a message of this kind.
    pub fn message_len(self) -> usize {
        match self {
            Kind::PublicKey => PUBLIC_LEN,
            Kind::Hello => X25519_LEN + MLKEM1024_CT_LEN,
            Kind::AuthHello => 32 + X25519_LEN + MLKEM1024_CT_LEN,
            Kind::Reply => X25519_LEN,
            Kind::AuthReply => X25519_LEN + MLKEM1024_CT_LEN,
        }
    }

    /// How many fragments a message of this kind always has.
    pub fn fragment_count(self) -> usize {
        self.message_len().div_ceil(MAX_FRAG_PAYLOAD)
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::PublicKey => "public key",
            Kind::Hello => "hello",
            Kind::AuthHello => "authenticated hello",
            Kind::Reply => "reply",
            Kind::AuthReply => "authenticated reply",
        }
    }
}

/// Why a fragment or a message was refused. Each says exactly what was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FragError {
    NotAFragment,
    Oversize { len: usize },
    Version(u8),
    UnknownKind(u8),
    UnexpectedKind(Kind),
    WrongLength { kind: Kind, got: usize, want: usize },
    WrongCount { kind: Kind, got: u8, want: usize },
    IndexOutOfRange { index: u8, count: u8 },
    FragmentSize { index: u8, got: usize, want: usize },
    Mismatch { index: u8 },
    Duplicate { index: u8 },
    Gap { kind: Kind, missing: Vec<u8>, count: u8 },
    HashMismatch { kind: Kind },
}

impl fmt::Display for FragError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FragError::NotAFragment => write!(f, "not a v2 handshake fragment (no \"QH\" tag or shorter than the {FRAG_HEADER_LEN}-byte header)"),
            FragError::Oversize { len } => write!(f, "fragment datagram is {len} bytes, over the {MAX_DATAGRAM}-byte limit"),
            FragError::Version(v) => write!(f, "fragment is handshake version {v}, this build speaks version {VERSION}"),
            FragError::UnknownKind(k) => write!(f, "fragment has unknown message kind {k}"),
            FragError::UnexpectedKind(k) => write!(f, "a {} fragment arrived where it is not expected", k.name()),
            FragError::WrongLength { kind, got, want } => write!(f, "{} claims {got} bytes, it is always {want} (oversize or truncated)", kind.name()),
            FragError::WrongCount { kind, got, want } => write!(f, "{} claims {got} fragments, it is always {want} (at most {MAX_FRAGMENTS} for any message)", kind.name()),
            FragError::IndexOutOfRange { index, count } => write!(f, "fragment index {index} is past the count of {count}"),
            FragError::FragmentSize { index, got, want } => write!(f, "fragment {index} carries {got} bytes, it must carry {want}"),
            FragError::Mismatch { index } => write!(f, "fragment {index} disagrees with the earlier fragments of its message (count, length or hash); message dropped"),
            FragError::Duplicate { index } => write!(f, "fragment {index} arrived twice; message dropped"),
            FragError::Gap { kind, missing, count } => write!(f, "{} incomplete: fragment(s) {missing:?} of {count} never arrived", kind.name()),
            FragError::HashMismatch { kind } => write!(f, "{} fragments do not match their message hash (changed on the way); message dropped", kind.name()),
        }
    }
}

impl std::error::Error for FragError {}

fn message_hash(kind: Kind, msg_id: &[u8; 16], count: u8, total: u16, message: &[u8]) -> [u8; 32] {
    let mut h = Sha384::new();
    h.update(b"qfltl blast v2 fragment");
    h.update([kind as u8]);
    h.update(msg_id);
    h.update([count]);
    h.update(total.to_be_bytes());
    h.update(message);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize()[..32]);
    out
}

fn fragment_with_id(kind: Kind, msg_id: [u8; 16], message: &[u8]) -> Result<Vec<Vec<u8>>, FragError> {
    let want = kind.message_len();
    if message.len() != want {
        return Err(FragError::WrongLength { kind, got: message.len(), want });
    }
    let count = kind.fragment_count() as u8;
    let total = want as u16;
    let hash = message_hash(kind, &msg_id, count, total, message);
    Ok(message
        .chunks(MAX_FRAG_PAYLOAD)
        .enumerate()
        .map(|(i, part)| {
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + part.len());
            d.extend_from_slice(FRAG_TAG);
            d.push(VERSION);
            d.push(kind as u8);
            d.extend_from_slice(&msg_id);
            d.push(i as u8);
            d.push(count);
            d.extend_from_slice(&total.to_be_bytes());
            d.extend_from_slice(&hash);
            d.extend_from_slice(part);
            d
        })
        .collect())
}

/// Split one handshake message into fragments under a fresh random id.
pub fn fragment(kind: Kind, message: &[u8]) -> Result<Vec<Vec<u8>>, FragError> {
    let mut msg_id = [0u8; 16];
    OsRng.fill_bytes(&mut msg_id);
    fragment_with_id(kind, msg_id, message)
}

/// True when `d` starts like a v2 handshake fragment.
pub fn is_fragment(d: &[u8]) -> bool {
    d.len() >= FRAG_HEADER_LEN && &d[..2] == FRAG_TAG
}

struct Header {
    kind: Kind,
    msg_id: [u8; 16],
    index: u8,
    count: u8,
    total: u16,
    hash: [u8; 32],
}

fn parse(d: &[u8]) -> Result<(Header, &[u8]), FragError> {
    if !is_fragment(d) {
        return Err(FragError::NotAFragment);
    }
    if d.len() > MAX_DATAGRAM {
        return Err(FragError::Oversize { len: d.len() });
    }
    if d[2] != VERSION {
        return Err(FragError::Version(d[2]));
    }
    let kind = Kind::from_u8(d[3]).ok_or(FragError::UnknownKind(d[3]))?;
    let mut msg_id = [0u8; 16];
    msg_id.copy_from_slice(&d[4..20]);
    let (index, count) = (d[20], d[21]);
    let total = u16::from_be_bytes([d[22], d[23]]);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&d[24..56]);
    let want_len = kind.message_len();
    if total as usize != want_len {
        return Err(FragError::WrongLength { kind, got: total as usize, want: want_len });
    }
    if count as usize != kind.fragment_count() || count > MAX_FRAGMENTS {
        return Err(FragError::WrongCount { kind, got: count, want: kind.fragment_count() });
    }
    if index >= count {
        return Err(FragError::IndexOutOfRange { index, count });
    }
    let payload = &d[FRAG_HEADER_LEN..];
    let want_size = if index + 1 < count {
        MAX_FRAG_PAYLOAD
    } else {
        want_len - (count as usize - 1) * MAX_FRAG_PAYLOAD
    };
    if payload.len() != want_size {
        return Err(FragError::FragmentSize { index, got: payload.len(), want: want_size });
    }
    Ok((Header { kind, msg_id, index, count, total, hash }, payload))
}

/// A whole handshake message, plus every fragment byte for byte (in index
/// order) so the key can be bound to exactly what travelled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assembled {
    pub kind: Kind,
    pub message: Vec<u8>,
    pub transcript: Vec<u8>,
}

struct Partial {
    kind: Kind,
    msg_id: [u8; 16],
    count: u8,
    total: u16,
    hash: [u8; 32],
    parts: Vec<Option<Vec<u8>>>,
}

/// Rebuilds one message at a time from its fragments.
pub struct Reassembly {
    allowed: Vec<Kind>,
    current: Option<Partial>,
    done: Vec<[u8; 16]>,
}

impl Reassembly {
    /// Accept only messages of the given kinds.
    pub fn new(allowed: &[Kind]) -> Self {
        Self { allowed: allowed.to_vec(), current: None, done: Vec::new() }
    }

    /// Take one datagram. `Ok(Some)` when a message is complete and its hash
    /// checks out. A fragment with a new id starts over (a sender that resends
    /// uses a new id); anything that breaks the rules drops the half-built
    /// message and is an error.
    pub fn push(&mut self, d: &[u8]) -> Result<Option<Assembled>, FragError> {
        let (h, _payload) = parse(d)?;
        if !self.allowed.contains(&h.kind) {
            return Err(FragError::UnexpectedKind(h.kind));
        }
        if self.done.contains(&h.msg_id) {
            return Err(FragError::Duplicate { index: h.index });
        }
        let fresh = !matches!(&self.current, Some(p) if p.msg_id == h.msg_id);
        if fresh {
            self.current = Some(Partial {
                kind: h.kind,
                msg_id: h.msg_id,
                count: h.count,
                total: h.total,
                hash: h.hash,
                parts: vec![None; h.count as usize],
            });
        }
        let p = self.current.as_mut().expect("set above");
        if p.kind != h.kind || p.count != h.count || p.total != h.total || p.hash != h.hash {
            self.current = None;
            return Err(FragError::Mismatch { index: h.index });
        }
        if p.parts[h.index as usize].is_some() {
            self.current = None;
            return Err(FragError::Duplicate { index: h.index });
        }
        p.parts[h.index as usize] = Some(d.to_vec());
        if p.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let p = self.current.take().expect("set above");
        let mut message = Vec::with_capacity(p.total as usize);
        let mut transcript = Vec::new();
        for part in p.parts.iter().flatten() {
            message.extend_from_slice(&part[FRAG_HEADER_LEN..]);
            transcript.extend_from_slice(part);
        }
        if message_hash(p.kind, &p.msg_id, p.count, p.total, &message) != p.hash {
            return Err(FragError::HashMismatch { kind: p.kind });
        }
        if self.done.len() >= 16 {
            self.done.remove(0);
        }
        self.done.push(p.msg_id);
        Ok(Some(Assembled { kind: p.kind, message, transcript }))
    }

    /// The gap, if a message is half built: which fragments never arrived.
    pub fn gap(&self) -> Option<FragError> {
        self.current.as_ref().map(|p| FragError::Gap {
            kind: p.kind,
            missing: (0..p.count).filter(|&i| p.parts[i as usize].is_none()).collect(),
            count: p.count,
        })
    }
}

/// Reassembly per peer for a receiver that may hear several senders. At most
/// `cap` peers are tracked; the one heard from longest ago is dropped first.
pub struct Inbox<K> {
    allowed: Vec<Kind>,
    cap: usize,
    ttl: Duration,
    entries: Vec<(K, Reassembly, Instant)>,
}

impl<K: PartialEq + Clone> Inbox<K> {
    pub fn new(allowed: &[Kind], cap: usize, ttl: Duration) -> Self {
        Self { allowed: allowed.to_vec(), cap: cap.max(1), ttl, entries: Vec::new() }
    }

    /// Take one datagram from `from`.
    pub fn push(&mut self, from: K, d: &[u8], now: Instant) -> Result<Option<Assembled>, FragError> {
        let i = match self.entries.iter().position(|(k, _, _)| *k == from) {
            Some(i) => i,
            None => {
                if self.entries.len() >= self.cap {
                    let oldest = (0..self.entries.len())
                        .min_by_key(|&j| self.entries[j].2)
                        .expect("cap >= 1");
                    self.entries.remove(oldest);
                }
                self.entries.push((from, Reassembly::new(&self.allowed), now));
                self.entries.len() - 1
            }
        };
        self.entries[i].2 = now;
        self.entries[i].1.push(d)
    }

    /// Drop peers not heard from for the timeout, returning each half-built
    /// message as a gap error.
    pub fn expire(&mut self, now: Instant) -> Vec<(K, FragError)> {
        let mut gaps = Vec::new();
        let ttl = self.ttl;
        self.entries.retain(|(k, r, t)| {
            if now.duration_since(*t) < ttl {
                return true;
            }
            if let Some(g) = r.gap() {
                gaps.push((k.clone(), g));
            }
            false
        });
        gaps
    }
}

/// A receiver-side check for old peers: names the old ML-KEM-768-only
/// handshake when `d` is one, so it can be refused with a clear message.
pub fn legacy_handshake(d: &[u8]) -> Option<&'static str> {
    let old_anon = d.len() == blast::CT_MSG_LEN && &d[..2] == blast::CT_TAG;
    let old_auth = d.len() == blast::AUTH_HELLO_LEN && &d[..2] == blast::AUTH_HELLO_TAG;
    (old_anon || old_auth).then_some(LEGACY_SENDER)
}

/// A sender-side check: true when the answer to `PK_REQ` is an old 1184-byte
/// ML-KEM-768 key rather than a v2 fragment.
pub fn legacy_public_key_reply(d: &[u8]) -> bool {
    d.len() == crate::PUBLIC_KEY_LEN && !is_fragment(d)
}

// ---------------------------------------------------------------------------
// Identities and pins
// ---------------------------------------------------------------------------

/// The hybrid identity that belongs to an existing 64-byte identity seed.
/// Derived with HKDF-SHA384, so the stored (DPAPI-wrapped) seed is unchanged.
pub fn identity_from_seed(kp: &KemKeypair) -> HybridKeypair {
    let seed = Zeroizing::new(kp.seed_bytes());
    let mut out = Zeroizing::new([0u8; seal2::SEED_LEN]);
    seal2::hkdf384(
        b"qfltl blast v2 identity",
        &[],
        &[&seed[..]],
        &mut [(b"x25519 || ml-kem-1024 seed", &mut out[..])],
    )
    .expect("96 bytes is well within HKDF-SHA384's output limit");
    HybridKeypair::from_seed_bytes(&out[..]).expect("fixed-length seed")
}

/// Load (or create on first use) the identity seed at `path` and return its
/// hybrid identity. Storage, DPAPI wrapping and migration are those of
/// [`blast::load_or_create_identity`].
pub fn load_or_create_identity(path: &Path) -> io::Result<HybridKeypair> {
    Ok(identity_from_seed(&blast::load_or_create_identity(path)?))
}

/// Fingerprint of a hybrid public key (what `QFLTL_RECEIVER_FP` pins).
pub fn fingerprint(public: &[u8]) -> [u8; 32] {
    seal2::fingerprint(public)
}

/// Write the hybrid public key next to an identity seed as `<seed>.pub`, for
/// the peer that has to pin it. Replaces an older `.pub` (public data).
pub fn publish_public_key(id: &HybridKeypair, seed_path: &Path) -> io::Result<PathBuf> {
    let mut name = seed_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "identity path has no file name"))?
        .to_os_string();
    name.push(".pub");
    let out = seed_path.with_file_name(name);
    if fs::read(&out).map(|cur| cur == id.public_bytes()).unwrap_or(false) {
        return Ok(out);
    }
    fs::write(&out, id.public_bytes())?;
    Ok(out)
}

/// Sender hybrid public keys a receiver accepts, pinned by fingerprint.
#[derive(Default, Clone)]
pub struct PinnedSenders {
    keys: Vec<([u8; 32], Vec<u8>)>,
}

impl PinnedSenders {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a sender hybrid public key and return its fingerprint.
    pub fn pin(&mut self, public: &[u8]) -> Result<[u8; 32], &'static str> {
        if public.len() != PUBLIC_LEN {
            return Err("sender public key is not a 1600-byte hybrid key");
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

/// What reading a `QFLTL_SENDER_KEYS` folder found.
pub struct SenderKeys {
    pub senders: PinnedSenders,
    /// Old 1184-byte ML-KEM-768 `.pub` files, ignored: copy the new `.pub`
    /// from each sender after it is upgraded.
    pub legacy: Vec<PathBuf>,
    /// `.pub` files of any other size, ignored.
    pub other: Vec<PathBuf>,
}

/// Read every `*.pub` hybrid public key in `dir`. Re-read per handshake so a
/// new pin needs no restart.
pub fn load_sender_keys(dir: &Path) -> io::Result<SenderKeys> {
    let mut out = SenderKeys { senders: PinnedSenders::new(), legacy: Vec::new(), other: Vec::new() };
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if !p.extension().is_some_and(|x| x == "pub") {
            continue;
        }
        let bytes = fs::read(&p)?;
        match bytes.len() {
            PUBLIC_LEN => {
                let _ = out.senders.pin(&bytes);
            }
            crate::PUBLIC_KEY_LEN => out.legacy.push(p),
            _ => out.other.push(p),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

/// Fragments of this receiver's public key, the answer to `PK_REQ`.
pub fn public_key_fragments(id: &HybridKeypair) -> Vec<Vec<u8>> {
    fragment(Kind::PublicKey, id.public_bytes()).expect("a hybrid public key is always 1600 bytes")
}

#[allow(clippy::too_many_arguments)]
fn derive(
    role: Role,
    auth: bool,
    receiver_public: &[u8],
    sender_public: &[u8],
    hello: &[u8],
    reply: &[u8],
    secrets: &[&[u8; 32]],
    psk: Option<&[u8; blast::LINK_PSK_LEN]>,
) -> Result<DatagramChannel, &'static str> {
    let flags = [u8::from(auth) | (u8::from(psk.is_some()) << 1)];
    let mut ikm: Vec<&[u8]> = secrets.iter().map(|s| &s[..]).collect();
    if let Some(p) = psk {
        ikm.push(&p[..]);
    }
    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    seal2::hkdf384(
        b"qfltl blast v2 handshake",
        &[&[VERSION], &flags, receiver_public, sender_public, hello, reply],
        &ikm,
        &mut [(b"qfltl blast v2 c2s", &mut c2s[..]), (b"qfltl blast v2 s2c", &mut s2c[..])],
    )?;
    Ok(DatagramChannel::from_keys(role, c2s, s2c))
}

/// Sender state between the hello and the reply.
pub struct SenderPending {
    receiver_public: Vec<u8>,
    auth: bool,
    eph: x25519_dalek::StaticSecret,
    ss1: Zeroizing<[u8; 32]>,
    x1: Zeroizing<[u8; 32]>,
    hello: Vec<u8>,
}

/// Sender: check the receiver's key against the pinned fingerprint and build
/// the hello fragments. Pass `me` for an authenticated hello (`QFLTL_AUTH=1`).
pub fn sender_hello(
    receiver_public: &[u8],
    pinned_fp: &[u8; 32],
    me: Option<&HybridKeypair>,
) -> Result<(Vec<Vec<u8>>, SenderPending), &'static str> {
    if receiver_public.len() == crate::PUBLIC_KEY_LEN {
        return Err(LEGACY_RECEIVER);
    }
    if receiver_public.len() != PUBLIC_LEN {
        return Err("receiver public key is not a 1600-byte hybrid key");
    }
    if &fingerprint(receiver_public) != pinned_fp {
        return Err("receiver key does not match QFLTL_RECEIVER_FP (receivers print a new fingerprint since the X25519 + ML-KEM-1024 upgrade: re-pin it)");
    }
    let (eph, e_s) = seal2::x25519_ephemeral();
    let x1 = seal2::x25519(&eph, &seal2::x25519_public_of(receiver_public)?)?;
    let (ct1, ss1) = seal2::mlkem1024_encapsulate(receiver_public)?;
    let mut message = Vec::with_capacity(Kind::AuthHello.message_len());
    let kind = match me {
        Some(id) => {
            message.extend_from_slice(&id.fingerprint());
            Kind::AuthHello
        }
        None => Kind::Hello,
    };
    message.extend_from_slice(&e_s);
    message.extend_from_slice(&ct1);
    let frags = fragment(kind, &message).map_err(|_| "internal: hello has the wrong length")?;
    let pending = SenderPending {
        receiver_public: receiver_public.to_vec(),
        auth: me.is_some(),
        eph,
        ss1,
        x1,
        hello: frags.concat(),
    };
    Ok((frags, pending))
}

/// The reply kind a sender waits for.
pub fn reply_kind(pending: &SenderPending) -> Kind {
    if pending.auth {
        Kind::AuthReply
    } else {
        Kind::Reply
    }
}

/// Sender: finish with the receiver's reply. If the receiver has not pinned
/// this sender, or the pre-shared keys differ, the channel opens nothing.
pub fn sender_finish(
    pending: SenderPending,
    me: Option<&HybridKeypair>,
    reply: &Assembled,
    psk: Option<&[u8; blast::LINK_PSK_LEN]>,
) -> Result<DatagramChannel, &'static str> {
    if me.is_some() != pending.auth {
        return Err("internal: sender identity given to finish does not match the hello");
    }
    if reply.kind != reply_kind(&pending) {
        return Err("reply kind does not match the hello: the receiver's QFLTL_SENDER_KEYS and this sender's QFLTL_AUTH disagree");
    }
    let mut e_r = [0u8; 32];
    e_r.copy_from_slice(&reply.message[..X25519_LEN]);
    let x3 = seal2::x25519(&pending.eph, &e_r)?;
    match me {
        None => derive(
            Role::Client,
            false,
            &pending.receiver_public,
            &[],
            &pending.hello,
            &reply.transcript,
            &[&pending.ss1, &pending.x1, &x3],
            psk,
        ),
        Some(id) => {
            let ss2 = id.mlkem_decapsulate(&reply.message[X25519_LEN..])?;
            let x2 = id.x25519_with(&e_r)?;
            derive(
                Role::Client,
                true,
                &pending.receiver_public,
                id.public_bytes(),
                &pending.hello,
                &reply.transcript,
                &[&pending.ss1, &ss2, &pending.x1, &x2, &x3],
                psk,
            )
        }
    }
}

/// Receiver result: reply fragments to send, and a channel unless the sender
/// was not pinned.
pub struct ReceiverAccept {
    pub reply: Vec<Vec<u8>>,
    pub channel: Option<DatagramChannel>,
}

/// Receiver: answer a complete hello. `senders` is `Some` in authenticated
/// mode (`QFLTL_SENDER_KEYS`), where anonymous hellos are refused. An
/// unpinned sender gets a reply of the same shape made to a throwaway key and
/// no channel, so a pinned fingerprint cannot be told from an unpinned one.
pub fn receiver_answer(
    id: &HybridKeypair,
    senders: Option<&PinnedSenders>,
    hello: &Assembled,
    psk: Option<&[u8; blast::LINK_PSK_LEN]>,
) -> Result<ReceiverAccept, &'static str> {
    let auth = match (hello.kind, senders.is_some()) {
        (Kind::Hello, false) => false,
        (Kind::AuthHello, true) => true,
        (Kind::Hello, true) => return Err("anonymous hello refused: authenticated mode is on here (QFLTL_SENDER_KEYS); set QFLTL_AUTH=1 on the sender"),
        (Kind::AuthHello, false) => return Err("authenticated hello refused: QFLTL_SENDER_KEYS is not set on this receiver"),
        _ => return Err("not a hello"),
    };
    let m = &hello.message;
    let off = if auth { 32 } else { 0 };
    let mut e_s = [0u8; 32];
    e_s.copy_from_slice(&m[off..off + X25519_LEN]);
    let ct1 = &m[off + X25519_LEN..];
    let ss1 = id.mlkem_decapsulate(ct1)?;
    let x1 = id.x25519_with(&e_s)?;
    let (eph_r, e_r) = seal2::x25519_ephemeral();
    let x3 = seal2::x25519(&eph_r, &e_s)?;
    if !auth {
        let reply = fragment(Kind::Reply, &e_r).map_err(|_| "internal: reply has the wrong length")?;
        let channel = derive(Role::Server, false, id.public_bytes(), &[], &hello.transcript, &reply.concat(), &[&ss1, &x1, &x3], psk)?;
        return Ok(ReceiverAccept { reply, channel: Some(channel) });
    }
    let mut fp_s = [0u8; 32];
    fp_s.copy_from_slice(&m[..32]);
    // Always pay for the throwaway so pinned and unpinned cost the same.
    let throwaway = HybridKeypair::generate();
    let pinned = senders.and_then(|s| s.get(&fp_s));
    let target = pinned.unwrap_or(throwaway.public_bytes());
    let (ct2, ss2) = seal2::mlkem1024_encapsulate(target)?;
    let x2 = seal2::x25519(&eph_r, &seal2::x25519_public_of(target)?)?;
    let mut msg = Vec::with_capacity(Kind::AuthReply.message_len());
    msg.extend_from_slice(&e_r);
    msg.extend_from_slice(&ct2);
    let reply = fragment(Kind::AuthReply, &msg).map_err(|_| "internal: reply has the wrong length")?;
    let channel = match pinned {
        Some(sender_public) => Some(derive(
            Role::Server,
            true,
            id.public_bytes(),
            sender_public,
            &hello.transcript,
            &reply.concat(),
            &[&ss1, &ss2, &x1, &x2, &x3],
            psk,
        )?),
        None => None,
    };
    Ok(ReceiverAccept { reply, channel })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blast::{open_chunk, open_ctrl, seal_chunk, seal_ctrl};

    const K: [u8; 32] = [0x42; 32];
    const OTHER: [u8; 32] = [0x43; 32];

    struct World {
        rx: HybridKeypair,
        tx: HybridKeypair,
        senders: PinnedSenders,
    }

    fn world() -> World {
        let rx = HybridKeypair::generate();
        let tx = HybridKeypair::generate();
        let mut senders = PinnedSenders::new();
        senders.pin(tx.public_bytes()).unwrap();
        World { rx, tx, senders }
    }

    /// Feed fragments (in the given order) through a fresh reassembly.
    fn assemble(kinds: &[Kind], frags: &[Vec<u8>]) -> Result<Assembled, FragError> {
        let mut r = Reassembly::new(kinds);
        let mut out = None;
        for f in frags {
            if let Some(a) = r.push(f)? {
                out = Some(a);
            }
        }
        Ok(out.expect("all fragments given"))
    }

    fn reversed(v: &[Vec<u8>]) -> Vec<Vec<u8>> {
        v.iter().rev().cloned().collect()
    }

    /// Full exchange over fragments, delivered out of order on purpose.
    fn run(
        w: &World,
        auth: bool,
        tx_psk: Option<&[u8; 32]>,
        rx_psk: Option<&[u8; 32]>,
    ) -> (DatagramChannel, Option<DatagramChannel>) {
        let pk = assemble(&[Kind::PublicKey], &reversed(&public_key_fragments(&w.rx))).unwrap();
        let me = auth.then_some(&w.tx);
        let (hello, pending) = sender_hello(&pk.message, &w.rx.fingerprint(), me).unwrap();
        let h = assemble(&[Kind::Hello, Kind::AuthHello], &reversed(&hello)).unwrap();
        let acc = receiver_answer(&w.rx, auth.then_some(&w.senders), &h, rx_psk).unwrap();
        let reply = assemble(&[reply_kind(&pending)], &reversed(&acc.reply)).unwrap();
        (sender_finish(pending, me, &reply, tx_psk).unwrap(), acc.channel)
    }

    fn talks(tx: &DatagramChannel, rx: &DatagramChannel) -> (bool, bool) {
        let d = seal_chunk(tx, 1, b"data").unwrap();
        let c = seal_ctrl(rx, 1, b"ack").unwrap();
        (open_chunk(rx, &d).is_some(), open_ctrl(tx, &c).is_some())
    }

    #[test]
    fn every_fragment_fits_the_tunnel_and_counts_are_fixed() {
        for kind in [Kind::PublicKey, Kind::Hello, Kind::AuthHello, Kind::Reply, Kind::AuthReply] {
            let frags = fragment(kind, &vec![7u8; kind.message_len()]).unwrap();
            assert_eq!(frags.len(), kind.fragment_count());
            assert!(frags.len() <= MAX_FRAGMENTS as usize);
            assert!(frags.iter().all(|f| f.len() <= MAX_DATAGRAM), "{kind:?}");
        }
        assert_eq!(Kind::AuthHello.fragment_count(), 2);
        assert_eq!(Kind::Reply.fragment_count(), 1);
    }

    #[test]
    fn round_trip_anonymous_authenticated_and_with_psk() {
        let w = world();
        let (tx, rx) = run(&w, false, None, None);
        assert_eq!(talks(&tx, &rx.unwrap()), (true, true));
        let (tx, rx) = run(&w, true, None, None);
        assert_eq!(talks(&tx, &rx.unwrap()), (true, true));
        let (tx, rx) = run(&w, true, Some(&K), Some(&K));
        assert_eq!(talks(&tx, &rx.unwrap()), (true, true));
    }

    #[test]
    fn psk_mismatch_opens_nothing() {
        let w = world();
        for (t, r) in [(None, Some(&K)), (Some(&K), None), (Some(&K), Some(&OTHER))] {
            let (tx, rx) = run(&w, true, t, r);
            assert_eq!(talks(&tx, &rx.unwrap()), (false, false));
        }
    }

    #[test]
    fn unpinned_sender_gets_the_same_shape_and_no_channel() {
        let w = world();
        let stranger = World { rx: HybridKeypair::generate(), tx: HybridKeypair::generate(), senders: PinnedSenders::new() };
        let (hello, _) = sender_hello(w.rx.public_bytes(), &w.rx.fingerprint(), Some(&stranger.tx)).unwrap();
        let h = assemble(&[Kind::AuthHello], &hello).unwrap();
        let acc = receiver_answer(&w.rx, Some(&w.senders), &h, None).unwrap();
        assert!(acc.channel.is_none());
        assert_eq!(acc.reply.len(), Kind::AuthReply.fragment_count());
        assert_eq!(acc.reply.concat().len(), Kind::AuthReply.fragment_count() * FRAG_HEADER_LEN + Kind::AuthReply.message_len());
    }

    #[test]
    fn tampered_fragment_is_refused_or_changes_the_key() {
        let w = world();
        let (hello, pending) = sender_hello(w.rx.public_bytes(), &w.rx.fingerprint(), Some(&w.tx)).unwrap();
        // 1. A flipped payload byte fails the message hash.
        let mut bad = hello.clone();
        let last = bad[1].len() - 1;
        bad[1][last] ^= 1;
        assert_eq!(assemble(&[Kind::AuthHello], &bad).unwrap_err(), FragError::HashMismatch { kind: Kind::AuthHello });
        // 2. A forger who rebuilds a consistent message (new hash) still changes
        //    the transcript, so the two ends get different keys.
        let mut msg = assemble(&[Kind::AuthHello], &hello).unwrap().message;
        msg[100] ^= 1; // inside ct1
        let mut id = [0u8; 16];
        id.copy_from_slice(&hello[0][4..20]);
        let forged = fragment_with_id(Kind::AuthHello, id, &msg).unwrap();
        let h = assemble(&[Kind::AuthHello], &forged).unwrap();
        let acc = receiver_answer(&w.rx, Some(&w.senders), &h, None).unwrap();
        let reply = assemble(&[Kind::AuthReply], &acc.reply).unwrap();
        let tx = sender_finish(pending, Some(&w.tx), &reply, None).unwrap();
        assert_eq!(talks(&tx, &acc.channel.unwrap()), (false, false));
        // 3. A changed header field (the count) is refused outright.
        let mut bad = hello.clone();
        bad[0][21] = 3;
        assert!(matches!(assemble(&[Kind::AuthHello], &bad), Err(FragError::WrongCount { .. })));
    }

    #[test]
    fn duplicates_gaps_and_oversize_are_refused() {
        let frags = fragment(Kind::Hello, &[9u8; 1600]).unwrap();
        // Duplicate inside one message.
        let mut r = Reassembly::new(&[Kind::Hello]);
        assert_eq!(r.push(&frags[0]), Ok(None));
        assert_eq!(r.push(&frags[0]), Err(FragError::Duplicate { index: 0 }));
        // Gap: only the second fragment ever arrives.
        let mut r = Reassembly::new(&[Kind::Hello]);
        assert_eq!(r.push(&frags[1]), Ok(None));
        assert_eq!(r.gap(), Some(FragError::Gap { kind: Kind::Hello, missing: vec![0], count: 2 }));
        // Oversize: datagram past the limit, claimed length, index past count,
        // a short fragment, and a kind that is not expected here.
        let mut big = frags[0].clone();
        big.push(0);
        assert_eq!(Reassembly::new(&[Kind::Hello]).push(&big), Err(FragError::Oversize { len: MAX_DATAGRAM + 1 }));
        let mut bad = frags[0].clone();
        bad[22..24].copy_from_slice(&5000u16.to_be_bytes());
        assert!(matches!(Reassembly::new(&[Kind::Hello]).push(&bad), Err(FragError::WrongLength { got: 5000, .. })));
        let mut bad = frags[1].clone();
        bad[20] = 2;
        assert_eq!(Reassembly::new(&[Kind::Hello]).push(&bad), Err(FragError::IndexOutOfRange { index: 2, count: 2 }));
        let short = &frags[0][..frags[0].len() - 1];
        assert!(matches!(Reassembly::new(&[Kind::Hello]).push(short), Err(FragError::FragmentSize { index: 0, .. })));
        assert_eq!(Reassembly::new(&[Kind::Reply]).push(&frags[0]), Err(FragError::UnexpectedKind(Kind::Hello)));
        // Two fragments with the same id that disagree.
        let other = fragment_with_id(Kind::Hello, frags[0][4..20].try_into().unwrap(), &[8u8; 1600]).unwrap();
        let mut r = Reassembly::new(&[Kind::Hello]);
        r.push(&frags[0]).unwrap();
        assert_eq!(r.push(&other[1]), Err(FragError::Mismatch { index: 1 }));
        // Every error names what was wrong.
        assert!(FragError::Gap { kind: Kind::Hello, missing: vec![0], count: 2 }.to_string().contains("[0] of 2 never arrived"));
    }

    #[test]
    fn replay_gets_fresh_keys_and_old_datagrams_do_not_open() {
        let w = world();
        for auth in [false, true] {
            let me = auth.then_some(&w.tx);
            let senders = auth.then_some(&w.senders);
            let (hello, pending) = sender_hello(w.rx.public_bytes(), &w.rx.fingerprint(), me).unwrap();
            let mut inbox = Reassembly::new(&[Kind::Hello, Kind::AuthHello]);
            let mut h = None;
            for f in &hello {
                h = inbox.push(f).unwrap().or(h);
            }
            let h = h.unwrap();
            let acc = receiver_answer(&w.rx, senders, &h, None).unwrap();
            let reply = assemble(&[reply_kind(&pending)], &acc.reply).unwrap();
            let tx = sender_finish(pending, me, &reply, None).unwrap();
            let recorded = seal_chunk(&tx, 1, b"secret file part").unwrap();
            assert!(open_chunk(acc.channel.as_ref().unwrap(), &recorded).is_some());
            // The same reassembly refuses the replayed fragments outright.
            assert_eq!(inbox.push(&hello[0]), Err(FragError::Duplicate { index: 0 }));
            // A fresh one accepts them, but the receiver's new one-time key
            // means a different session: the recorded chunk does not open.
            let h2 = assemble(&[Kind::Hello, Kind::AuthHello], &hello).unwrap();
            let acc2 = receiver_answer(&w.rx, senders, &h2, None).unwrap();
            assert!(open_chunk(acc2.channel.as_ref().unwrap(), &recorded).is_none());
        }
    }

    #[test]
    fn old_768_only_peers_are_refused_with_a_clear_error() {
        // Receiver side: both old handshakes are recognised.
        let old_rx = KemKeypair::generate();
        let (ct_msg, _) = blast::sender_begin(&old_rx.public_bytes(), &old_rx.fingerprint()).unwrap();
        assert_eq!(legacy_handshake(&ct_msg), Some(LEGACY_SENDER));
        let old_tx = KemKeypair::generate();
        let (ah, _) = blast::auth_sender_begin(&old_tx, &old_rx.public_bytes(), &old_rx.fingerprint()).unwrap();
        assert_eq!(legacy_handshake(&ah), Some(LEGACY_SENDER));
        assert_eq!(legacy_handshake(&public_key_fragments(&HybridKeypair::generate())[0]), None);
        // Sender side: an old receiver's 1184-byte key.
        let old_pk = old_rx.public_bytes();
        assert!(legacy_public_key_reply(&old_pk));
        assert!(!legacy_public_key_reply(&public_key_fragments(&HybridKeypair::generate())[0]));
        assert_eq!(sender_hello(&old_pk, &[0; 32], None).err(), Some(LEGACY_RECEIVER));
        assert!(LEGACY_RECEIVER.contains("ML-KEM-768") && LEGACY_SENDER.contains("ML-KEM-768"));
        // An old 1184-byte .pub in the pin folder is listed, not pinned.
        let dir = std::env::temp_dir().join(format!("qfltl-hybrid-pins-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        fs::write(dir.join("old.pub"), &old_pk).unwrap();
        fs::write(dir.join("new.pub"), HybridKeypair::generate().public_bytes()).unwrap();
        let keys = load_sender_keys(&dir).unwrap();
        assert_eq!((keys.senders.len(), keys.legacy.len()), (1, 1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_mismatch_and_wrong_pin_are_named() {
        let w = world();
        let (hello, _) = sender_hello(w.rx.public_bytes(), &w.rx.fingerprint(), None).unwrap();
        let h = assemble(&[Kind::Hello], &hello).unwrap();
        assert!(receiver_answer(&w.rx, Some(&w.senders), &h, None).err().unwrap().contains("QFLTL_AUTH=1"));
        let (hello, _) = sender_hello(w.rx.public_bytes(), &w.rx.fingerprint(), Some(&w.tx)).unwrap();
        let h = assemble(&[Kind::AuthHello], &hello).unwrap();
        assert!(receiver_answer(&w.rx, None, &h, None).err().unwrap().contains("QFLTL_SENDER_KEYS"));
        assert!(sender_hello(w.rx.public_bytes(), &[1; 32], None).err().unwrap().contains("re-pin"));
    }

    #[test]
    fn identity_comes_from_the_seed_and_inbox_reports_gaps() {
        let seed_kp = KemKeypair::generate();
        let a = identity_from_seed(&seed_kp);
        let b = identity_from_seed(&KemKeypair::from_seed_bytes(&seed_kp.seed_bytes()).unwrap());
        assert_eq!(a.public_bytes(), b.public_bytes());
        assert_ne!(a.public_bytes(), identity_from_seed(&KemKeypair::generate()).public_bytes());

        let t0 = Instant::now();
        let mut inbox: Inbox<u8> = Inbox::new(&[Kind::Hello], 2, FRAGMENT_TIMEOUT);
        let f1 = fragment(Kind::Hello, &[1u8; 1600]).unwrap();
        let f2 = fragment(Kind::Hello, &[2u8; 1600]).unwrap();
        // Two peers interleaved both complete.
        assert_eq!(inbox.push(1, &f1[0], t0), Ok(None));
        assert_eq!(inbox.push(2, &f2[0], t0), Ok(None));
        assert!(inbox.push(1, &f1[1], t0).unwrap().is_some());
        assert!(inbox.push(2, &f2[1], t0).unwrap().is_some());
        // A half message expires as a named gap.
        let f3 = fragment(Kind::Hello, &[3u8; 1600]).unwrap();
        inbox.push(3, &f3[1], t0).unwrap();
        let gaps = inbox.expire(t0 + FRAGMENT_TIMEOUT);
        assert_eq!(gaps, vec![(3, FragError::Gap { kind: Kind::Hello, missing: vec![0], count: 2 })]);
    }
}
