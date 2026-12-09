//! One-time pad with one-time authentication.
//!
//! A one-time pad gives perfect secrecy: ciphertext `c = m XOR p` reveals
//! nothing about `m` to any adversary, however powerful, as long as the pad
//! `p` is uniformly random, as long as the message, and used exactly once.
//! Encryption alone is unauthenticated, so this module pairs it with a
//! [`WcMac`] (a one-time Wegman-Carter MAC): a forger with unbounded power
//! has probability at most `(blocks + 1) / 2^128` of producing a tag that
//! verifies for one attempt, and that bound holds without any hardness
//! assumption. A failed verification consumes nothing, so an attacker may
//! make many attempts; `q` attempts succeed with probability at most
//! `q * (blocks + 1) / 2^128`. That is negligible at any realistic online
//! rate, but it grows with the number of verification attempts you accept, so
//! rate limit failed opens.
//!
//! # The guarantee depends on where the pad came from
//!
//! "Perfect" secrecy holds only if the pad material is truly uniform and
//! unpredictable, was exchanged out of band (for example on physical media),
//! is used once, and is never reconstructed. This crate never generates pad
//! material: [`Pad::from_material`] takes whatever the caller supplies. If you
//! fill it from an operating system CSPRNG, the result is exactly as strong
//! as that generator, which is a computational assumption and not the
//! unconditional guarantee a real one-time pad offers. For the full guarantee
//! use a true random source.
//!
//! # Two directions, fixed slots
//!
//! Pad reuse is the way a one-time pad dies: XOR two ciphertexts made under
//! the same pad bytes and the pad cancels. Two design rules prevent it.
//!
//! * **Two halves.** The material is split into two equal halves and each side
//!   owns one direction: [`Side::A`] transmits with the first half and
//!   receives with the second; [`Side::B`] is the mirror image. The two
//!   directions can never overlap. An odd-length input loses its last byte.
//! * **Fixed slots.** Each half is cut into slots of `32 + slot_payload`
//!   bytes. The first 32 bytes of a slot are that slot's MAC key (point `a`
//!   and mask), the next `slot_payload` bytes are that slot's encryption pad.
//!   A trailing partial slot is unused. One message uses one whole slot, and
//!   the slot index is the only thing a frame can name. Because slots are
//!   fixed and disjoint, one frame's MAC key can never be read out of another
//!   frame's encryption pad, however the frames are chosen or forged. (An
//!   earlier variable-length layout let an attacker who knew one frame's
//!   plaintext reuse its leaked pad as a MAC key at a nearby offset.)
//!
//! A message longer than `slot_payload` is refused by [`seal`](Pad::seal);
//! split it into chunks. A short message still burns its whole slot.
//!
//! # Frames and cursors
//!
//! A [`SealedMessage`] carries `slot`, the ciphertext and a tag over
//! `slot (8 bytes, big endian) || length (8 bytes, big endian) || ciphertext`,
//! keyed from that slot's MAC key.
//!
//! [`open`](Pad::open) rejects a slot behind the receive cursor (a replay or
//! rewind), a slot beyond the pad, and a ciphertext longer than
//! `slot_payload`; then it verifies the tag with that slot's key; only on
//! success does it advance the receive cursor to `slot + 1`, decrypt, and burn
//! the used slot and every skipped one. A forged or corrupted frame therefore
//! consumes nothing and cannot drain the pad or desynchronize the cursors. A
//! frame that was lost is tolerated: a later frame with a higher slot skips
//! ahead and the skipped slots are burned. Delivery must be in order: a frame
//! that arrives after a later one has been accepted is rejected, and its pad
//! is gone. An attacker who can drop or reorder frames can therefore cost you
//! slots; they cannot forge or read anything.
//!
//! Consumed slots are overwritten with zero in memory as the cursors advance,
//! and the whole pad is zeroized on drop.
//!
//! # What you must do
//!
//! * **Persist the cursors.** A [`Pad`] lives in memory. If the process
//!   restarts and you rebuild it with [`Pad::from_material`], both cursors are
//!   back at zero and the next [`seal`](Pad::seal) reuses a slot that has
//!   already been sent, which breaks secrecy and exposes the MAC key. Rebuild
//!   with [`Pad::resume`] instead.
//! * **Persist `tx_next_slot` durably BEFORE transmitting the frame.** If you
//!   send first and the process dies before the cursor is stored, the restart
//!   reuses the slot. Burning a slot you never sent is harmless; reusing one
//!   is not. Persist [`rx_next_slot`](Pad::rx_next_slot) after each open.
//! * **Give both ends identical inputs.** [`Pad::resume`] cannot detect
//!   different material or a different `slot_payload`: pass exactly the same
//!   material and `slot_payload` on both ends and on every restart. The two
//!   ends must use opposite [`Side`]s, and nothing here can detect two ends
//!   that were both given `Side::A`; such a pair would reuse each other's pad.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Bytes at the start of each slot that hold the MAC key: the 16-byte point
/// `a` and the 16-byte mask.
const KEY_LEN: usize = 32;

/// Largest accepted `slot_payload`, in bytes.
const MAX_SLOT_PAYLOAD: usize = 1 << 20;

/// Carry-less multiply in GF(2^128), reduction polynomial
/// `x^128 + x^7 + x^2 + x + 1`. Branch-free on the operand bits.
fn gf_mul(mut a: u128, mut b: u128) -> u128 {
    let mut p: u128 = 0;
    for _ in 0..128 {
        // if low bit of b is set, xor a into the product
        p ^= a & 0u128.wrapping_sub(b & 1);
        b >>= 1;
        let carry = a >> 127; // 0 or 1
        a <<= 1;
        a ^= 0x87u128 & 0u128.wrapping_sub(carry);
    }
    p
}

/// Polynomial universal hash of `data` under secret point `a` (16 bytes).
///
/// `H = 0; for each 16-byte block B (zero-padded), H = (H ^ B) * a`, then one
/// final block carrying the byte length so messages of different length can
/// never collide by trailing zeros.
fn poly_hash(a: &[u8; 16], data: &[u8]) -> u128 {
    let a = u128::from_be_bytes(*a);
    let mut h: u128 = 0;
    let (blocks, rem) = data.as_chunks::<16>();
    for block in blocks {
        h = gf_mul(h ^ u128::from_be_bytes(*block), a);
    }
    if !rem.is_empty() {
        let mut last = [0u8; 16];
        last[..rem.len()].copy_from_slice(rem);
        h = gf_mul(h ^ u128::from_be_bytes(last), a);
    }
    // length block (bytes), makes the hash injective on length
    h = gf_mul(h ^ (data.len() as u128), a);
    h
}

/// A one-time Wegman-Carter MAC. The key is two one-time 16-byte values: a
/// polynomial-hash point `a` and a pad `mask`. The tag is
/// `poly_hash(a, msg) XOR mask`. Both `a` and `mask` MUST be fresh random for
/// every message; reusing them across messages breaks the guarantee.
pub struct WcMac;

impl WcMac {
    /// Compute the 16-byte tag for `msg`.
    pub fn tag(a: &[u8; 16], mask: &[u8; 16], msg: &[u8]) -> [u8; 16] {
        let h = poly_hash(a, msg);
        let t = h ^ u128::from_be_bytes(*mask);
        t.to_be_bytes()
    }

    /// Verify `tag` against `msg` in constant time.
    pub fn verify(a: &[u8; 16], mask: &[u8; 16], msg: &[u8], tag: &[u8; 16]) -> bool {
        let expect = Self::tag(a, mask, msg);
        expect.ct_eq(tag).into()
    }
}

/// The bytes the tag covers: `slot || length || ciphertext`, the two integers
/// as 8-byte big endian. Binding the slot stops a frame being replayed or
/// re-addressed to a different slot.
fn auth_input(slot: u64, ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    out.extend_from_slice(ciphertext);
    out
}

/// A sealed message: one-time-pad ciphertext, the slot it was made in, and a
/// 16-byte authentication tag. Carries no key material; safe to send over any
/// channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    /// Index of the transmitter's slot used for this frame. Covered by the tag.
    pub slot: u64,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

impl SealedMessage {
    /// Serialize as `[slot: 8 bytes big endian][ciphertext...][16-byte tag]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.ciphertext.len() + 16);
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    /// Parse from `[slot: 8 bytes big endian][ciphertext...][16-byte tag]`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 8 + 16 {
            return Err("sealed message too short for slot and tag");
        }
        let mut slot = [0u8; 8];
        slot.copy_from_slice(&data[..8]);
        let split = data.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&data[split..]);
        Ok(Self {
            slot: u64::from_be_bytes(slot),
            ciphertext: data[8..split].to_vec(),
            tag,
        })
    }
}

/// Which end of the link this pad belongs to. Side A transmits with the first
/// half of the material and receives with the second; side B is the reverse.
/// The two ends of one link must be given opposite sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

/// Pre-shared pad material cut into fixed slots, with a send cursor and a
/// receive cursor over two disjoint halves. Hands out non-overlapping slots,
/// refuses to over-draw, burns consumed slots, and wipes everything on drop.
/// See the module docs for the layout and for what the caller must persist.
pub struct Pad {
    bytes: Zeroizing<Vec<u8>>,
    /// Length of each half.
    half: usize,
    side: Side,
    /// Encryption-pad bytes per slot (the largest message one slot carries).
    slot_payload: usize,
    /// `KEY_LEN + slot_payload`.
    slot_len: usize,
    /// Whole slots per half.
    slots: usize,
    /// Next unused slot in our transmit half.
    tx_next: usize,
    /// Next unconsumed slot in our receive half.
    rx_next: usize,
}

impl Pad {
    /// Wrap pre-shared pad material with both cursors at zero. Use this once,
    /// when the pad is first installed. After a restart use
    /// [`resume`](Self::resume) with the persisted cursors: rebuilding with
    /// this constructor would reuse slots.
    ///
    /// Each half is cut into slots of `32 + slot_payload` bytes; a trailing
    /// partial slot is unused. `slot_payload` must be between 1 byte and
    /// 1 MiB. The bytes must be uniformly random and known only to the two
    /// endpoints, and the two ends must pass the same `slot_payload` and
    /// opposite [`Side`]s. An odd-length input loses its last byte. The
    /// material is wiped if this returns an error.
    pub fn from_material(
        material: Vec<u8>,
        side: Side,
        slot_payload: usize,
    ) -> Result<Self, &'static str> {
        // Take ownership into a zeroizing wrapper first so every error path
        // wipes the material.
        let mut bytes = Zeroizing::new(material);
        if slot_payload == 0 || slot_payload > MAX_SLOT_PAYLOAD {
            return Err("slot_payload must be between 1 byte and 1 MiB");
        }
        if bytes.len() % 2 == 1 {
            if let Some(last) = bytes.last_mut() {
                *last = 0;
            }
            bytes.pop();
        }
        let half = bytes.len() / 2;
        let slot_len = KEY_LEN + slot_payload;
        Ok(Self {
            bytes,
            half,
            side,
            slot_payload,
            slot_len,
            slots: half / slot_len,
            tx_next: 0,
            rx_next: 0,
        })
    }

    /// Rebuild a pad from persisted cursors. Slots already consumed are zeroed
    /// in memory straight away. Errors if a cursor lies beyond its half.
    ///
    /// This cannot detect different material or a different `slot_payload`
    /// from the ones the cursors were recorded against: pass identical values
    /// on both ends and on every restart.
    pub fn resume(
        material: Vec<u8>,
        side: Side,
        slot_payload: usize,
        tx_next_slot: usize,
        rx_next_slot: usize,
    ) -> Result<Self, &'static str> {
        let mut pad = Self::from_material(material, side, slot_payload)?;
        if tx_next_slot > pad.slots || rx_next_slot > pad.slots {
            return Err("cursor lies beyond the pad region");
        }
        pad.tx_next = tx_next_slot;
        pad.rx_next = rx_next_slot;
        let (tb, rb, sl) = (pad.tx_base(), pad.rx_base(), pad.slot_len);
        pad.bytes[tb..tb + tx_next_slot * sl].zeroize();
        pad.bytes[rb..rb + rx_next_slot * sl].zeroize();
        Ok(pad)
    }

    /// The next unused transmit slot. Persist this durably before you send
    /// the frame that uses it.
    pub fn tx_next_slot(&self) -> usize {
        self.tx_next
    }

    /// The next unconsumed receive slot. Persist this after each open.
    pub fn rx_next_slot(&self) -> usize {
        self.rx_next
    }

    /// Whole slots per direction.
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Largest message one slot carries, in bytes.
    pub fn slot_payload(&self) -> usize {
        self.slot_payload
    }

    /// Bytes of pad one slot occupies (`32 + slot_payload`).
    pub fn slot_len(&self) -> usize {
        self.slot_len
    }

    /// Unused slots left to transmit with.
    pub fn tx_slots_remaining(&self) -> usize {
        self.slots - self.tx_next
    }

    /// Unconsumed slots left in the receive direction.
    pub fn rx_slots_remaining(&self) -> usize {
        self.slots - self.rx_next
    }

    fn tx_base(&self) -> usize {
        match self.side {
            Side::A => 0,
            Side::B => self.half,
        }
    }

    fn rx_base(&self) -> usize {
        match self.side {
            Side::A => self.half,
            Side::B => 0,
        }
    }

    /// Absolute byte position of slot `slot` in the half starting at `base`.
    /// The caller has already checked `slot < self.slots`, which keeps the
    /// whole slot inside the buffer.
    fn slot_abs(&self, base: usize, slot: usize) -> usize {
        base + slot * self.slot_len
    }

    /// Copy the 16-byte MAC point and mask stored at absolute position `abs`.
    fn mac_key_at(&self, abs: usize) -> (Zeroizing<[u8; 16]>, Zeroizing<[u8; 16]>) {
        let mut a = Zeroizing::new([0u8; 16]);
        let mut mask = Zeroizing::new([0u8; 16]);
        a.copy_from_slice(&self.bytes[abs..abs + 16]);
        mask.copy_from_slice(&self.bytes[abs + 16..abs + KEY_LEN]);
        (a, mask)
    }

    /// Encrypt and authenticate `msg` in the next unused transmit slot, then
    /// burn that whole slot. Errors, consuming nothing, if `msg` is longer
    /// than `slot_payload` (split it into smaller messages) or if no
    /// transmit slot remains.
    pub fn seal(&mut self, msg: &[u8]) -> Result<SealedMessage, &'static str> {
        if msg.len() > self.slot_payload {
            return Err("message longer than slot_payload; split it into smaller messages");
        }
        if self.tx_next >= self.slots {
            return Err("pad exhausted");
        }
        let slot = self.tx_next;
        let abs = self.slot_abs(self.tx_base(), slot);

        let (a, mask) = self.mac_key_at(abs);
        let enc = &self.bytes[abs + KEY_LEN..abs + KEY_LEN + msg.len()];
        let ciphertext: Vec<u8> = msg.iter().zip(enc).map(|(m, p)| m ^ p).collect();
        let slot_id = slot as u64;
        let tag = WcMac::tag(&a, &mask, &auth_input(slot_id, &ciphertext));

        self.bytes[abs..abs + self.slot_len].zeroize();
        self.tx_next = slot + 1;
        Ok(SealedMessage {
            slot: slot_id,
            ciphertext,
            tag,
        })
    }

    /// Verify and decrypt a frame from the peer.
    ///
    /// Rejects, without consuming anything, a frame whose slot is behind the
    /// receive cursor (replay or rewind), whose slot lies beyond the pad,
    /// whose ciphertext is longer than `slot_payload`, or whose tag does not
    /// verify under that slot's key. Only after the tag verifies does the
    /// receive cursor advance, to `slot + 1`; the used slot and any skipped
    /// slots (frames that were lost) are burned. The plaintext is zeroized
    /// on drop.
    ///
    /// `open` does not report skipped slots. A frame delivered ahead of an
    /// earlier one silently discards the earlier one for good; the only
    /// signal is the jump in [`rx_next_slot`](Self::rx_next_slot). A caller
    /// that must detect loss compares it before and after the call.
    pub fn open(&mut self, sealed: &SealedMessage) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let slot = usize::try_from(sealed.slot).map_err(|_| "slot lies outside the pad")?;
        if slot < self.rx_next {
            return Err("slot is behind the receive cursor (replay or rewind)");
        }
        if slot >= self.slots {
            return Err("slot lies outside the pad");
        }
        let len = sealed.ciphertext.len();
        if len > self.slot_payload {
            return Err("ciphertext longer than slot_payload");
        }
        let base = self.rx_base();
        let abs = self.slot_abs(base, slot);

        let (a, mask) = self.mac_key_at(abs);
        let input = auth_input(sealed.slot, &sealed.ciphertext);
        if !WcMac::verify(&a, &mask, &input, &sealed.tag) {
            return Err("authentication failed");
        }

        let enc = &self.bytes[abs + KEY_LEN..abs + KEY_LEN + len];
        let plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(
            sealed
                .ciphertext
                .iter()
                .zip(enc)
                .map(|(c, p)| c ^ p)
                .collect(),
        );

        // Burn everything from the old cursor to the end of this slot: the
        // skipped (lost) slots and the slot just opened.
        let from = self.slot_abs(base, self.rx_next);
        let to = abs + self.slot_len;
        self.bytes[from..to].zeroize();
        self.rx_next = slot + 1;
        Ok(plaintext)
    }
}

impl Zeroize for Pad {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.half = 0;
        self.slots = 0;
        self.tx_next = 0;
        self.rx_next = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;

    fn random(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        OsRng.fill_bytes(&mut v);
        v
    }

    /// Both ends of one link plus the raw material, `slots` slots per
    /// direction (test-only: real pad material must not come from a software
    /// RNG, see the module docs).
    fn link(slots: usize, payload: usize) -> (Pad, Pad, Vec<u8>) {
        let m = random(2 * slots * (KEY_LEN + payload));
        (
            Pad::from_material(m.clone(), Side::A, payload).unwrap(),
            Pad::from_material(m.clone(), Side::B, payload).unwrap(),
            m,
        )
    }

    #[test]
    fn seal_open_roundtrip() {
        let (mut a, mut b, _) = link(4, 64);
        let msg = b"the 64-byte ml-kem seed would go here in real use";
        let sealed = a.seal(msg).unwrap();
        let got = b.open(&sealed).unwrap();
        assert_eq!(got.as_slice(), msg.as_slice());
    }

    #[test]
    fn both_directions_work_and_interleave() {
        let (mut a, mut b, _) = link(4, 32);
        let a1 = a.seal(b"a to b one").unwrap();
        let b1 = b.seal(b"b to a one").unwrap();
        // each side seals before the other has opened anything
        let a2 = a.seal(b"a to b two").unwrap();
        assert_eq!(b.open(&a1).unwrap().as_slice(), b"a to b one".as_slice());
        assert_eq!(a.open(&b1).unwrap().as_slice(), b"b to a one".as_slice());
        assert_eq!(b.open(&a2).unwrap().as_slice(), b"a to b two".as_slice());
    }

    #[test]
    fn the_two_directions_use_disjoint_halves() {
        // With zero plaintext the ciphertext is the pad itself, so it shows
        // exactly which bytes each side used.
        let (mut a, mut b, m) = link(4, 20);
        let half = 4 * (KEY_LEN + 20);
        let zeros = [0u8; 20];
        let ca = a.seal(&zeros).unwrap();
        let cb = b.seal(&zeros).unwrap();
        assert_eq!((ca.slot, cb.slot), (0, 0));
        assert_eq!(ca.ciphertext, &m[32..52]);
        assert_eq!(cb.ciphertext, &m[half + 32..half + 52]);
        assert_ne!(ca.ciphertext, cb.ciphertext);
    }

    #[test]
    fn frame_layout_matches_the_documented_format() {
        let (mut a, _, m) = link(4, 16);
        let slot_len = KEY_LEN + 16;
        let msg = b"thirteen byte";
        assert_eq!(msg.len(), 13);
        let sealed = a.seal(msg).unwrap();
        // slot 0: key first (a = m[0..16], mask = m[16..32]), then the pad
        let expect_ct: Vec<u8> = msg.iter().zip(&m[32..45]).map(|(x, p)| x ^ p).collect();
        assert_eq!(sealed.slot, 0);
        assert_eq!(sealed.ciphertext, expect_ct);
        let mut input = Vec::new();
        input.extend_from_slice(&0u64.to_be_bytes());
        input.extend_from_slice(&13u64.to_be_bytes());
        input.extend_from_slice(&expect_ct);
        let a_key: [u8; 16] = m[0..16].try_into().unwrap();
        let mask: [u8; 16] = m[16..32].try_into().unwrap();
        assert_eq!(sealed.tag, WcMac::tag(&a_key, &mask, &input));
        // slot 1 starts exactly one slot later
        let second = a.seal(b"abc").unwrap();
        assert_eq!(second.slot, 1);
        let expect2: Vec<u8> = b"abc"
            .iter()
            .zip(&m[slot_len + 32..slot_len + 35])
            .map(|(x, p)| x ^ p)
            .collect();
        assert_eq!(second.ciphertext, expect2);
    }

    #[test]
    fn wire_roundtrip() {
        let (mut a, mut b, _) = link(4, 32);
        let sealed = a.seal(b"wire format check").unwrap();
        let bytes = sealed.to_bytes();
        assert_eq!(bytes.len(), 8 + 17 + 16);
        let parsed = SealedMessage::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, sealed);
        assert_eq!(
            b.open(&parsed).unwrap().as_slice(),
            b"wire format check".as_slice()
        );
    }

    #[test]
    fn from_bytes_rejects_short_input() {
        assert!(SealedMessage::from_bytes(&[]).is_err());
        assert!(SealedMessage::from_bytes(&[0u8; 23]).is_err());
        let min = SealedMessage::from_bytes(&[0u8; 24]).unwrap();
        assert!(min.ciphertext.is_empty());
    }

    #[test]
    fn tampered_ciphertext_is_rejected_and_consumes_nothing() {
        let (mut a, mut b, _) = link(4, 32);
        let mut sealed = a.seal(b"hello there").unwrap();
        let genuine = sealed.clone();
        sealed.ciphertext[0] ^= 0x01;
        assert!(b.open(&sealed).is_err());
        assert_eq!(b.rx_next_slot(), 0);
        // the untouched frame still opens afterwards
        assert_eq!(
            b.open(&genuine).unwrap().as_slice(),
            b"hello there".as_slice()
        );
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let (mut a, mut b, _) = link(4, 32);
        let mut sealed = a.seal(b"hello there").unwrap();
        sealed.tag[0] ^= 0x80;
        assert!(b.open(&sealed).is_err());
        assert_eq!(b.rx_next_slot(), 0);
    }

    #[test]
    fn tampered_slot_field_is_rejected() {
        // The slot index is covered by the tag, and each slot has its own
        // key, so a frame cannot be re-addressed to another slot.
        let (mut a, mut b, _) = link(4, 32);
        let _first = a.seal(b"zero").unwrap();
        let mut second = a.seal(b"one").unwrap();
        assert_eq!(second.slot, 1);
        second.slot = 0;
        assert!(b.open(&second).is_err());
        second.slot = 2;
        assert!(b.open(&second).is_err());
        assert_eq!(b.rx_next_slot(), 0);
    }

    #[test]
    fn forged_frames_consume_nothing_and_do_not_desync() {
        let (mut a, mut b, _) = link(8, 64);
        let genuine = a.seal(b"still readable").unwrap();
        let before = (b.rx_next_slot(), b.rx_slots_remaining());

        let forged = [
            SealedMessage { slot: 0, ciphertext: random(10), tag: [7u8; 16] },
            SealedMessage { slot: 5, ciphertext: random(50), tag: [9u8; 16] },
            // a frame sized to swallow a lot of pad: longer than the slot
            SealedMessage { slot: 0, ciphertext: vec![0u8; 65], tag: [1u8; 16] },
            SealedMessage { slot: 0, ciphertext: vec![0u8; 10_000], tag: [0u8; 16] },
            // outside the pad
            SealedMessage { slot: 8, ciphertext: vec![0u8; 4], tag: [0u8; 16] },
            SealedMessage { slot: u64::MAX, ciphertext: vec![0u8; 4], tag: [0u8; 16] },
        ];
        for f in &forged {
            assert!(b.open(f).is_err());
            assert_eq!((b.rx_next_slot(), b.rx_slots_remaining()), before);
        }
        assert_eq!(
            b.open(&genuine).unwrap().as_slice(),
            b"still readable".as_slice()
        );
    }

    #[test]
    fn leaked_slot_pad_cannot_be_turned_into_a_forged_key() {
        // The review attack. The sender seals a frame F whose plaintext the
        // attacker knows; the attacker drops F and recovers its encryption pad
        // as ciphertext XOR plaintext. In the old variable-length layout that
        // pad could be replayed as the MAC key of a frame at a nearby offset,
        // and a long enough forged frame skipped the cursor arbitrarily far.
        // With fixed slots the leaked bytes are never any slot's MAC key, so
        // no choice of slot, key window, length or ciphertext may be accepted.
        let payload = 64;
        let slots = 8usize;
        let (mut a, mut b, _) = link(slots, payload);
        let known = [0x5au8; 64];
        let f = a.seal(&known).unwrap();
        let leak: Vec<u8> = f
            .ciphertext
            .iter()
            .zip(known.iter())
            .map(|(c, m)| c ^ m)
            .collect();
        assert_eq!(leak.len(), payload);

        let before = (b.rx_next_slot(), b.rx_slots_remaining());
        let mut tried = 0usize;
        for slot in 0..(slots as u64 + 3) {
            // every 32-byte window of the leaked pad used as (a, mask)
            for at in 0..=(payload - KEY_LEN) {
                let ka: [u8; 16] = leak[at..at + 16].try_into().unwrap();
                let km: [u8; 16] = leak[at + 16..at + 32].try_into().unwrap();
                for len in [0usize, 1, 17, 64, 65] {
                    // attacker picks plaintext p_G and sets c = p_G XOR leaked pad
                    let ct: Vec<u8> = (0..len).map(|i| leak[i % payload] ^ 0x77).collect();
                    let tag = WcMac::tag(&ka, &km, &auth_input(slot, &ct));
                    let forged = SealedMessage { slot, ciphertext: ct, tag };
                    assert!(b.open(&forged).is_err(), "accepted: slot {slot} at {at} len {len}");
                    assert_eq!((b.rx_next_slot(), b.rx_slots_remaining()), before);
                    tried += 1;
                }
            }
        }
        assert!(tried > 1000);
        // nothing was consumed, so the genuine frame still opens
        assert_eq!(b.open(&f).unwrap().as_slice(), &known[..]);
    }

    #[test]
    fn replay_is_rejected() {
        let (mut a, mut b, _) = link(4, 32);
        let sealed = a.seal(b"only once").unwrap();
        assert!(b.open(&sealed).is_ok());
        assert!(b.open(&sealed).is_err());
    }

    #[test]
    fn a_lost_frame_is_skipped_and_its_slot_burned() {
        let (mut a, mut b, _) = link(8, 32);
        let slot_len = KEY_LEN + 32;
        let _lost = a.seal(b"one").unwrap();
        let m2 = a.seal(b"two").unwrap();
        let m3 = a.seal(b"three").unwrap();
        // b never saw frames one and two; frame three skips ahead
        assert_eq!(b.open(&m3).unwrap().as_slice(), b"three".as_slice());
        assert_eq!(b.rx_next_slot(), 3);
        // b receives with the first half; slots 0, 1 and 2 are all burned
        assert!(b.bytes[..3 * slot_len].iter().all(|&x| x == 0));
        // the skipped frame can no longer be opened, but the stream goes on
        assert!(b.open(&m2).is_err());
        let m4 = a.seal(b"four").unwrap();
        assert_eq!(b.open(&m4).unwrap().as_slice(), b"four".as_slice());
        assert_eq!(b.rx_next_slot(), 4);
    }

    #[test]
    fn an_older_frame_after_a_newer_one_is_rejected() {
        let (mut a, mut b, _) = link(4, 32);
        let m1 = a.seal(b"first").unwrap();
        let m2 = a.seal(b"second").unwrap();
        assert!(b.open(&m2).is_ok());
        assert!(b.open(&m1).is_err());
    }

    #[test]
    fn a_side_cannot_open_its_own_frames() {
        let m = random(2 * 4 * (KEY_LEN + 32));
        let mut a1 = Pad::from_material(m.clone(), Side::A, 32).unwrap();
        let mut a2 = Pad::from_material(m, Side::A, 32).unwrap();
        let sealed = a1.seal(b"loopback").unwrap();
        assert!(a2.open(&sealed).is_err());
    }

    #[test]
    fn pad_exhaustion_is_an_error_not_a_panic() {
        let (mut a, _, _) = link(2, 8);
        assert!(a.seal(b"hello").is_ok());
        assert!(a.seal(b"world").is_ok());
        assert_eq!(a.seal(b"x").unwrap_err(), "pad exhausted");
        assert_eq!(a.tx_next_slot(), 2);
        assert_eq!(a.tx_slots_remaining(), 0);
        // the receive direction is untouched by sending
        assert_eq!(a.rx_slots_remaining(), 2);
    }

    #[test]
    fn a_message_longer_than_the_slot_is_refused() {
        let (mut a, _, _) = link(4, 16);
        let err = a.seal(&[0u8; 17]).unwrap_err();
        assert!(err.contains("slot_payload"), "unexpected error: {err}");
        // nothing was consumed, and a message of exactly slot_payload fits
        assert_eq!(a.tx_next_slot(), 0);
        assert!(a.seal(&[0u8; 16]).is_ok());
    }

    #[test]
    fn trailing_partial_slot_is_unused_and_odd_length_drops_a_byte() {
        // half = 3 whole slots of 48 bytes plus 10 spare bytes
        let half = 3 * (KEY_LEN + 16) + 10;
        let even = Pad::from_material(random(2 * half), Side::A, 16).unwrap();
        assert_eq!(even.slots(), 3);
        let odd = Pad::from_material(random(2 * half + 1), Side::B, 16).unwrap();
        assert_eq!(odd.slots(), 3);
        assert_eq!(odd.slot_len(), 48);
        assert_eq!(odd.slot_payload(), 16);
    }

    #[test]
    fn slot_payload_bounds_are_enforced() {
        assert!(Pad::from_material(random(100), Side::A, 0).is_err());
        assert!(Pad::from_material(random(100), Side::A, MAX_SLOT_PAYLOAD + 1).is_err());
        // the upper bound itself is accepted; there just is no whole slot yet
        let mut tiny = Pad::from_material(random(100), Side::A, MAX_SLOT_PAYLOAD).unwrap();
        assert_eq!(tiny.slots(), 0);
        assert_eq!(tiny.seal(b"x").unwrap_err(), "pad exhausted");
    }

    #[test]
    fn consumed_slots_are_burned_in_memory() {
        let (mut a, mut b, m) = link(4, 64);
        let slot_len = KEY_LEN + 64;
        let half = 4 * slot_len;
        // a short message still burns its whole slot, including the unused pad
        let sealed = a.seal(b"short").unwrap();
        assert!(a.bytes[..slot_len].iter().all(|&x| x == 0));
        // later slots and the receive half are untouched
        assert_eq!(&a.bytes[slot_len..], &m[slot_len..]);
        b.open(&sealed).unwrap();
        // b receives with the first half, so slot 0 is gone there too
        assert!(b.bytes[..slot_len].iter().all(|&x| x == 0));
        assert_eq!(&b.bytes[half..], &m[half..]);
    }

    #[test]
    fn resume_continues_without_reusing_a_slot() {
        let (mut a, mut b, m) = link(4, 16);
        let zeros = [0u8; 16];
        let s1 = a.seal(&zeros).unwrap();
        let (t, r) = (a.tx_next_slot(), a.rx_next_slot());
        drop(a);

        let mut a2 = Pad::resume(m, Side::A, 16, t, r).unwrap();
        // what was already consumed is gone from memory immediately
        assert!(a2.bytes[..t * a2.slot_len()].iter().all(|&x| x == 0));
        let s2 = a2.seal(&zeros).unwrap();
        assert_eq!(s2.slot as usize, t);
        // zero plaintext exposes the pad: the two frames used different slots
        assert_ne!(s1.ciphertext, s2.ciphertext);
        // and the peer reads both, in order
        assert!(b.open(&s1).is_ok());
        assert!(b.open(&s2).is_ok());
    }

    #[test]
    fn rebuilding_without_resume_reuses_the_slot() {
        // The hazard the docs warn about: a pad rebuilt from the same material
        // restarts at slot zero and repeats itself.
        let m = random(2 * 4 * (KEY_LEN + 16));
        let zeros = [0u8; 16];
        let first = Pad::from_material(m.clone(), Side::A, 16)
            .unwrap()
            .seal(&zeros)
            .unwrap();
        let again = Pad::from_material(m, Side::A, 16).unwrap().seal(&zeros).unwrap();
        assert_eq!(first.ciphertext, again.ciphertext);
        assert_eq!(first.slot, again.slot);
    }

    #[test]
    fn resume_restores_the_receive_cursor_too() {
        let (mut a, mut b, m) = link(4, 32);
        let sealed = a.seal(b"already read").unwrap();
        b.open(&sealed).unwrap();
        let (t, r) = (b.tx_next_slot(), b.rx_next_slot());
        drop(b);
        let mut b2 = Pad::resume(m, Side::B, 32, t, r).unwrap();
        assert!(b2.open(&sealed).is_err(), "replay across a restart");
    }

    #[test]
    fn resume_rejects_cursors_beyond_the_region() {
        let m = random(2 * 4 * (KEY_LEN + 16));
        assert!(Pad::resume(m.clone(), Side::A, 16, 5, 0).is_err());
        assert!(Pad::resume(m.clone(), Side::A, 16, 0, 5).is_err());
        assert!(Pad::resume(m, Side::A, 16, 4, 4).is_ok());
    }

    #[test]
    fn empty_message_roundtrips() {
        let (mut a, mut b, _) = link(2, 8);
        let sealed = a.seal(b"").unwrap();
        assert!(b.open(&sealed).unwrap().is_empty());
    }

    #[test]
    fn mac_detects_single_bit_flip_anywhere() {
        let a = [0x11u8; 16];
        let mask = [0x22u8; 16];
        let msg = random(100);
        let tag = WcMac::tag(&a, &mask, &msg);
        assert!(WcMac::verify(&a, &mask, &msg, &tag));
        for bit in [0usize, 7, 50, 799] {
            let mut m = msg.clone();
            m[bit / 8] ^= 1 << (bit % 8);
            assert!(!WcMac::verify(&a, &mask, &m, &tag), "missed flip at bit {bit}");
        }
    }

    #[test]
    fn gf_mul_is_commutative_and_has_identity() {
        let one = 1u128;
        for (x, y) in [(0x1234u128, 0xABCDu128), (u128::MAX, 2), (7, 7)] {
            assert_eq!(gf_mul(x, y), gf_mul(y, x));
            assert_eq!(gf_mul(x, one), x);
            assert_eq!(gf_mul(x, 0), 0);
        }
    }

    #[test]
    fn gf_mul_known_answers_pin_the_reduction_polynomial() {
        // Computed with a separate implementation (full carry-less product,
        // then long division by x^128 + x^7 + x^2 + x + 1). A wrong reduction
        // constant fails every one of these.
        // x * x^127 = x^128 = x^7 + x^2 + x + 1
        assert_eq!(gf_mul(2, 1u128 << 127), 0x87);
        // x^127 * x^127 = x^254 mod p
        assert_eq!(
            gf_mul(1u128 << 127, 1u128 << 127),
            0xc000_0000_0000_0000_0000_0000_0000_1067
        );
        assert_eq!(
            gf_mul(
                0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210_fedc_ba98_7654_3210
            ),
            0x725c_fee5_3719_bb81_d3fd_5f44_96b8_1a20
        );
    }

    #[test]
    fn wc_mac_known_answer() {
        // Tag computed independently from the definition:
        // H = fold((H ^ block) * a) over zero-padded 16-byte blocks, then one
        // more step with the byte length, tag = H ^ mask.
        let a: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        let mask: [u8; 16] = core::array::from_fn(|i| 0xA0 + i as u8);
        let msg = b"wegman-carter known answer vector";
        assert_eq!(msg.len(), 33);
        let expect: [u8; 16] = [
            0x84, 0x9a, 0x09, 0xff, 0x19, 0x6c, 0x31, 0xb8, 0x02, 0xb7, 0xff, 0x3d, 0x72, 0xfb,
            0x60, 0xa8,
        ];
        assert_eq!(WcMac::tag(&a, &mask, msg), expect);
        // an empty message hashes to zero, so its tag is just the mask
        assert_eq!(WcMac::tag(&a, &mask, b""), mask);
    }

    #[test]
    fn every_slot_key_and_pad_range_matches_the_documented_layout_and_never_overlaps() {
        // The ranges are computed here from the documented layout, not taken
        // from the implementation. Zero plaintext makes the ciphertext equal
        // the slot's pad bytes, and the tag must verify under exactly the
        // slot's own 32-byte key. If the implementation ever let a key range
        // overlap a pad range, one of these comparisons would fail.
        let (slots, payload) = (6usize, 24usize);
        let (mut a, mut b, m) = link(slots, payload);
        let slot_len = KEY_LEN + payload;
        let half = slots * slot_len;
        let zeros = vec![0u8; payload];
        let mut claimed = vec![0u8; m.len()];
        for s in 0..slots {
            for (pad, base) in [(&mut a, 0usize), (&mut b, half)] {
                let f = pad.seal(&zeros).unwrap();
                assert_eq!(f.slot, s as u64);
                let key = base + s * slot_len;
                assert_eq!(f.ciphertext, &m[key + KEY_LEN..key + slot_len]);
                let ka: [u8; 16] = m[key..key + 16].try_into().unwrap();
                let km: [u8; 16] = m[key + 16..key + KEY_LEN].try_into().unwrap();
                assert_eq!(f.tag, WcMac::tag(&ka, &km, &auth_input(f.slot, &f.ciphertext)));
                for c in &mut claimed[key..key + slot_len] {
                    *c += 1;
                }
            }
        }
        // Every claimed byte is claimed exactly once: key and pad ranges of
        // all slots, in both directions, are pairwise disjoint.
        assert!(claimed.iter().all(|&c| c <= 1));
        let total: usize = claimed.iter().map(|&c| c as usize).sum();
        assert_eq!(total, 2 * slots * slot_len);
    }

    #[test]
    fn the_last_slot_opens_and_nothing_after_it_does() {
        let (mut a, mut b, _) = link(3, 16);
        let frames: Vec<_> = (0..3u8).map(|i| a.seal(&[i; 5]).unwrap()).collect();
        assert!(a.seal(b"x").is_err()); // transmit side is exhausted
        // Jump straight to the last slot: the two before it are skipped and burned.
        let got = b.open(&frames[2]).unwrap();
        assert_eq!(got.as_slice(), [2u8; 5].as_slice());
        assert_eq!(b.rx_slots_remaining(), 0);
        assert!(b.open(&frames[2]).is_err());
        assert!(b.open(&frames[0]).is_err());
        assert!(b.open(&frames[1]).is_err());
    }

    #[test]
    fn a_frame_delivered_ahead_of_an_earlier_one_skips_it_and_the_cursor_shows_it() {
        let (mut a, mut b, _) = link(4, 16);
        let f0 = a.seal(b"first").unwrap();
        let f1 = a.seal(b"second").unwrap();
        let before = b.rx_next_slot();
        b.open(&f1).unwrap();
        // The only signal that f0 was skipped is the cursor jump.
        assert_eq!(b.rx_next_slot() - before, 2);
        assert!(b.open(&f0).is_err());
    }
}
