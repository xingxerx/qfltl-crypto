//! Information-theoretic fallback layer for QFLTL.
//!
//! Everything in the rest of QFLTL (ML-KEM-768, AES-256-GCM, HKDF-SHA256)
//! is *computationally* secure: it is safe only because certain problems are
//! believed hard. If P = NP in the strong, constructive sense, one-way
//! functions do not exist, and every one of those layers falls at once.
//!
//! The mathematics in this crate does not depend on any such assumption: its
//! constructions are information-theoretic, so their proofs hold against an
//! adversary with unbounded computing power. That is the sense in which they
//! would survive a P = NP world. It is a statement about the mathematics, not
//! a blanket promise about this implementation; the section below says what it
//! depends on. The power is bought at a price, and the price is the whole
//! reason the rest of QFLTL exists:
//!
//! * [`shamir`] splits a secret into `n` shares so that any `k` of them
//!   rebuild it and any `k - 1` reveal *nothing* (not "nothing feasible",
//!   nothing), provided the randomness used to split is truly uniform. Cost:
//!   the secret must be split and the shares distributed.
//! * [`otp`] is a one-time pad with a one-time authentication tag.
//!   Confidentiality is perfect only with a truly random pad that is used
//!   once. Authentication is information-theoretic with a bounded forgery
//!   probability, about `(L + 1) / 2^128` per attempt for an `L`-block
//!   message, so many attempts add up. Cost: the pad must be as long as the
//!   message (rounded up to a fixed slot), pre-shared over a physical channel,
//!   and used exactly once.
//!
//! # What the guarantees depend on
//!
//! The proofs are unconditional. The randomness feeding them is not
//! automatically so. Both constructions are information-theoretic only if
//! their random inputs are truly uniform and unpredictable. In this crate the
//! randomness comes from the operating system CSPRNG, so the practical
//! strength is that of the OS random generator, not that of an unbounded
//! adversary's best attack.
//!
//! * [`shamir::split`] draws its polynomial coefficients from the operating
//!   system CSPRNG (`OsRng`), a computational construction and not a physical
//!   entropy source. As implemented, a split is only as strong as the OS
//!   random generator. [`shamir::split_with_rng`] accepts a true random
//!   source if you have one.
//! * [`Pad`] never generates pad material; the caller supplies it. For a real
//!   one-time pad it must come from a true random source, be exchanged out of
//!   band, be used once, and never be reconstructed. Pad material filled from
//!   a software RNG is only as strong as that RNG.
//! * [`shamir::combine`] does not authenticate: a tampered share, shares from
//!   two different splits, or too few shares all return plausible bytes. The
//!   caller must verify the recovered secret (for an identity seed, compare
//!   the fingerprint of the rebuilt public key).
//! * A [`Pad`] must have its slot cursors persisted (the transmit cursor
//!   durably BEFORE the frame is sent) and restored with [`Pad::resume`], or a
//!   restart reuses a slot. Both ends must be given identical material and
//!   `slot_payload` and opposite [`Side`]s; nothing here can detect a mistake.
//!   See the [`otp`] docs.
//!
//! What this crate deliberately does NOT try to do: protect bulk traffic. A
//! one-time pad long enough for a file transfer is a file transfer of its
//! own. The honest scope is small, high-value, long-lived secrets: the
//! ML-KEM seed, root keys, recovery material. Split those with [`shamir`]
//! across your machines today (a real gain even if P != NP, since no single
//! machine then holds a recoverable key), and reserve [`otp`] for the
//! handful of secrets you can afford to pre-share pad for.
//!
//! A caveat worth stating plainly: a proof that P = NP could be
//! non-constructive, or give an algorithm with an astronomical constant or
//! exponent, in which case the computational layers remain safe in practice
//! and this crate is never needed. It is insurance against the worst case,
//! not a prediction that the worst case arrives.

#![forbid(unsafe_code)]

pub mod otp;
pub mod padfile;
pub mod shamir;

pub use otp::{Pad, SealedMessage, Side, WcMac};
pub use shamir::Share;
