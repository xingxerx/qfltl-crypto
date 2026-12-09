# qfltl-crypto

Post-quantum file sealing and link encryption in Rust, from the QFLTL project.

- **Triple seal** (`seal2`, `seal3`): X25519 + ML-KEM-1024 hybrid key agreement,
  optional pre-shared key, HKDF-SHA384, AES-256-GCM. Format v3 streams in 1 MiB
  pieces with a counter nonce and a last-piece flag, so files of any size seal in
  flat memory and truncation, reordering or repeated pieces fail to open.
- **qfltl-seal** tool: `keygen`, `seal`, `open`, stdin/stdout with `-`, and optional
  zstd inside the seal (`--features zstd`).
- **Hybrid link** (`blast_hybrid`, `SecureChannel::from_hybrid`): a fresh
  X25519 + ML-KEM-1024 handshake every session, counter nonces, replay and reorder
  rejection.
- **Seed backup** (`seedbackup`): k-of-n Shamir split of a 64-byte seed, using the
  bundled `qfltl-it` crate (Shamir, one-time pad, Wegman-Carter MAC).

```powershell
cargo build --release --bin qfltl-seal --features zstd
cargo test --workspace --features zstd
```

## Status

- Not reviewed by anyone outside the project yet. Do not rely on it for anything
  you cannot afford to lose until it has been.
- Not FIPS 140-3 validated. The ML-KEM implementation is the RustCrypto `ml-kem`
  crate.
- The older ML-KEM-768 path (seal v1, blast v1) is kept for reading old files and
  links. New work should use the hybrid modules.

Found a problem? Open an issue, or for anything security-sensitive email the
author through the GitHub profile instead of filing it in public.

## License

`qfltl-crypto` is Apache-2.0 (see `LICENSE`). The bundled `qfltl-it` crate is MIT
(see `qfltl-it/LICENSE-MIT`).
