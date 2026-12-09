//! qfltl-seal: encrypt files to a recipient key before they leave the machine.
//!
//! ```text
//! qfltl-seal keygen DIR [--legacy]        writes DIR/seal.pub and DIR/seal.key (DPAPI-wrapped on Windows)
//! qfltl-seal pskgen FILE                  writes a new 32-byte pre-shared key (carry it by hand, never over the network)
//! qfltl-seal seal FILE|- --to PUB [--psk PSK] [--out F|-] [--zstd] [--v2]
//!                                         writes FILE.qfls unless --out is given; - is stdin / stdout
//! qfltl-seal open FILE|- --key KEY [--psk PSK] [--out F|-]
//!                                         writes FILE without .qfls unless --out is given
//! qfltl-seal fingerprint PUB
//! ```
//!
//! Formats, picked from the key or file itself, never guessed:
//! v3 "streaming triple seal" ([`seal3`]) is what `seal` writes with a v2 key:
//! the v2 triple seal (X25519 + ML-KEM-1024 + optional pre-shared key) with
//! the body in numbered 1 MiB pieces, so any size works in a few MB of memory
//! and through a pipe. `--v2` still writes a whole-file v2 seal (2 GiB limit).
//! v2 and v1 (ML-KEM-768 alone) files keep opening; `keygen --legacy` still
//! makes a v1 key for tools that have not moved yet.
//!
//! `--zstd` compresses before sealing (v3 only; the file says so, so `open`
//! decompresses by itself). Encrypted data does not compress, so this is the
//! only place compression can happen. Needs the tool built with `--features zstd`.
//!
//! Opening to a file writes FILE.part and renames it only when every piece
//! checks out, so a changed or cut-short file never leaves output behind.
//! Opening to stdout (`--out -`) streams pieces as they check out; on failure
//! the exit code is nonzero and the reader must discard what it got.
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qfltl_crypto::{fingerprint, keystore, seal, seal2, seal3, KemKeypair, PUBLIC_KEY_LEN};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn flag(args: &[String], name: &str) -> Option<PathBuf> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(PathBuf::from)
}

fn is_dash(p: &Path) -> bool {
    p.as_os_str() == "-"
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_new(p: &Path, data: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|e| format!("{}: {e} (refusing to overwrite)", p.display()))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", p.display()))
}

/// Status lines go to stderr when stdout carries data.
fn say(to_stdout_data: bool, msg: String) {
    if to_stdout_data {
        eprintln!("{msg}");
    } else {
        println!("{msg}");
    }
}

fn load_seed(p: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let blob = read(p)?;
    if keystore::AVAILABLE {
        keystore::unprotect(&blob).map_err(|e| format!("{}: cannot unwrap key: {e}", p.display()))
    } else {
        Ok(zeroize::Zeroizing::new(blob))
    }
}

fn wrap_seed(seed: &[u8]) -> Result<Vec<u8>, String> {
    if keystore::AVAILABLE {
        keystore::protect(seed).map_err(|e| e.to_string())
    } else {
        eprintln!("warning: no DPAPI on this platform; seal.key holds the raw seed, keep it owner-only");
        Ok(seed.to_vec())
    }
}

fn load_psk(args: &[String]) -> Result<Option<zeroize::Zeroizing<[u8; seal2::PSK_LEN]>>, String> {
    let Some(p) = flag(args, "--psk") else { return Ok(None) };
    let raw = zeroize::Zeroizing::new(read(&p)?);
    let key: [u8; seal2::PSK_LEN] = raw[..].try_into().map_err(|_| {
        format!("{}: a pre-shared key must be exactly 32 bytes, this file is {}", p.display(), raw.len())
    })?;
    Ok(Some(zeroize::Zeroizing::new(key)))
}

/// Which format a public key is for, from its length.
fn pub_fingerprint(p: &Path, public: &[u8]) -> Result<(bool, [u8; 32]), String> {
    match public.len() {
        seal2::PUBLIC_LEN => Ok((true, seal2::fingerprint(public))),
        PUBLIC_KEY_LEN => Ok((false, fingerprint(public))),
        n => Err(format!(
            "{}: not a seal public key: {n} bytes (v2/v3 is {} bytes, v1 is {PUBLIC_KEY_LEN})",
            p.display(),
            seal2::PUBLIC_LEN
        )),
    }
}

fn open_input(p: &Path) -> Result<Box<dyn Read>, String> {
    if is_dash(p) {
        Ok(Box::new(BufReader::with_capacity(1 << 20, io::stdin())))
    } else {
        let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(Box::new(BufReader::with_capacity(1 << 20, f)))
    }
}

#[cfg(feature = "zstd")]
fn zstd_reader(r: Box<dyn Read>) -> Result<Box<dyn Read>, String> {
    let enc = zstd::stream::read::Encoder::new(r, 3).map_err(|e| format!("starting zstd: {e}"))?;
    Ok(Box::new(enc))
}

#[cfg(not(feature = "zstd"))]
fn zstd_reader(_r: Box<dyn Read>) -> Result<Box<dyn Read>, String> {
    Err("this qfltl-seal was built without zstd; rebuild with --features zstd".into())
}

#[cfg(feature = "zstd")]
fn zstd_writer<'a>(w: &'a mut dyn Write) -> Result<Box<dyn Write + 'a>, String> {
    let dec = zstd::stream::write::Decoder::new(w).map_err(|e| format!("starting zstd: {e}"))?;
    Ok(Box::new(dec))
}

#[cfg(not(feature = "zstd"))]
fn zstd_writer<'a>(_w: &'a mut dyn Write) -> Result<Box<dyn Write + 'a>, String> {
    Err("this file is zstd-compressed and this qfltl-seal was built without zstd; rebuild with --features zstd".into())
}

fn part_path(out: &Path) -> PathBuf {
    let mut s = out.as_os_str().to_owned();
    s.push(".part");
    PathBuf::from(s)
}

/// Run `body` against an output: stdout, or OUT.part renamed to OUT only on
/// success (removed on failure). Refuses to overwrite OUT or a stale OUT.part.
fn with_output<T>(
    out: &Path,
    body: impl FnOnce(&mut dyn Write) -> Result<T, String>,
) -> Result<T, String> {
    if is_dash(out) {
        let stdout = io::stdout();
        let mut w = BufWriter::with_capacity(1 << 20, stdout.lock());
        let r = body(&mut w)?;
        w.flush().map_err(|e| format!("stdout: {e}"))?;
        return Ok(r);
    }
    if out.exists() {
        return Err(format!("{}: already exists (refusing to overwrite)", out.display()));
    }
    let part = part_path(out);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part)
        .map_err(|e| format!("{}: {e} (a stale .part from an earlier failure? remove it)", part.display()))?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let result = body(&mut w).and_then(|r| {
        let f = w.into_inner().map_err(|e| format!("{}: {}", part.display(), e.error()))?;
        f.sync_all().map_err(|e| format!("{}: {e}", part.display()))?;
        drop(f);
        std::fs::rename(&part, out).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(r)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let target = args.get(1).map(PathBuf::from);
    match (cmd, target) {
        ("keygen", Some(dir)) => {
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            if args.iter().any(|a| a == "--legacy") {
                let kp = KemKeypair::generate();
                let seed = zeroize::Zeroizing::new(kp.seed_bytes());
                write_new(&dir.join("seal.key"), &wrap_seed(&seed)?)?;
                write_new(&dir.join("seal.pub"), &kp.public_bytes())?;
                println!("v1 key (ML-KEM-768 alone), fingerprint {}", hex(&kp.fingerprint()));
            } else {
                let kp = seal2::HybridKeypair::generate();
                write_new(&dir.join("seal.key"), &wrap_seed(&kp.seed_bytes())?)?;
                write_new(&dir.join("seal.pub"), kp.public_bytes())?;
                println!("v2 key (X25519 + ML-KEM-1024, seals as v3), fingerprint {}", hex(&kp.fingerprint()));
            }
            Ok(())
        }
        ("pskgen", Some(file)) => {
            use rand::RngCore;
            let mut psk = zeroize::Zeroizing::new([0u8; seal2::PSK_LEN]);
            rand::rngs::OsRng.fill_bytes(&mut psk[..]);
            write_new(&file, &psk[..])?;
            println!("wrote {}: copy it to the other machine by hand (USB), never over the network", file.display());
            Ok(())
        }
        ("seal", Some(input)) => {
            let to = flag(&args, "--to").ok_or("seal needs --to PUB")?;
            let out = match flag(&args, "--out") {
                Some(o) => o,
                None if is_dash(&input) => return Err("sealing stdin needs --out FILE or --out -".into()),
                None => {
                    let mut s = input.clone().into_os_string();
                    s.push(".qfls");
                    s.into()
                }
            };
            let public = read(&to)?;
            let (hybrid, fp) = pub_fingerprint(&to, &public)?;
            let psk = load_psk(&args)?;
            let force_v2 = args.iter().any(|a| a == "--v2");
            let zstd = args.iter().any(|a| a == "--zstd");
            let stdout_data = is_dash(&out);
            if zstd && (force_v2 || !hybrid) {
                return Err("--zstd needs a v3 seal (a v2 key, without --v2)".into());
            }
            if hybrid && !force_v2 {
                let mut r = open_input(&input)?;
                let n = if zstd {
                    let mut z = zstd_reader(r)?;
                    with_output(&out, |w| seal3::seal_with(&public, psk.as_deref(), true, &mut z, w))?
                } else {
                    with_output(&out, |w| seal3::seal(&public, psk.as_deref(), &mut r, w))?
                };
                let kind = match (psk.is_some(), zstd) {
                    (true, true) => "v3 zstd, pre-shared key required to open",
                    (true, false) => "v3, pre-shared key required to open",
                    (false, true) => "v3 zstd",
                    (false, false) => "v3",
                };
                let what = if zstd { "compressed bytes" } else { "bytes" };
                say(stdout_data, format!("sealed {} ({n} {what}) for {} ({kind})", out.display(), hex(&fp)));
                return Ok(());
            }
            if is_dash(&input) {
                return Err("v1 and --v2 seals hold the whole file in memory and need a FILE, not stdin".into());
            }
            let sealed = if hybrid {
                seal2::seal(&public, psk.as_deref(), &read(&input)?).map_err(String::from)?
            } else if psk.is_some() {
                return Err(format!(
                    "{}: this is a v1 key, which cannot use a pre-shared key; make a v2 key with `qfltl-seal keygen DIR`",
                    to.display()
                ));
            } else {
                seal::seal(&public, &read(&input)?).map_err(String::from)?
            };
            with_output(&out, |w| w.write_all(&sealed).map_err(|e| format!("{}: {e}", out.display())))?;
            let kind = match (hybrid, psk.is_some()) {
                (true, true) => "v2, pre-shared key required to open",
                (true, false) => "v2",
                _ => "v1",
            };
            say(stdout_data, format!("sealed {} for {} ({kind})", out.display(), hex(&fp)));
            Ok(())
        }
        ("open", Some(input)) => {
            let key = flag(&args, "--key").ok_or("open needs --key KEY")?;
            let out = match flag(&args, "--out") {
                Some(o) => o,
                None if is_dash(&input) => return Err("opening stdin needs --out FILE or --out -".into()),
                None => input.with_extension(""),
            };
            let stdout_data = is_dash(&out);
            let seed = load_seed(&key)?;
            let psk = load_psk(&args)?;
            let mut r = open_input(&input)?;
            let mut head = vec![0u8; seal3::HEADER_LEN];
            let mut got = 0;
            while got < head.len() {
                match r.read(&mut head[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(format!("{}: {e}", input.display())),
                }
            }
            let mut r = io::Cursor::new(head[..got].to_vec()).chain(r);
            if seal3::is_v3(&head[..got]) {
                let kp = seal2::HybridKeypair::from_seed_bytes(&seed).map_err(|e| {
                    format!("{}: {e} (this file is v3; is --key a v1 key?)", key.display())
                })?;
                // The flag is checked for real by seal3::open (it is bound into the key).
                let zstd = seal3::header_flags(&head[..got]).is_some_and(|f| f & seal3::FLAG_ZSTD != 0);
                let n = with_output(&out, |w| {
                    if zstd {
                        let mut d = zstd_writer(w)?;
                        let n = seal3::open(&kp, psk.as_deref(), &mut r, &mut d)?;
                        d.flush().map_err(|e| format!("finishing zstd: {e}"))?;
                        Ok(n)
                    } else {
                        seal3::open(&kp, psk.as_deref(), &mut r, w)
                    }
                })?;
                let kind = if zstd { "v3 zstd, decompressed" } else { "v3" };
                say(stdout_data, format!("opened {} ({n} sealed bytes, {kind})", out.display()));
                return Ok(());
            }
            let mut sealed = Vec::new();
            r.read_to_end(&mut sealed).map_err(|e| format!("{}: {e}", input.display()))?;
            let plain = if seal2::is_v2(&sealed) {
                let kp = seal2::HybridKeypair::from_seed_bytes(&seed).map_err(|e| {
                    format!("{}: {e} (this file is v2; is --key a v1 key?)", key.display())
                })?;
                seal2::open(&kp, psk.as_deref(), &sealed).map_err(String::from)?
            } else {
                if psk.is_some() {
                    return Err(format!("{}: this is a v1 file, which never uses a pre-shared key", input.display()));
                }
                let kp = KemKeypair::from_seed_bytes(&seed).map_err(|e| {
                    format!("{}: {e} (this file is v1; is --key a v2 key?)", key.display())
                })?;
                seal::open(&kp, &sealed).map_err(String::from)?
            };
            with_output(&out, |w| w.write_all(&plain).map_err(|e| format!("{}: {e}", out.display())))?;
            say(stdout_data, format!("opened {}", out.display()));
            Ok(())
        }
        ("fingerprint", Some(p)) => {
            println!("{}", hex(&pub_fingerprint(&p, &read(&p)?)?.1));
            Ok(())
        }
        _ => Err("usage: qfltl-seal keygen DIR [--legacy] | pskgen FILE | seal FILE|- --to PUB [--psk PSK] [--out F|-] [--zstd] [--v2] | open FILE|- --key KEY [--psk PSK] [--out F|-] | fingerprint PUB".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qfltl-seal: {e}");
            ExitCode::FAILURE
        }
    }
}
