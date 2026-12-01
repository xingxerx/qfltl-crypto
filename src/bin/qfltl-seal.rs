//! qfltl-seal: encrypt files to a recipient key before they leave the machine.
//!
//! ```text
//! qfltl-seal keygen DIR [--legacy]        writes DIR/seal.pub and DIR/seal.key (DPAPI-wrapped on Windows)
//! qfltl-seal pskgen FILE                  writes a new 32-byte pre-shared key (carry it by hand, never over the network)
//! qfltl-seal seal FILE --to PUB [--psk PSK] [--out F]   writes FILE.qfls unless --out is given
//! qfltl-seal open FILE --key KEY [--psk PSK] [--out F]  writes FILE without .qfls unless --out is given
//! qfltl-seal fingerprint PUB
//! ```
//!
//! Two formats, picked from the key or file itself, never guessed:
//! v2 "triple seal" (X25519 + ML-KEM-1024 + optional pre-shared key) is what
//! `keygen` makes now; v1 (ML-KEM-768 alone) keys and files keep working, and
//! `keygen --legacy` still makes a v1 key for tools that have not moved yet.
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qfltl_crypto::{fingerprint, keystore, seal, seal2, KemKeypair, PUBLIC_KEY_LEN};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn flag(args: &[String], name: &str) -> Option<PathBuf> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(PathBuf::from)
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_new(p: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|e| format!("{}: {e} (refusing to overwrite)", p.display()))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", p.display()))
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
            "{}: not a seal public key: {n} bytes (v2 is {} bytes, v1 is {PUBLIC_KEY_LEN})",
            p.display(),
            seal2::PUBLIC_LEN
        )),
    }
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
                println!("v2 key (X25519 + ML-KEM-1024), fingerprint {}", hex(&kp.fingerprint()));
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
            let out = flag(&args, "--out").unwrap_or_else(|| {
                let mut s = input.clone().into_os_string();
                s.push(".qfls");
                s.into()
            });
            let public = read(&to)?;
            let (v2, fp) = pub_fingerprint(&to, &public)?;
            let psk = load_psk(&args)?;
            let sealed = if v2 {
                seal2::seal(&public, psk.as_deref(), &read(&input)?).map_err(String::from)?
            } else if psk.is_some() {
                return Err(format!(
                    "{}: this is a v1 key, which cannot use a pre-shared key; make a v2 key with `qfltl-seal keygen DIR`",
                    to.display()
                ));
            } else {
                seal::seal(&public, &read(&input)?).map_err(String::from)?
            };
            write_new(&out, &sealed)?;
            let kind = match (v2, psk.is_some()) {
                (true, true) => "v2, pre-shared key required to open",
                (true, false) => "v2",
                _ => "v1",
            };
            println!("sealed {} for {} ({kind})", out.display(), hex(&fp));
            Ok(())
        }
        ("open", Some(input)) => {
            let key = flag(&args, "--key").ok_or("open needs --key KEY")?;
            let out = flag(&args, "--out").unwrap_or_else(|| input.with_extension(""));
            let sealed = read(&input)?;
            let seed = load_seed(&key)?;
            let psk = load_psk(&args)?;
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
            write_new(&out, &plain)?;
            println!("opened {}", out.display());
            Ok(())
        }
        ("fingerprint", Some(p)) => {
            println!("{}", hex(&pub_fingerprint(&p, &read(&p)?)?.1));
            Ok(())
        }
        _ => Err("usage: qfltl-seal keygen DIR [--legacy] | pskgen FILE | seal FILE --to PUB [--psk PSK] [--out F] | open FILE --key KEY [--psk PSK] [--out F] | fingerprint PUB".into()),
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
