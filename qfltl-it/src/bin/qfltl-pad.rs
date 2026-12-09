//! qfltl-pad: one-time-pad files, the layer no computer can break by computing.
//!
//! ```text
//! qfltl-pad gen DIR --mb N [--slot BYTES]   writes DIR/pad-a.qpad (keep) and DIR/pad-b.qpad (carry by USB)
//! qfltl-pad seal FILE --pad PAD [--out F]   writes FILE.qotp unless --out is given
//! qfltl-pad open FILE --pad PAD [--out F]   writes FILE without .qotp unless --out is given
//! qfltl-pad status PAD
//! ```
//!
//! Rules that keep it safe: move pad-b by hand, never over a network; never
//! copy a pad file back from a backup; a pad is used up as you send.
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qfltl_it::padfile;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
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

fn status_line(p: &Path) -> Result<String, String> {
    let i = padfile::info(p)?;
    Ok(format!(
        "{}: side {:?}, can still send {} bytes and receive {} bytes ({} of {} send slots used)",
        p.display(),
        i.side,
        i.send_bytes_left(),
        i.receive_bytes_left(),
        i.tx_next,
        i.slots_per_direction
    ))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let target = args.get(1).map(PathBuf::from);
    match (cmd, target) {
        ("gen", Some(dir)) => {
            let mb: u64 = flag(&args, "--mb")
                .ok_or("gen needs --mb N (size of the pad in megabytes)")?
                .parse()
                .map_err(|_| "--mb must be a whole number of megabytes".to_string())?;
            let slot: u32 = match flag(&args, "--slot") {
                Some(s) => s.parse().map_err(|_| "--slot must be a number of bytes".to_string())?,
                None => padfile::DEFAULT_SLOT_PAYLOAD,
            };
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let (a, b) = (dir.join("pad-a.qpad"), dir.join("pad-b.qpad"));
            padfile::generate(&a, &b, mb * 1024 * 1024, slot)?;
            println!("{}", status_line(&a)?);
            println!("keep {} on this machine", a.display());
            println!("carry {} to the other machine by hand (USB), then delete it here", b.display());
            println!("never send a pad over a network and never restore one from a backup");
            Ok(())
        }
        ("seal", Some(input)) => {
            let pad = PathBuf::from(flag(&args, "--pad").ok_or("seal needs --pad PAD")?);
            let out = flag(&args, "--out").map(PathBuf::from).unwrap_or_else(|| {
                let mut s = input.clone().into_os_string();
                s.push(".qotp");
                s.into()
            });
            if out.exists() {
                return Err(format!("{}: already exists (refusing to overwrite)", out.display()));
            }
            let sealed = padfile::seal(&pad, &read(&input)?)?;
            write_new(&out, &sealed)?;
            println!("sealed {}", out.display());
            println!("{}", status_line(&pad)?);
            Ok(())
        }
        ("open", Some(input)) => {
            let pad = PathBuf::from(flag(&args, "--pad").ok_or("open needs --pad PAD")?);
            let out = flag(&args, "--out").map(PathBuf::from).unwrap_or_else(|| input.with_extension(""));
            if out.exists() {
                return Err(format!("{}: already exists (refusing to overwrite)", out.display()));
            }
            let plain = padfile::open(&pad, &read(&input)?)?;
            write_new(&out, &plain)?;
            println!("opened {}", out.display());
            Ok(())
        }
        ("status", Some(pad)) => {
            println!("{}", status_line(&pad)?);
            Ok(())
        }
        _ => Err("usage: qfltl-pad gen DIR --mb N [--slot BYTES] | seal FILE --pad PAD [--out F] | open FILE --pad PAD [--out F] | status PAD".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qfltl-pad: {e}");
            ExitCode::FAILURE
        }
    }
}
