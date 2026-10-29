//! Secrets at rest: Windows DPAPI (Data Protection API) wrapping.
//!
//! On Windows a secret can be wrapped in user scope with `CryptProtectData`:
//! only the same Windows user on the same machine can unwrap it, so a copied
//! or backed-up file leaks nothing. That defends the file against being
//! copied. It does not defend against code already running as the same user,
//! which can call the unwrap itself.
//!
//! This is the same pattern (and the same `windows-sys` calls) as the
//! identity store in ductei-sync and the signing-key store in ductei-mcp,
//! kept here once so every QFLTL consumer can share one implementation.
//!
//! Off Windows there is no equivalent in this crate: [`AVAILABLE`] is false
//! and callers keep their owner-only (0600) file instead.

use std::io;
use zeroize::Zeroizing;

/// True when [`protect`] / [`unprotect`] work on this platform.
pub const AVAILABLE: bool = cfg!(windows);

/// Wrap `secret` so only this user on this machine can unwrap it.
pub fn protect(secret: &[u8]) -> io::Result<Vec<u8>> {
    imp::protect(secret)
}

/// Unwrap a blob made by [`protect`]. The result is zeroized on drop.
pub fn unprotect(wrapped: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    imp::unprotect(wrapped)
}

#[cfg(windows)]
mod imp {
    use std::io;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroizing;

    fn blob_of(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        let len = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "secret too large for DPAPI"))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr() as *mut u8,
        })
    }

    fn os_err(what: &str) -> io::Error {
        io::Error::other(format!("{what}: {}", io::Error::last_os_error()))
    }

    /// Copy the OS-allocated output into a Rust-owned buffer, overwrite the
    /// OS copy, and free it.
    fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        // An empty or null result has nothing to copy. `from_raw_parts` with a
        // null pointer is undefined behavior even for a zero length, so never
        // build a slice from one.
        if out.pbData.is_null() {
            return Zeroizing::new(Vec::new());
        }
        // SAFETY: `pbData` is non-null, and on success DPAPI hands back
        // `cbData` readable bytes there, allocated with LocalAlloc. We copy
        // them, overwrite the original so plaintext does not linger in freed
        // memory, and free it exactly once.
        unsafe {
            let copy = Zeroizing::new(
                std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec(),
            );
            std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
            LocalFree(out.pbData as _);
            copy
        }
    }

    pub fn protect(secret: &[u8]) -> io::Result<Vec<u8>> {
        let input = blob_of(secret)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let desc: Vec<u16> = "qfltl identity\0".encode_utf16().collect();
        // SAFETY: `input` points at `secret` for the duration of the call,
        // `desc` is NUL-terminated, the optional pointers are null, and `out`
        // is a valid blob for DPAPI to fill.
        let ok = unsafe {
            CryptProtectData(
                &input,
                desc.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(os_err("CryptProtectData failed"));
        }
        let mut wrapped = take(out);
        // A successful wrap always has a header; an empty result means the
        // call did not do what it reported, and an empty "wrapped secret"
        // must never be stored.
        if wrapped.is_empty() {
            return Err(io::Error::other("CryptProtectData returned an empty blob"));
        }
        Ok(std::mem::take(&mut *wrapped))
    }

    pub fn unprotect(wrapped: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let input = blob_of(wrapped)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `protect`; the description out-pointer is null so
        // DPAPI allocates nothing for it.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(os_err(
                "CryptUnprotectData failed (wrapped by another user or machine, or damaged)",
            ));
        }
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use zeroize::Zeroizing;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "DPAPI key store is Windows-only")
    }

    pub fn protect(_: &[u8]) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    pub fn unprotect(_: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        Err(unsupported())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let secret = [0xA5u8; 64];
        let wrapped = protect(&secret).unwrap();
        assert_eq!(&unprotect(&wrapped).unwrap()[..], &secret[..]);
    }

    #[test]
    fn wrapped_blob_does_not_contain_the_secret() {
        let secret: Vec<u8> = (0u8..64).collect();
        let wrapped = protect(&secret).unwrap();
        assert!(wrapped.len() > secret.len());
        assert!(!wrapped.windows(secret.len()).any(|w| w == secret.as_slice()));
    }

    #[test]
    fn damaged_or_foreign_blobs_are_rejected() {
        let mut wrapped = protect(&[1u8; 64]).unwrap();
        let n = wrapped.len();
        wrapped[n - 1] ^= 0xFF;
        wrapped[n / 2] ^= 0xFF;
        assert!(unprotect(&wrapped).is_err());
        assert!(unprotect(&[0u8; 8]).is_err());
        assert!(unprotect(&[]).is_err());
    }

    #[test]
    fn empty_secret_roundtrips_or_fails_cleanly() {
        // Either DPAPI refuses an empty secret, or it round-trips to empty.
        // Neither may crash or read through a null pointer.
        if let Ok(wrapped) = protect(&[]) {
            assert!(unprotect(&wrapped).unwrap().is_empty());
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn unavailable_off_windows() {
        assert!(!AVAILABLE);
        assert_eq!(protect(b"x").unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(unprotect(b"x").is_err());
    }
}
