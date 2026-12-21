//! At-rest encryption for the two secrets that used to sit in plaintext on disk:
//! the proxy password and the API token.
//!
//! Windows: DPAPI (`CryptProtectData`/`CryptUnprotectData`). The ciphertext is
//! tied to the current Windows account — there is no key file to lose and no
//! master password to forget, which is exactly the level this needs.
//!
//! On-disk format: `enc:v1:<base64>`. A value *without* that marker is legacy
//! plaintext and is accepted as-is, so an existing data root keeps working; the
//! next save writes it back encrypted. Non-Windows builds are a no-op with the
//! same rules (nothing to encrypt with), which keeps tests platform-neutral.

const PREFIX: &str = "enc:v1:";

/// Whether this build can actually encrypt. Tests use it to skip the
/// "ciphertext on disk" assertion where DPAPI does not exist.
pub fn supported() -> bool {
    cfg!(windows)
}

pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(PREFIX)
}

/// True only when `value` is a ciphertext this service can actually open. The
/// marker alone is not proof: a real TOTP secret or token may start with
/// `enc:v1:`. Treating that as stored ciphertext skipped encryption and the
/// next decrypt emptied it.
fn is_sealed(value: &str) -> bool {
    value.strip_prefix(PREFIX).and_then(b64_decode).and_then(|c| imp::unprotect(&c)).is_some()
}

/// Encrypt for storage. Empty and already-sealed values pass through, so a
/// double save cannot double-wrap.
pub fn encrypt(plain: &str) -> String {
    if plain.is_empty() || is_sealed(plain) {
        return plain.to_string();
    }
    match imp::protect(plain.as_bytes()) {
        Some(cipher) => format!("{PREFIX}{}", b64_encode(&cipher)),
        // ponytail: no DPAPI (or it failed) keeps the plaintext instead of
        // dropping the operator's password. The GUI/CLI still work; the only
        // loss is the at-rest guarantee, which it cannot provide anyway.
        None => plain.to_string(),
    }
}

/// Decrypt a stored value. Legacy plaintext comes back unchanged. A value that
/// carries the marker but cannot be decrypted (another Windows account, a
/// corrupted blob) becomes empty: the credential is gone either way and an
/// empty password fails auth visibly instead of being sent as garbage.
pub fn decrypt(stored: &str) -> String {
    let Some(rest) = stored.strip_prefix(PREFIX) else {
        return stored.to_string();
    };
    b64_decode(rest)
        .and_then(|cipher| imp::unprotect(&cipher))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// Protect arbitrary binary bytes with the same DPAPI scope as `encrypt`.
/// Used by `vault` for browser state files that are not UTF-8. `None` when the
/// call cannot encrypt (non-Windows, or DPAPI failed).
pub fn protect_bytes(plain: &[u8]) -> Option<Vec<u8>> {
    imp::protect(plain)
}

pub fn unprotect_bytes(cipher: &[u8]) -> Option<Vec<u8>> {
    imp::unprotect(cipher)
}

/// Encrypt the password inside `scheme://user:pass@host:port`, leaving the rest
/// of the URL readable. Anything that is not that shape is returned untouched.
pub fn encrypt_url(url: &str) -> String {
    map_url_pass(url, encrypt)
}

pub fn decrypt_url(url: &str) -> String {
    map_url_pass(url, decrypt)
}

fn map_url_pass(url: &str, f: impl Fn(&str) -> String) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let Some((auth, hostport)) = rest.rsplit_once('@') else {
        return url.to_string();
    };
    let Some((user, pass)) = auth.split_once(':') else {
        return url.to_string();
    };
    if pass.is_empty() || user.is_empty() {
        return url.to_string();
    }
    format!("{scheme}://{user}:{}@{hostport}", f(pass))
}

/* ------------------------------------------------------------------- base64 */

/// Base64 (standard alphabet, padded). 40 lines beats a dependency for a value
/// that only ever round-trips through this module.
pub(crate) fn b64_encode(src: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((src.len() + 2) / 3 * 4);
    for c in src.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    out
}

pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/* -------------------------------------------------------------------- DPAPI */

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    #[repr(C)]
    struct Blob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const Blob,
            descr: *const u16,
            entropy: *const Blob,
            reserved: *const c_void,
            prompt: *const c_void,
            flags: u32,
            data_out: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const Blob,
            descr: *mut *mut u16,
            entropy: *const Blob,
            reserved: *const c_void,
            prompt: *const c_void,
            flags: u32,
            data_out: *mut Blob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plain: &[u8]) -> Option<Vec<u8>> {
        call(plain, true)
    }

    pub fn unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
        call(cipher, false)
    }

    /// CryptProtectData and CryptUnprotectData share shape and ownership rules:
    /// out blob is allocated by the API and released with LocalFree.
    fn call(input: &[u8], encrypt: bool) -> Option<Vec<u8>> {
        let mut out = Blob { cb_data: 0, pb_data: std::ptr::null_mut() };
        let blob = Blob { cb_data: input.len() as u32, pb_data: input.as_ptr() as *mut u8 };
        let ok = unsafe {
            if encrypt {
                CryptProtectData(&blob, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
            } else {
                CryptUnprotectData(&blob, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
            }
        };
        if ok == 0 || out.pb_data.is_null() {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize) }.to_vec();
        unsafe {
            LocalFree(out.pb_data as *mut c_void);
        }
        Some(bytes)
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn protect(_plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    pub fn unprotect(_cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_marks_ciphertext() {
        let plain = "demoPass";
        let stored = encrypt(plain);
        assert_eq!(decrypt(&stored), plain);
        if supported() {
            assert!(is_encrypted(&stored), "no marker: {stored}");
            assert!(!stored.contains(plain), "ciphertext still carries the password");
        }
        // Already-encrypted input is not wrapped twice.
        assert_eq!(encrypt(&stored), stored);
        assert_eq!(encrypt(""), "");
    }

    #[test]
    fn plaintext_with_the_marker_prefix_still_roundtrips() {
        let plain = "enc:v1:JBSWY3DPEHPK3PXP";
        let stored = encrypt(plain);
        if supported() {
            assert_ne!(stored, plain, "marker-looking plaintext was not encrypted");
        }
        assert_eq!(decrypt(&stored), plain);
    }

    /// Files written before this module existed hold plaintext; they must load
    /// unchanged (and be re-encrypted on the next save).
    #[test]
    fn legacy_plaintext_passes_through() {
        assert_eq!(decrypt("old-password"), "old-password");
        assert_eq!(decrypt("enc:v1:not-base64!!"), "");
    }

    #[test]
    fn url_password_roundtrips() {
        let url = "http://alice:s3cr3t@proxy.example:8080";
        let stored = encrypt_url(url);
        assert_eq!(decrypt_url(&stored), url);
        if supported() {
            assert!(!stored.contains("s3cr3t"), "url password leaked: {stored}");
            assert!(stored.starts_with("http://alice:") && stored.ends_with("@proxy.example:8080"));
        }
        // No credentials: untouched, so socks5h detection and parsing stay intact.
        assert_eq!(encrypt_url("socks5h://proxy.example:1080"), "socks5h://proxy.example:1080");
        assert_eq!(decrypt_url("socks5://1.2.3.4:1080"), "socks5://1.2.3.4:1080");
    }

    #[test]
    fn base64_roundtrips_arbitrary_bytes() {
        for len in 0..40usize {
            let src: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&src)).unwrap(), src, "len {len}");
        }
    }
}
