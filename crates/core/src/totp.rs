//! RFC 6238 TOTP (SHA-1, 30 s step, 6 digits) for profiles that need a 2FA
//! code. Tiny on purpose: one HMAC-SHA1 and a decoder. Same secret is stored
//! DPAPI-encrypted in `profile.json` (`totp_secret`) so a copied file does not
//! leak the shared key.

use sha1::{Digest, Sha1};

/// Decode a base32 secret (case-insensitive, ignores spaces and '=' padding).
/// Returns `None` on any character outside RFC 4648's alphabet, so a pasted
/// password is rejected instead of silently producing garbage codes.
pub fn decode_base32(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for b in clean {
        let v = ALPHABET.iter().position(|c| *c == b)? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `otpauth://totp/Issuer:account?secret=ABC...` → the secret part.
pub fn secret_from_uri(uri: &str) -> Option<String> {
    let rest = uri.trim().strip_prefix("otpauth://totp/")?;
    let query = rest.split_once('?')?.1;
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k.eq_ignore_ascii_case("secret") && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    // Keys longer than the block size are hashed first (RFC 2104).
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&Sha1::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    outer.update(inner);
    let out = outer.finalize();
    let mut r = [0u8; 20];
    r.copy_from_slice(&out);
    r
}

/// RFC 4226 truncated hash for one counter.
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> u32 {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let off = (mac[19] & 0x0f) as usize;
    let code = ((mac[off] as u32 & 0x7f) << 24)
        | ((mac[off + 1] as u32) << 16)
        | ((mac[off + 2] as u32) << 8)
        | mac[off + 3] as u32;
    code % 10u32.pow(digits)
}

/// Code at a unix timestamp (30 s step). `Ok`-less signature keeps callers in
/// the same match arm as the other profile setters.
pub fn code_at(secret: &str, unix: u64, digits: u32) -> Result<String, String> {
    let key = decode_base32(secret).ok_or("TOTP secret is not valid base32")?;
    if key.is_empty() || digits < 6 || digits > 8 {
        return Err("TOTP secret or digits invalid".into());
    }
    let counter = unix / 30;
    Ok(format!("{:0width$}", hotp(&key, counter, digits), width = digits as usize))
}

/// Seconds left in the current 30-second window (for UI countdown).
pub fn seconds_left(unix: u64) -> u64 {
    30 - (unix % 30)
}

/// Normalize a pasted secret: trim, strip spaces/dashes and an otpauth URI.
/// Empty input means "remove the TOTP" and returns `Ok(None)`; anything else
/// must be valid base32 once decoded.
pub fn normalize(input: &str) -> Result<Option<String>, String> {
    let raw = input.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let s = secret_from_uri(raw).unwrap_or_else(|| raw.to_string());
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    let cleaned = cleaned.trim_end_matches('=').to_string();
    match decode_base32(&cleaned) {
        Some(bytes) if bytes.len() >= 10 => Ok(Some(cleaned)),
        Some(_) => Err("TOTP secret is too short (need at least 80 bits)".into()),
        None => Err("TOTP secret is not valid base32".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B, SHA-1 vector at t=59 → 94287082 (8 digits).
    #[test]
    fn matches_rfc_6238_vector() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
        assert_eq!(code_at(secret, 59, 8).unwrap(), "94287082");
        assert_eq!(code_at(secret, 1111111109, 8).unwrap(), "07081804");
        // 6-digit trimming is the same code modulo 10^6: 287082.
        assert_eq!(code_at(secret, 59, 6).unwrap(), "287082");
        assert_eq!(seconds_left(59), 1);
    }

    #[test]
    fn decodes_base32_and_uri() {
        assert_eq!(decode_base32("gezd gnbv gy3t qojq").unwrap(), b"1234567890");
        assert_eq!(decode_base32("MZXW6===").unwrap(), b"foo");
        assert!(decode_base32("not base32!").is_none());
        assert_eq!(
            secret_from_uri("otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn normalize_accepts_uri_and_rejects_garbage() {
        assert_eq!(normalize("  ").unwrap(), None);
        assert_eq!(normalize("none").unwrap(), None);
        assert_eq!(
            normalize("otpauth://totp/X:y?secret=jbsw-y3dp-ehpk-3pxp").unwrap().as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert!(normalize("hello world!").is_err());
        assert!(normalize("MZXW6").is_err()); // too short
        // A real-length code must be stable for the same 30 s window.
        let a = code_at("JBSWY3DPEHPK3PXP", 1700000000, 6).unwrap();
        // Window 56666666 covers 1699999980..1700000009.
        assert_eq!(a, code_at("JBSWY3DPEHPK3PXP", 1700000009, 6).unwrap());
        assert_ne!(a, code_at("JBSWY3DPEHPK3PXP", 1700000030, 6).unwrap());
    }
}
