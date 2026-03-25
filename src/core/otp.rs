use anyhow::{Context, Result};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};

use super::entry::{Algorithm, OtpEntry, OtpType};

/// Generate an OTP code for the given entry.
pub fn generate_code(entry: &OtpEntry) -> Result<String> {
    match &entry.otp_type {
        OtpType::Totp { period } => generate_totp(entry, *period),
        OtpType::Hotp { counter } => generate_hotp(entry, *counter),
    }
}

/// Seconds remaining until the current TOTP code expires.
pub fn time_remaining(period: u32) -> u32 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let elapsed = now % period as u64;
    period - elapsed as u32
}

/// Generate a TOTP code (RFC 6238).
fn generate_totp(entry: &OtpEntry, period: u32) -> Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let counter = now / period as u64;
    generate_hotp(entry, counter)
}

/// Generate a TOTP code for a specific timestamp (for testing).
#[cfg(test)]
fn generate_totp_at(entry: &OtpEntry, period: u32, time: u64) -> Result<String> {
    let counter = time / period as u64;
    generate_hotp(entry, counter)
}

/// Generate an HOTP code (RFC 4226).
fn generate_hotp(entry: &OtpEntry, counter: u64) -> Result<String> {
    let secret_bytes = BASE32_NOPAD
        .decode(entry.secret.to_uppercase().as_bytes())
        .context("Invalid base32 secret")?;

    let counter_bytes = counter.to_be_bytes();

    let hash = match entry.algorithm {
        Algorithm::SHA1 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(&secret_bytes).context("Invalid HMAC key")?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::SHA256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&secret_bytes).context("Invalid HMAC key")?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::SHA512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(&secret_bytes).context("Invalid HMAC key")?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    // Dynamic truncation (RFC 4226 section 5.4)
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);

    let otp = binary % 10u32.pow(entry.digits);
    Ok(format!("{:0>width$}", otp, width = entry.digits as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entry::OtpEntry;

    // RFC 4226 Appendix D - HOTP test vectors
    // Secret = "12345678901234567890" (ASCII) = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" (Base32)
    const RFC4226_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn test_hotp_rfc4226_vectors() {
        let entry = OtpEntry {
            name: "test".to_string(),
            issuer: None,
            secret: RFC4226_SECRET.to_string(),
            otp_type: OtpType::Hotp { counter: 0 },
            algorithm: Algorithm::SHA1,
            digits: 6,
        };

        let expected = vec![
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        for (counter, expected_code) in expected.iter().enumerate() {
            let code = generate_hotp(&entry, counter as u64).unwrap();
            assert_eq!(
                &code, expected_code,
                "HOTP mismatch at counter {}: got {} expected {}",
                counter, code, expected_code
            );
        }
    }

    // RFC 6238 Appendix B - TOTP test vectors for SHA1
    // Secret = "12345678901234567890" (ASCII)
    #[test]
    fn test_totp_rfc6238_sha1() {
        let entry = OtpEntry {
            name: "test".to_string(),
            issuer: None,
            secret: RFC4226_SECRET.to_string(),
            otp_type: OtpType::Totp { period: 30 },
            algorithm: Algorithm::SHA1,
            digits: 8,
        };

        let test_cases = vec![
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ];

        for (time, expected_code) in test_cases {
            let code = generate_totp_at(&entry, 30, time).unwrap();
            assert_eq!(
                &code, expected_code,
                "TOTP SHA1 mismatch at time {}: got {} expected {}",
                time, code, expected_code
            );
        }
    }

    #[test]
    fn test_generate_code_totp() {
        let entry = OtpEntry::new_totp("test", RFC4226_SECRET);
        let code = generate_code(&entry).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_generate_code_hotp() {
        let entry = OtpEntry::new_hotp("test", RFC4226_SECRET);
        let code = generate_code(&entry).unwrap();
        assert_eq!(code, "755224"); // counter=0
    }

    #[test]
    fn test_time_remaining() {
        let remaining = time_remaining(30);
        assert!(remaining > 0 && remaining <= 30);
    }
}
