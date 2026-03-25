use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use data_encoding::BASE64;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::Sha256;

use crate::core::entry::{Algorithm, OtpEntry, OtpType};

// ─── JSON schema ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TwoFasBackup {
    /// Present in unencrypted backups
    services: Option<Vec<TwoFasService>>,
    /// Present in encrypted backups
    services_encrypted: Option<TwoFasEncrypted>,
}

/// The `servicesEncrypted` object in an encrypted .2fas file.
#[derive(Debug, Deserialize)]
struct TwoFasEncrypted {
    /// Base64-encoded ciphertext (includes 16-byte GCM tag appended)
    data: String,
    /// Base64-encoded salt (for PBKDF2)
    salt: String,
    /// Base64-encoded initialization vector (12 bytes for GCM)
    iv: String,
    /// Number of PBKDF2 iterations (typically 10_000)
    #[serde(default = "default_iterations")]
    iterations: u32,
}

fn default_iterations() -> u32 {
    10_000
}

#[derive(Debug, Deserialize)]
struct TwoFasService {
    name: String,
    secret: String,
    issuer: Option<String>,
    otp: Option<TwoFasOtp>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TwoFasOtp {
    token_type: Option<String>,
    algorithm: Option<String>,
    digits: Option<u32>,
    period: Option<u32>,
    counter: Option<u64>,
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Returns `true` if the .2fas file is password-encrypted.
pub fn is_encrypted(content: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
        v.get("servicesEncrypted").map(|e| !e.is_null()).unwrap_or(false)
    } else {
        false
    }
}

/// Parse an unencrypted .2fas backup.
pub fn parse(content: &str) -> Result<Vec<OtpEntry>> {
    let backup: TwoFasBackup =
        serde_json::from_str(content).context("Invalid 2FAS backup format")?;

    if backup.services_encrypted.is_some() {
        bail!("This .2fas file is encrypted — use parse_encrypted() and provide a password");
    }

    let services = backup.services.unwrap_or_default();
    parse_services(services)
}

/// Decrypt and parse an encrypted .2fas backup.
pub fn parse_encrypted(content: &str, password: &str) -> Result<Vec<OtpEntry>> {
    let backup: TwoFasBackup =
        serde_json::from_str(content).context("Invalid 2FAS backup format")?;

    let enc = backup.services_encrypted
        .context("This .2fas file is not encrypted")?;

    // Decode base64 fields
    let ciphertext_with_tag = BASE64
        .decode(enc.data.as_bytes())
        .context("Invalid base64 in 'data' field")?;
    let salt = BASE64
        .decode(enc.salt.as_bytes())
        .context("Invalid base64 in 'salt' field")?;
    let iv_bytes = BASE64
        .decode(enc.iv.as_bytes())
        .context("Invalid base64 in 'iv' field")?;

    if iv_bytes.len() != 12 {
        bail!("Expected 12-byte IV, got {} bytes", iv_bytes.len());
    }

    // Derive 256-bit key via PBKDF2-SHA256
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &salt,
        enc.iterations,
        &mut key,
    );

    // Decrypt with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(&key).context("Failed to create cipher")?;
    let nonce = Nonce::from_slice(&iv_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext_with_tag.as_ref())
        .map_err(|_| anyhow::anyhow!("Decryption failed — wrong password?"))?;

    // The plaintext is a JSON array of services
    let services: Vec<TwoFasService> =
        serde_json::from_slice(&plaintext).context("Failed to parse decrypted services JSON")?;

    parse_services(services)
}

// ─── Internal ─────────────────────────────────────────────────────────────────

fn parse_services(services: Vec<TwoFasService>) -> Result<Vec<OtpEntry>> {
    let mut entries = Vec::new();

    for svc in services {
        let otp = svc.otp.as_ref();

        let token_type = otp
            .and_then(|o| o.token_type.as_deref())
            .unwrap_or("TOTP")
            .to_uppercase();

        // Skip Steam tokens (non-standard)
        if token_type == "STEAM" {
            continue;
        }

        let algorithm = parse_algorithm(otp.and_then(|o| o.algorithm.as_deref()));
        let digits = otp.and_then(|o| o.digits).unwrap_or(6);

        let otp_type = if token_type == "HOTP" {
            OtpType::Hotp {
                counter: otp.and_then(|o| o.counter).unwrap_or(0),
            }
        } else {
            OtpType::Totp {
                period: otp.and_then(|o| o.period).unwrap_or(30),
            }
        };

        entries.push(OtpEntry {
            name: svc.name,
            issuer: svc.issuer,
            secret: svc.secret.to_uppercase(),
            otp_type,
            algorithm,
            digits,
        });
    }

    Ok(entries)
}

fn parse_algorithm(s: Option<&str>) -> Algorithm {
    match s.map(|a| a.to_uppercase()).as_deref() {
        Some("SHA256") => Algorithm::SHA256,
        Some("SHA512") => Algorithm::SHA512,
        _ => Algorithm::SHA1,
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_2fas_backup() {
        let json = r#"{
            "services": [
                {
                    "name": "GitHub",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "issuer": "GitHub",
                    "otp": {
                        "tokenType": "TOTP",
                        "algorithm": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                {
                    "name": "AWS",
                    "secret": "GEZDGNBVGY3TQOJQ",
                    "otp": {
                        "tokenType": "HOTP",
                        "digits": 6,
                        "counter": 5
                    }
                }
            ],
            "schemaVersion": 4
        }"#;

        let entries = parse(json).unwrap();
        assert_eq!(entries.len(), 2);

        let github = &entries[0];
        assert_eq!(github.name, "GitHub");
        assert_eq!(github.issuer, Some("GitHub".to_string()));
        assert_eq!(github.otp_type, OtpType::Totp { period: 30 });
        assert_eq!(github.algorithm, Algorithm::SHA1);
        assert_eq!(github.digits, 6);

        let aws = &entries[1];
        assert_eq!(aws.name, "AWS");
        assert_eq!(aws.otp_type, OtpType::Hotp { counter: 5 });
    }

    #[test]
    fn test_parse_detects_encrypted() {
        let encrypted_json = r#"{
            "services": null,
            "servicesEncrypted": {
                "data": "abc==",
                "salt": "def==",
                "iv": "ghi==",
                "iterations": 10000
            },
            "schemaVersion": 4
        }"#;

        assert!(is_encrypted(encrypted_json));

        // parse() should give a clear error for encrypted files
        let err = parse(encrypted_json).unwrap_err();
        assert!(err.to_string().contains("encrypted"));
    }

    #[test]
    fn test_parse_unencrypted_not_flagged_as_encrypted() {
        let plain_json = r#"{"services": [], "schemaVersion": 4}"#;
        assert!(!is_encrypted(plain_json));
    }

    #[test]
    fn test_skip_steam_tokens() {
        let json = r#"{
            "services": [
                {
                    "name": "Steam",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "otp": { "tokenType": "Steam" }
                },
                {
                    "name": "GitHub",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "otp": { "tokenType": "TOTP" }
                }
            ],
            "schemaVersion": 4
        }"#;

        let entries = parse(json).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "GitHub");
    }

    #[test]
    fn test_parse_invalid_format() {
        let result = parse(r#"{"not": "twofas"}"#);
        // Should work — empty services
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    /// Round-trip test: encrypt a JSON array, decrypt it, parse entries.
    /// This validates the full PBKDF2 + AES-GCM pipeline.
    #[test]
    fn test_decrypt_roundtrip() {
        use aes_gcm::aead::OsRng;
        use rand::RngCore;

        let password = "test-password";
        let iterations = 10_000u32;

        let services_json = r#"[{"name":"GitHub","secret":"JBSWY3DPEHPK3PXP","issuer":"GitHub","otp":{"tokenType":"TOTP","algorithm":"SHA1","digits":6,"period":30}}]"#;

        // Generate salt + IV
        let mut salt = [0u8; 32];
        let mut iv_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut iv_bytes);

        // Derive key
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, &mut key);

        // Encrypt
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::from_slice(&iv_bytes);
        let ciphertext = cipher.encrypt(nonce, services_json.as_bytes()).unwrap();

        // Build fake encrypted backup
        let encrypted_json = serde_json::json!({
            "services": null,
            "servicesEncrypted": {
                "data": BASE64.encode(&ciphertext),
                "salt": BASE64.encode(&salt),
                "iv": BASE64.encode(&iv_bytes),
                "iterations": iterations
            },
            "schemaVersion": 4
        })
        .to_string();

        // Decrypt & parse
        let entries = parse_encrypted(&encrypted_json, password).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "GitHub");

        // Wrong password should fail
        let err = parse_encrypted(&encrypted_json, "wrong-password");
        assert!(err.is_err());
    }
}
