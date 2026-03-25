use anyhow::{Context, Result};
use serde::Deserialize;

use crate::core::entry::{Algorithm, OtpEntry, OtpType};

// ─── 2FAS JSON schema ─────────────────────────────────────────────────────────
// Top-level: { "services": [...], "schemaVersion": 4, ... }
// Each service: { "name", "secret", "serviceTypeID", "otp": { "tokenType", "algorithm", "digits", "period", "counter" }, ... }

#[derive(Debug, Deserialize)]
struct TwoFasBackup {
    services: Vec<TwoFasService>,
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
    token_type: Option<String>,  // "TOTP" | "HOTP" | "Steam"
    algorithm: Option<String>,   // "SHA1" | "SHA256" | "SHA512"
    digits: Option<u32>,
    period: Option<u32>,
    counter: Option<u64>,
}

/// Parse an unencrypted 2FAS `.2fas` backup.
pub fn parse(content: &str) -> Result<Vec<OtpEntry>> {
    let backup: TwoFasBackup =
        serde_json::from_str(content).context("Invalid 2FAS backup format")?;

    let mut entries = Vec::new();

    for svc in backup.services {
        let otp = svc.otp.as_ref();

        let token_type = otp
            .and_then(|o| o.token_type.as_deref())
            .unwrap_or("TOTP")
            .to_uppercase();

        // Skip Steam tokens (not standard TOTP/HOTP)
        if token_type == "STEAM" {
            continue;
        }

        let algorithm = parse_algorithm(otp.and_then(|o| o.algorithm.as_deref()));
        let digits = otp.and_then(|o| o.digits).unwrap_or(6);

        let otp_type = if token_type == "HOTP" {
            let counter = otp.and_then(|o| o.counter).unwrap_or(0);
            OtpType::Hotp { counter }
        } else {
            let period = otp.and_then(|o| o.period).unwrap_or(30);
            OtpType::Totp { period }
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
        assert!(result.is_err());
    }
}
