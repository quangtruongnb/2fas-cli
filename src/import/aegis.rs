use anyhow::{Context, Result};
use serde::Deserialize;

use crate::core::entry::{Algorithm, OtpEntry, OtpType};

// ─── Aegis unencrypted JSON schema (version 3) ────────────────────────────────
// { "version": 1, "header": {...}, "db": { "version": 3, "entries": [...] } }
// Each entry: { "type", "uuid", "name", "issuer", "note", "info": { "secret", "algo", "digits", "period"|"counter" } }

#[derive(Debug, Deserialize)]
struct AegisBackup {
    db: AegisDb,
}

#[derive(Debug, Deserialize)]
struct AegisDb {
    entries: Vec<AegisEntry>,
}

#[derive(Debug, Deserialize)]
struct AegisEntry {
    #[serde(rename = "type")]
    otp_type: String,
    name: String,
    issuer: Option<String>,
    info: AegisInfo,
}

#[derive(Debug, Deserialize)]
struct AegisInfo {
    secret: String,
    algo: Option<String>,
    digits: Option<u32>,
    period: Option<u32>,
    counter: Option<u64>,
}

/// Parse an unencrypted Aegis JSON export.
pub fn parse(content: &str) -> Result<Vec<OtpEntry>> {
    let backup: AegisBackup =
        serde_json::from_str(content).context("Invalid Aegis export format")?;

    let mut entries = Vec::new();

    for e in backup.db.entries {
        let type_upper = e.otp_type.to_uppercase();

        // Skip Steam/non-standard types
        if type_upper != "TOTP" && type_upper != "HOTP" {
            continue;
        }

        let algorithm = match e.info.algo.as_deref().map(|a| a.to_uppercase()).as_deref() {
            Some("SHA256") => Algorithm::SHA256,
            Some("SHA512") => Algorithm::SHA512,
            _ => Algorithm::SHA1,
        };

        let digits = e.info.digits.unwrap_or(6);

        let otp_type = if type_upper == "HOTP" {
            OtpType::Hotp {
                counter: e.info.counter.unwrap_or(0),
            }
        } else {
            OtpType::Totp {
                period: e.info.period.unwrap_or(30),
            }
        };

        // Use name as display name; issuer as issuer
        let display_name = if e.name.is_empty() {
            e.issuer.clone().unwrap_or_else(|| "unknown".to_string())
        } else {
            e.name
        };

        entries.push(OtpEntry {
            name: display_name,
            issuer: e.issuer,
            secret: e.info.secret.to_uppercase(),
            otp_type,
            algorithm,
            digits,
        });
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_aegis_backup() {
        let json = r#"{
            "version": 1,
            "header": {},
            "db": {
                "version": 3,
                "entries": [
                    {
                        "type": "totp",
                        "uuid": "abc-123",
                        "name": "alice@example.com",
                        "issuer": "GitHub",
                        "note": "",
                        "info": {
                            "secret": "JBSWY3DPEHPK3PXP",
                            "algo": "SHA1",
                            "digits": 6,
                            "period": 30
                        }
                    },
                    {
                        "type": "hotp",
                        "uuid": "def-456",
                        "name": "Bob",
                        "issuer": "AWS",
                        "note": "",
                        "info": {
                            "secret": "GEZDGNBVGY3TQOJQ",
                            "algo": "SHA256",
                            "digits": 8,
                            "counter": 10
                        }
                    }
                ]
            }
        }"#;

        let entries = parse(json).unwrap();
        assert_eq!(entries.len(), 2);

        let github = &entries[0];
        assert_eq!(github.name, "alice@example.com");
        assert_eq!(github.issuer, Some("GitHub".to_string()));
        assert_eq!(github.otp_type, OtpType::Totp { period: 30 });
        assert_eq!(github.algorithm, Algorithm::SHA1);
        assert_eq!(github.digits, 6);

        let aws = &entries[1];
        assert_eq!(aws.name, "Bob");
        assert_eq!(aws.algorithm, Algorithm::SHA256);
        assert_eq!(aws.digits, 8);
        assert_eq!(aws.otp_type, OtpType::Hotp { counter: 10 });
    }

    #[test]
    fn test_skip_steam_in_aegis() {
        let json = r#"{
            "version": 1,
            "header": {},
            "db": {
                "version": 3,
                "entries": [
                    {
                        "type": "steam",
                        "uuid": "aaa",
                        "name": "Steam",
                        "issuer": "Steam",
                        "info": { "secret": "JBSWY3DPEHPK3PXP" }
                    },
                    {
                        "type": "totp",
                        "uuid": "bbb",
                        "name": "GitHub",
                        "issuer": "GitHub",
                        "info": { "secret": "JBSWY3DPEHPK3PXP", "digits": 6, "period": 30 }
                    }
                ]
            }
        }"#;

        let entries = parse(json).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "GitHub");
    }

    #[test]
    fn test_parse_invalid_format() {
        let result = parse(r#"{"services": []}"#);
        assert!(result.is_err());
    }
}
