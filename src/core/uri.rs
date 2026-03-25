use anyhow::{bail, Context, Result};
use url::Url;

use super::entry::{Algorithm, OtpEntry, OtpType};

/// Parse an `otpauth://` URI into an `OtpEntry`.
///
/// Supports both `otpauth://totp/...` and `otpauth://hotp/...` URIs.
/// See: <https://github.com/google/google-authenticator/wiki/Key-Uri-Format>
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpEntry> {
    let url = Url::parse(uri).context("Invalid URI")?;

    if url.scheme() != "otpauth" {
        bail!("URI scheme must be 'otpauth', got '{}'", url.scheme());
    }

    let otp_kind = url.host_str().context("Missing OTP type (totp/hotp)")?;

    // Extract label from path: /Issuer:Account or /Account
    let path = url.path().trim_start_matches('/');
    let path = percent_decode(path);

    let (issuer_from_label, name) = if let Some(pos) = path.find(':') {
        (
            Some(path[..pos].trim().to_string()),
            path[pos + 1..].trim().to_string(),
        )
    } else {
        (None, path.to_string())
    };

    // Extract query parameters
    let params: std::collections::HashMap<_, _> = url.query_pairs().collect();

    let secret = params
        .get("secret")
        .context("Missing 'secret' parameter")?
        .to_uppercase();

    let issuer = params
        .get("issuer")
        .map(|s| s.to_string())
        .or(issuer_from_label);

    let algorithm = match params.get("algorithm").map(|s| s.to_uppercase()) {
        Some(ref a) if a == "SHA256" => Algorithm::SHA256,
        Some(ref a) if a == "SHA512" => Algorithm::SHA512,
        Some(ref a) if a == "SHA1" => Algorithm::SHA1,
        None => Algorithm::SHA1,
        Some(ref a) => bail!("Unsupported algorithm: {}", a),
    };

    let digits = params
        .get("digits")
        .map(|s| s.parse::<u32>())
        .transpose()
        .context("Invalid 'digits' parameter")?
        .unwrap_or(6);

    if digits != 6 && digits != 7 && digits != 8 {
        bail!("Digits must be 6, 7, or 8, got {}", digits);
    }

    let otp_type = match otp_kind.to_lowercase().as_str() {
        "totp" => {
            let period = params
                .get("period")
                .map(|s| s.parse::<u32>())
                .transpose()
                .context("Invalid 'period' parameter")?
                .unwrap_or(30);
            OtpType::Totp { period }
        }
        "hotp" => {
            let counter = params
                .get("counter")
                .map(|s| s.parse::<u64>())
                .transpose()
                .context("Invalid 'counter' parameter")?
                .unwrap_or(0);
            OtpType::Hotp { counter }
        }
        _ => bail!("Unknown OTP type: '{}' (expected 'totp' or 'hotp')", otp_kind),
    };

    let display_name = if name.is_empty() {
        issuer.clone().unwrap_or_else(|| "unknown".to_string())
    } else {
        name
    };

    Ok(OtpEntry {
        name: display_name,
        issuer,
        secret,
        otp_type,
        algorithm,
        digits,
    })
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_totp_basic() {
        let uri = "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let entry = parse_otpauth_uri(uri).unwrap();
        assert_eq!(entry.name, "user@example.com");
        assert_eq!(entry.issuer, Some("GitHub".to_string()));
        assert_eq!(entry.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(entry.otp_type, OtpType::Totp { period: 30 });
        assert_eq!(entry.algorithm, Algorithm::SHA1);
        assert_eq!(entry.digits, 6);
    }

    #[test]
    fn test_parse_totp_with_options() {
        let uri = "otpauth://totp/AWS:admin?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60&issuer=AWS";
        let entry = parse_otpauth_uri(uri).unwrap();
        assert_eq!(entry.algorithm, Algorithm::SHA256);
        assert_eq!(entry.digits, 8);
        assert_eq!(entry.otp_type, OtpType::Totp { period: 60 });
    }

    #[test]
    fn test_parse_hotp() {
        let uri = "otpauth://hotp/Service:user?secret=JBSWY3DPEHPK3PXP&counter=42";
        let entry = parse_otpauth_uri(uri).unwrap();
        assert_eq!(entry.otp_type, OtpType::Hotp { counter: 42 });
    }

    #[test]
    fn test_parse_no_issuer_prefix() {
        let uri = "otpauth://totp/myaccount?secret=JBSWY3DPEHPK3PXP";
        let entry = parse_otpauth_uri(uri).unwrap();
        assert_eq!(entry.name, "myaccount");
        assert!(entry.issuer.is_none());
    }

    #[test]
    fn test_parse_invalid_scheme() {
        let uri = "https://totp/test?secret=JBSWY3DPEHPK3PXP";
        assert!(parse_otpauth_uri(uri).is_err());
    }

    #[test]
    fn test_parse_missing_secret() {
        let uri = "otpauth://totp/test";
        assert!(parse_otpauth_uri(uri).is_err());
    }

    #[test]
    fn test_parse_invalid_digits() {
        let uri = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&digits=5";
        assert!(parse_otpauth_uri(uri).is_err());
    }

    #[test]
    fn test_parse_unsupported_algorithm() {
        let uri = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5";
        assert!(parse_otpauth_uri(uri).is_err());
    }
}
