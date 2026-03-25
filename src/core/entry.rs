use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported hash algorithms for OTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    SHA1,
    SHA256,
    SHA512,
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Algorithm::SHA1 => write!(f, "SHA1"),
            Algorithm::SHA256 => write!(f, "SHA256"),
            Algorithm::SHA512 => write!(f, "SHA512"),
        }
    }
}

impl Default for Algorithm {
    fn default() -> Self {
        Algorithm::SHA1
    }
}

/// Type of OTP: time-based or counter-based.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum OtpType {
    Totp {
        #[serde(default = "default_period")]
        period: u32,
    },
    Hotp {
        counter: u64,
    },
}

fn default_period() -> u32 {
    30
}

impl std::fmt::Display for OtpType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OtpType::Totp { period } => write!(f, "TOTP ({}s)", period),
            OtpType::Hotp { counter } => write!(f, "HOTP (ctr: {})", counter),
        }
    }
}

/// A single OTP entry in the vault.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpEntry {
    /// Display name (e.g. "github")
    pub name: String,

    /// Issuer (e.g. "GitHub")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,

    /// Base32-encoded secret key
    pub secret: String,

    /// OTP type and its parameters
    #[zeroize(skip)]
    pub otp_type: OtpType,

    /// Hash algorithm
    #[zeroize(skip)]
    pub algorithm: Algorithm,

    /// Number of digits in the generated code
    #[zeroize(skip)]
    #[serde(default = "default_digits")]
    pub digits: u32,
}

fn default_digits() -> u32 {
    6
}

impl OtpEntry {
    /// Create a new TOTP entry with defaults (SHA1, 6 digits, 30s period).
    pub fn new_totp(name: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            issuer: None,
            secret: secret.into(),
            otp_type: OtpType::Totp { period: 30 },
            algorithm: Algorithm::default(),
            digits: 6,
        }
    }

    /// Create a new HOTP entry with defaults (SHA1, 6 digits, counter 0).
    pub fn new_hotp(name: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            issuer: None,
            secret: secret.into(),
            otp_type: OtpType::Hotp { counter: 0 },
            algorithm: Algorithm::default(),
            digits: 6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entry_serialization_roundtrip() {
        let entry = OtpEntry {
            name: "github".to_string(),
            issuer: Some("GitHub".to_string()),
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            otp_type: OtpType::Totp { period: 30 },
            algorithm: Algorithm::SHA1,
            digits: 6,
        };

        let json = serde_json::to_string(&entry).unwrap();
        let deserialized: OtpEntry = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.name, "github");
        assert_eq!(deserialized.issuer, Some("GitHub".to_string()));
        assert_eq!(deserialized.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(deserialized.algorithm, Algorithm::SHA1);
        assert_eq!(deserialized.digits, 6);
        assert_eq!(deserialized.otp_type, OtpType::Totp { period: 30 });
    }

    #[test]
    fn test_hotp_entry_serialization_roundtrip() {
        let entry = OtpEntry::new_hotp("aws", "GEZDGNBVGY3TQOJQ");
        let json = serde_json::to_string(&entry).unwrap();
        let deserialized: OtpEntry = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.name, "aws");
        assert_eq!(deserialized.otp_type, OtpType::Hotp { counter: 0 });
    }

    #[test]
    fn test_default_totp_entry() {
        let entry = OtpEntry::new_totp("test", "JBSWY3DPEHPK3PXP");
        assert_eq!(entry.digits, 6);
        assert_eq!(entry.algorithm, Algorithm::SHA1);
        assert_eq!(entry.otp_type, OtpType::Totp { period: 30 });
        assert!(entry.issuer.is_none());
    }
}
