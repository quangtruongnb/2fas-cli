use anyhow::Result;
use clap::{Args, ValueEnum};
use colored::Colorize;
use std::path::PathBuf;

use crate::core::entry::OtpType;
use crate::crypto::keychain;
use crate::crypto::vault::Vault;

#[derive(Debug, Clone, ValueEnum)]
pub enum ExportFormat {
    /// Plain JSON with all entry details
    Json,
    /// One otpauth:// URI per line
    Uri,
}

#[derive(Args)]
pub struct ExportArgs {
    /// Output file (default: stdout)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Export format
    #[arg(short, long, default_value = "json")]
    pub format: ExportFormat,
}

pub fn execute(args: ExportArgs) -> Result<()> {
    let vault_path = Vault::default_path()?;

    if !vault_path.exists() {
        anyhow::bail!("No vault found. Nothing to export.");
    }

    let (password, from_prompt) = keychain::get_or_prompt_password()?;
    let vault = Vault::load(&vault_path, &password)?;
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    if vault.entries.is_empty() {
        println!("{}", "Vault is empty — nothing to export.".dimmed());
        return Ok(());
    }

    let content = match args.format {
        ExportFormat::Json => export_json(&vault),
        ExportFormat::Uri => export_uris(&vault),
    }?;

    match args.output {
        Some(path) => {
            std::fs::write(&path, &content)?;
            eprintln!(
                "{} Exported {} entries to '{}'",
                "✅".green(),
                vault.entries.len().to_string().bold(),
                path.display()
            );
        }
        None => {
            print!("{}", content);
        }
    }

    Ok(())
}

fn export_json(vault: &Vault) -> Result<String> {
    Ok(serde_json::to_string_pretty(&vault.entries)?)
}

fn export_uris(vault: &Vault) -> Result<String> {
    let mut lines = Vec::new();

    for entry in &vault.entries {
        let uri = build_otpauth_uri(entry);
        lines.push(uri);
    }

    Ok(lines.join("\n") + "\n")
}

fn build_otpauth_uri(entry: &crate::core::entry::OtpEntry) -> String {
    let (otp_type, type_params) = match &entry.otp_type {
        OtpType::Totp { period } => ("totp", format!("&period={}", period)),
        OtpType::Hotp { counter } => ("hotp", format!("&counter={}", counter)),
    };

    let issuer_label = match &entry.issuer {
        Some(issuer) => {
            let encoded_issuer = urlencoded(&issuer);
            let encoded_name = urlencoded(&entry.name);
            format!("{}:{}", encoded_issuer, encoded_name)
        }
        None => urlencoded(&entry.name),
    };

    let mut uri = format!(
        "otpauth://{}/{}?secret={}&algorithm={}&digits={}",
        otp_type,
        issuer_label,
        entry.secret,
        entry.algorithm,
        entry.digits,
    );

    uri.push_str(&type_params);

    if let Some(issuer) = &entry.issuer {
        uri.push_str(&format!("&issuer={}", urlencoded(issuer)));
    }

    uri
}

fn urlencoded(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entry::{Algorithm, OtpEntry, OtpType};

    fn make_totp_entry() -> OtpEntry {
        OtpEntry {
            name: "user@example.com".to_string(),
            issuer: Some("GitHub".to_string()),
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            otp_type: OtpType::Totp { period: 30 },
            algorithm: Algorithm::SHA1,
            digits: 6,
        }
    }

    #[test]
    fn test_build_totp_uri() {
        let entry = make_totp_entry();
        let uri = build_otpauth_uri(&entry);
        assert!(uri.starts_with("otpauth://totp/"));
        assert!(uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(uri.contains("period=30"));
        assert!(uri.contains("issuer=GitHub"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("algorithm=SHA1"));
    }

    #[test]
    fn test_build_hotp_uri() {
        let entry = OtpEntry {
            name: "aws".to_string(),
            issuer: Some("AWS".to_string()),
            secret: "GEZDGNBVGY3TQOJQ".to_string(),
            otp_type: OtpType::Hotp { counter: 42 },
            algorithm: Algorithm::SHA256,
            digits: 8,
        };
        let uri = build_otpauth_uri(&entry);
        assert!(uri.starts_with("otpauth://hotp/"));
        assert!(uri.contains("counter=42"));
        assert!(uri.contains("algorithm=SHA256"));
        assert!(uri.contains("digits=8"));
    }

    #[test]
    fn test_build_uri_no_issuer() {
        let mut entry = make_totp_entry();
        entry.issuer = None;
        let uri = build_otpauth_uri(&entry);
        assert!(!uri.contains("issuer="));
    }
}
