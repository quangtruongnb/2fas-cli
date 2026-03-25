use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;

use crate::core::entry::{Algorithm, OtpEntry, OtpType};
use crate::core::uri::parse_otpauth_uri;
use crate::crypto::keychain;
use crate::crypto::vault::Vault;

#[derive(Args)]
pub struct AddArgs {
    /// Entry name (e.g. "github"). Not needed if using --uri.
    pub name: Option<String>,

    /// Base32-encoded secret key
    #[arg(short, long)]
    pub secret: Option<String>,

    /// Import from otpauth:// URI
    #[arg(short, long)]
    pub uri: Option<String>,

    /// Issuer name (e.g. "GitHub")
    #[arg(short, long)]
    pub issuer: Option<String>,

    /// OTP type: totp or hotp
    #[arg(short = 't', long = "type", default_value = "totp")]
    pub otp_type: String,

    /// Hash algorithm: SHA1, SHA256, SHA512
    #[arg(short, long, default_value = "SHA1")]
    pub algorithm: String,

    /// Number of digits (6, 7, or 8)
    #[arg(short, long, default_value = "6")]
    pub digits: u32,

    /// TOTP period in seconds
    #[arg(short, long, default_value = "30")]
    pub period: u32,

    /// HOTP initial counter
    #[arg(short, long, default_value = "0")]
    pub counter: u64,
}

pub fn execute(args: AddArgs) -> Result<()> {
    let entry = if let Some(uri) = &args.uri {
        // Parse from otpauth:// URI
        let mut entry = parse_otpauth_uri(uri).context("Failed to parse otpauth URI")?;
        // Allow name override
        if let Some(name) = &args.name {
            entry.name = name.clone();
        }
        entry
    } else {
        // Build from manual arguments
        let name = args.name.context("Entry name is required (or use --uri)")?;
        let secret = args
            .secret
            .context("Secret is required (--secret or --uri)")?;

        let algorithm = match args.algorithm.to_uppercase().as_str() {
            "SHA1" => Algorithm::SHA1,
            "SHA256" => Algorithm::SHA256,
            "SHA512" => Algorithm::SHA512,
            other => anyhow::bail!("Unsupported algorithm: {}", other),
        };

        let otp_type = match args.otp_type.to_lowercase().as_str() {
            "totp" => OtpType::Totp {
                period: args.period,
            },
            "hotp" => OtpType::Hotp {
                counter: args.counter,
            },
            other => anyhow::bail!("Unknown OTP type: {} (use 'totp' or 'hotp')", other),
        };

        OtpEntry {
            name,
            issuer: args.issuer,
            secret: secret.to_uppercase(),
            otp_type,
            algorithm,
            digits: args.digits,
        }
    };

    let vault_path = Vault::default_path()?;
    let is_new_vault = !vault_path.exists();

    let (password, from_prompt) = if is_new_vault {
        println!(
            "{}",
            "🆕 Creating new vault. Set a master password.".yellow()
        );
        let password = keychain::prompt_new_password()?;
        // Cache immediately — user just set this password
        keychain::cache_password_after_success(&password)?;
        (password, false) // from_prompt=false: already cached above
    } else {
        keychain::get_or_prompt_password()?
    };

    let mut vault = Vault::load(&vault_path, &password)?;

    // Cache on successful load only if the password came from a prompt
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    let entry_name = entry.name.clone();
    vault.add_entry(entry)?;
    vault.save(&password)?;

    println!("{} Added '{}' successfully!", "✅".green(), entry_name);

    Ok(())
}
