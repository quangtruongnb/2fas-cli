use anyhow::Result;
use colored::Colorize;

use crate::crypto::keychain;
use crate::crypto::vault::Vault;

pub fn execute() -> Result<()> {
    let vault_path = Vault::default_path()?;

    if !vault_path.exists() {
        println!("{}", "No vault found. Add an entry first with: 2fas add".dimmed());
        return Ok(());
    }

    let (password, from_prompt) = keychain::get_or_prompt_password()?;
    let vault = Vault::load(&vault_path, &password)?;

    // Only cache if the password came from a user prompt (not already from keychain)
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    if vault.entries.is_empty() {
        println!("{}", "Vault is empty. Add entries with: 2fas add".dimmed());
        return Ok(());
    }

    // Print header
    println!(
        "  {:<20} {:<15} {:<12} {:<6} {}",
        "NAME".bold(),
        "ISSUER".bold(),
        "TYPE".bold(),
        "ALGO".bold(),
        "DIGITS".bold()
    );
    println!("  {}", "─".repeat(65).dimmed());

    for entry in &vault.entries {
        let issuer = entry
            .issuer
            .as_deref()
            .unwrap_or("—");

        let type_str = match &entry.otp_type {
            crate::core::entry::OtpType::Totp { period } => format!("TOTP ({}s)", period),
            crate::core::entry::OtpType::Hotp { counter } => format!("HOTP ({})", counter),
        };

        println!(
            "  {:<20} {:<15} {:<12} {:<6} {}",
            entry.name.cyan(),
            issuer,
            type_str,
            entry.algorithm.to_string(),
            entry.digits
        );
    }

    println!(
        "\n  {} entries total",
        vault.entries.len().to_string().bold()
    );

    Ok(())
}
