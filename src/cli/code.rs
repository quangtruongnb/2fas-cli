use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;

use crate::core::entry::OtpType;
use crate::core::otp;
use crate::crypto::keychain;
use crate::crypto::vault::Vault;

#[derive(Args)]
pub struct CodeArgs {
    /// Entry name to generate code for
    pub name: String,

    /// Copy code to clipboard
    #[arg(short, long)]
    pub copy: bool,
}

pub fn execute(args: CodeArgs) -> Result<()> {
    let vault_path = Vault::default_path()?;
    let (password, from_prompt) = keychain::get_or_prompt_password()?;
    let vault = Vault::load(&vault_path, &password)?;

    // Only cache if the password came from a user prompt (not already from keychain)
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    let entry = vault
        .find_entry(&args.name)
        .context(format!("Entry '{}' not found", args.name))?;

    let code = otp::generate_code(entry)?;

    // Format the code with a space in the middle for readability (e.g. "482 916")
    let formatted = if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.clone()
    };

    // Print code
    print!("{}", formatted.bold().cyan());

    // Show time remaining for TOTP
    if let OtpType::Totp { period } = &entry.otp_type {
        let remaining = otp::time_remaining(*period);
        let bar_width = 20;
        let filled = (remaining as f32 / *period as f32 * bar_width as f32) as usize;
        let empty = bar_width - filled;

        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));

        let bar_colored = if remaining <= 5 {
            bar.red()
        } else if remaining <= 10 {
            bar.yellow()
        } else {
            bar.green()
        };

        println!("  {} {}s", bar_colored, remaining);
    } else {
        println!();
    }

    // Copy to clipboard
    if args.copy {
        match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(&code)) {
            Ok(()) => println!("{}", "📋 Copied to clipboard!".dimmed()),
            Err(e) => eprintln!("{}", format!("⚠️  Clipboard error: {}", e).yellow()),
        }
    }

    Ok(())
}
