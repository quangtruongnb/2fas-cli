use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use std::io::{self, Write};

use crate::crypto::keychain;
use crate::crypto::vault::Vault;

#[derive(Args)]
pub struct RmArgs {
    /// Entry name to remove
    pub name: String,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub force: bool,
}

pub fn execute(args: RmArgs) -> Result<()> {
    let vault_path = Vault::default_path()?;
    let (password, from_prompt) = keychain::get_or_prompt_password()?;
    let mut vault = Vault::load(&vault_path, &password)?;

    // Only cache if the password came from a user prompt (not already from keychain)
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    // Check entry exists
    vault
        .find_entry(&args.name)
        .context(format!("Entry '{}' not found", args.name))?;

    // Confirmation
    if !args.force {
        print!(
            "{}",
            format!("⚠️  Remove '{}'? [y/N] ", args.name).yellow()
        );
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        if !input.trim().eq_ignore_ascii_case("y") {
            println!("{}", "Cancelled.".dimmed());
            return Ok(());
        }
    }

    vault.remove_entry(&args.name)?;
    vault.save(&password)?;

    println!("{} Removed '{}'", "🗑️".red(), args.name);

    Ok(())
}
