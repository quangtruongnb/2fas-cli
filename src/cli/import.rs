use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use std::path::PathBuf;

use crate::crypto::keychain;
use crate::crypto::vault::Vault;
use crate::import;

#[derive(Args)]
pub struct ImportArgs {
    /// Path to the backup file (.2fas or Aegis .json)
    pub file: PathBuf,

    /// Skip entries whose name already exists in the vault
    #[arg(short, long)]
    pub skip_duplicates: bool,
}

pub fn execute(args: ImportArgs) -> Result<()> {
    // Parse the import file
    let entries = import::parse_file(&args.file)
        .context("Failed to parse import file")?;

    if entries.is_empty() {
        println!("{}", "⚠️  No entries found in the file.".yellow());
        return Ok(());
    }

    println!(
        "Found {} entries in '{}'",
        entries.len().to_string().bold(),
        args.file.display()
    );

    // Load vault
    let vault_path = Vault::default_path()?;
    let is_new_vault = !vault_path.exists();

    let (password, from_prompt) = if is_new_vault {
        println!("{}", "🆕 Creating new vault. Set a master password.".yellow());
        let pw = keychain::prompt_new_password()?;
        keychain::cache_password_after_success(&pw)?;
        (pw, false)
    } else {
        keychain::get_or_prompt_password()?
    };

    let mut vault = Vault::load(&vault_path, &password)?;
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    // Import entries
    let mut imported = 0;
    let mut skipped = 0;

    for entry in entries {
        let name = entry.name.clone();
        match vault.add_entry(entry) {
            Ok(()) => {
                println!("  {} {}", "✅".green(), name);
                imported += 1;
            }
            Err(e) if args.skip_duplicates => {
                println!("  {} {} ({})", "⏭".yellow(), name, e);
                skipped += 1;
            }
            Err(e) => {
                return Err(e.context(format!(
                    "Entry '{}' already exists — use --skip-duplicates to skip",
                    name
                )));
            }
        }
    }

    vault.save(&password)?;

    println!(
        "\n{} Imported {}, skipped {}",
        "✅".green(),
        imported.to_string().bold(),
        skipped
    );

    Ok(())
}
