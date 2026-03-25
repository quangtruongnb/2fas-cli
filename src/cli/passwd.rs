use anyhow::Result;
use colored::Colorize;

use crate::crypto::keychain;
use crate::crypto::vault::Vault;

pub fn execute() -> Result<()> {
    let vault_path = Vault::default_path()?;

    if !vault_path.exists() {
        anyhow::bail!("No vault found. Add an entry first with: 2fas add");
    }

    // Step 1: verify current password
    let (current_password, from_prompt) = keychain::get_or_prompt_password()?;
    let vault = Vault::load(&vault_path, &current_password)?;

    // Cache current password if it came from a prompt (vault verified)
    if from_prompt {
        keychain::cache_password_after_success(&current_password)?;
    }

    println!("{}", "✅ Current password verified.".green());

    // Step 2: prompt for new password
    let new_password = keychain::prompt_new_password()?;

    // Step 3: re-save vault with new password
    vault.save(&new_password)?;

    // Step 4: update keychain with new password
    keychain::cache_password_after_success(&new_password)?;

    println!("{}", "🔑 Master password changed successfully!".bold().green());

    Ok(())
}
