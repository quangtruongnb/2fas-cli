use anyhow::Result;
use colored::Colorize;

use crate::crypto::keychain;

pub fn execute() -> Result<()> {
    keychain::clear_master_key()?;
    println!("{} Master password cleared from keychain.", "🔒".green());
    Ok(())
}
