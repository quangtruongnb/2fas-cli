pub mod aegis;
pub mod twofas;

use anyhow::Result;
use std::path::Path;

use crate::core::entry::OtpEntry;

/// Detect format from file extension and content, then parse.
/// If the file is an encrypted .2fas backup, prompts for the backup password.
pub fn parse_file(path: &Path) -> Result<Vec<OtpEntry>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Cannot read file '{}': {}", path.display(), e))?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    match ext.as_str() {
        "2fas" => parse_twofas(&content),
        "json" => {
            // Try Aegis first (has "db" + "header" keys), fall back to 2fas
            let v: serde_json::Value = serde_json::from_str(&content)?;
            if v.get("db").is_some() || (v.get("version").is_some() && v.get("header").is_some()) {
                aegis::parse(&content)
            } else {
                parse_twofas(&content)
            }
        }
        _ => {
            // Try all parsers in order
            parse_twofas(&content)
                .or_else(|_| aegis::parse(&content))
                .map_err(|_| anyhow::anyhow!(
                    "Unknown format. Supported: .2fas (2FAS), .json (Aegis)"
                ))
        }
    }
}

/// Parse a .2fas file, handling encryption transparently.
fn parse_twofas(content: &str) -> Result<Vec<OtpEntry>> {
    if twofas::is_encrypted(content) {
        eprintln!("🔒 This .2fas file is encrypted.");
        let password = rpassword::prompt_password("🔐 2FAS backup password: ")?;
        twofas::parse_encrypted(content, &password)
    } else {
        twofas::parse(content)
    }
}
