pub mod aegis;
pub mod twofas;

use anyhow::Result;
use std::path::Path;

use crate::core::entry::OtpEntry;

/// Detect format from file extension and content, then parse.
pub fn parse_file(path: &Path) -> Result<Vec<OtpEntry>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Cannot read file '{}': {}", path.display(), e))?;

    // Detect by extension first
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    match ext.as_str() {
        "2fas" => twofas::parse(&content),
        "json" => {
            // Try Aegis first (has "db" + "version" keys), fall back to 2fas
            let v: serde_json::Value = serde_json::from_str(&content)?;
            if v.get("db").is_some() || v.get("version").is_some() {
                aegis::parse(&content)
            } else {
                twofas::parse(&content)
            }
        }
        _ => {
            // Try all parsers in order
            twofas::parse(&content)
                .or_else(|_| aegis::parse(&content))
                .map_err(|_| anyhow::anyhow!(
                    "Unknown format. Supported: .2fas (2FAS), .json (Aegis)"
                ))
        }
    }
}
