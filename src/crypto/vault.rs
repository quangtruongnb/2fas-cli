use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use argon2::Argon2;
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::entry::OtpEntry;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Encrypted vault holding OTP entries.
#[derive(Debug)]
pub struct Vault {
    pub entries: Vec<OtpEntry>,
    path: PathBuf,
}

impl Vault {
    /// Get the default vault path (~/.2fas/vault.enc).
    pub fn default_path() -> Result<PathBuf> {
        let home = dirs::home_dir().context("Cannot determine home directory")?;
        Ok(home.join(".2fas").join("vault.enc"))
    }

    /// Load vault from disk, decrypting with the given password.
    /// Creates a new empty vault if the file does not exist.
    pub fn load(path: &Path, password: &str) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                entries: Vec::new(),
                path: path.to_path_buf(),
            });
        }

        let data = fs::read(path).context("Failed to read vault file")?;

        if data.len() < SALT_LEN + NONCE_LEN + 1 {
            bail!("Vault file is corrupted (too short)");
        }

        let salt = &data[..SALT_LEN];
        let nonce_bytes = &data[SALT_LEN..SALT_LEN + NONCE_LEN];
        let ciphertext = &data[SALT_LEN + NONCE_LEN..];

        let key = derive_key(password, salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).context("Failed to create cipher")?;
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| anyhow::anyhow!("Decryption failed — wrong password?"))?;

        let entries: Vec<OtpEntry> =
            serde_json::from_slice(&plaintext).context("Failed to parse vault data")?;

        Ok(Self {
            entries,
            path: path.to_path_buf(),
        })
    }

    /// Save vault to disk, encrypting with the given password.
    pub fn save(&self, password: &str) -> Result<()> {
        // Ensure parent directory exists with proper permissions
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).context("Failed to create vault directory")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .context("Failed to set directory permissions")?;
            }
        }

        let plaintext = serde_json::to_vec(&self.entries).context("Failed to serialize vault")?;

        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let key = derive_key(password, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).context("Failed to create cipher")?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| anyhow::anyhow!("Encryption failed"))?;

        // Write: [salt][nonce][ciphertext]
        let mut output = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
        output.extend_from_slice(&salt);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        fs::write(&self.path, &output).context("Failed to write vault file")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                .context("Failed to set vault file permissions")?;
        }

        Ok(())
    }

    /// Add an entry to the vault. Returns error if name already exists.
    pub fn add_entry(&mut self, entry: OtpEntry) -> Result<()> {
        if self
            .entries
            .iter()
            .any(|e| e.name.to_lowercase() == entry.name.to_lowercase())
        {
            bail!("Entry '{}' already exists", entry.name);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Remove an entry by name. Returns error if not found.
    pub fn remove_entry(&mut self, name: &str) -> Result<OtpEntry> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.name.to_lowercase() == name.to_lowercase())
            .context(format!("Entry '{}' not found", name))?;
        Ok(self.entries.remove(pos))
    }

    /// Find an entry by name (case-insensitive).
    pub fn find_entry(&self, name: &str) -> Option<&OtpEntry> {
        self.entries
            .iter()
            .find(|e| e.name.to_lowercase() == name.to_lowercase())
    }

    /// Find a mutable entry by name (case-insensitive).
    pub fn find_entry_mut(&mut self, name: &str) -> Option<&mut OtpEntry> {
        self.entries
            .iter_mut()
            .find(|e| e.name.to_lowercase() == name.to_lowercase())
    }
}

/// Derive a 256-bit key from a password and salt using Argon2id.
fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Key derivation failed: {}", e))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entry::OtpEntry;
    use tempfile::TempDir;

    fn test_vault_in_dir(dir: &TempDir) -> PathBuf {
        dir.path().join("vault").join("vault.enc")
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = test_vault_in_dir(&dir);
        let password = "test-password-123";

        let mut vault = Vault {
            entries: Vec::new(),
            path: path.clone(),
        };
        vault
            .add_entry(OtpEntry::new_totp("github", "JBSWY3DPEHPK3PXP"))
            .unwrap();
        vault
            .add_entry(OtpEntry::new_hotp("aws", "GEZDGNBVGY3TQOJQ"))
            .unwrap();
        vault.save(password).unwrap();

        let loaded = Vault::load(&path, password).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].name, "github");
        assert_eq!(loaded.entries[1].name, "aws");
    }

    #[test]
    fn test_wrong_password() {
        let dir = TempDir::new().unwrap();
        let path = test_vault_in_dir(&dir);
        let mut vault = Vault {
            entries: Vec::new(),
            path: path.clone(),
        };
        vault
            .add_entry(OtpEntry::new_totp("test", "JBSWY3DPEHPK3PXP"))
            .unwrap();
        vault.save("correct-password").unwrap();

        let result = Vault::load(&path, "wrong-password");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_nonexistent() {
        let path = PathBuf::from("/tmp/nonexistent_vault_test");
        let vault = Vault::load(&path, "password").unwrap();
        assert!(vault.entries.is_empty());
    }

    #[test]
    fn test_duplicate_entry() {
        let mut vault = Vault {
            entries: Vec::new(),
            path: PathBuf::from("/tmp/test"),
        };
        vault
            .add_entry(OtpEntry::new_totp("github", "JBSWY3DPEHPK3PXP"))
            .unwrap();
        let result = vault.add_entry(OtpEntry::new_totp("GitHub", "ANOTHER"));
        assert!(result.is_err());
    }

    #[test]
    fn test_remove_entry() {
        let mut vault = Vault {
            entries: Vec::new(),
            path: PathBuf::from("/tmp/test"),
        };
        vault
            .add_entry(OtpEntry::new_totp("github", "JBSWY3DPEHPK3PXP"))
            .unwrap();
        let removed = vault.remove_entry("GitHub").unwrap();
        assert_eq!(removed.name, "github");
        assert!(vault.entries.is_empty());
    }

    #[test]
    fn test_find_entry() {
        let mut vault = Vault {
            entries: Vec::new(),
            path: PathBuf::from("/tmp/test"),
        };
        vault
            .add_entry(OtpEntry::new_totp("github", "JBSWY3DPEHPK3PXP"))
            .unwrap();
        assert!(vault.find_entry("GitHub").is_some());
        assert!(vault.find_entry("nonexistent").is_none());
    }
}
