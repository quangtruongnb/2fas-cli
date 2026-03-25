use anyhow::Result;

const SERVICE_NAME: &str = "2fas";
const USER_NAME: &str = "master";

/// Store the master password in the OS keychain.
pub fn store_master_key(password: &str) -> Result<()> {
    let entry = keyring::Entry::new(SERVICE_NAME, USER_NAME)?;
    entry.set_password(password)?;
    Ok(())
}

/// Retrieve the master password from the OS keychain.
/// Returns `None` if no password is stored.
pub fn retrieve_master_key() -> Result<Option<String>> {
    let entry = keyring::Entry::new(SERVICE_NAME, USER_NAME)?;
    match entry.get_password() {
        Ok(password) => Ok(Some(password)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Clear the cached master password from the OS keychain.
pub fn clear_master_key() -> Result<()> {
    let entry = keyring::Entry::new(SERVICE_NAME, USER_NAME)?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()), // Already cleared
        Err(e) => Err(e.into()),
    }
}

/// Get the master password: try keychain first, then prompt the user.
///
/// Returns `(password, from_prompt)` where `from_prompt` is `true` if the
/// password came from user input (and should be cached after a successful vault
/// open) or `false` if it was already retrieved from the keychain (no write
/// needed).
pub fn get_or_prompt_password() -> Result<(String, bool)> {
    // Try keychain first — no write needed
    if let Some(password) = retrieve_master_key()? {
        return Ok((password, false));
    }

    // Fall back to interactive prompt — caller should cache on success
    let password = rpassword::prompt_password("🔐 Master password: ")?;
    Ok((password, true))
}

/// Cache the master password in the keychain after a successful vault access.
pub fn cache_password_after_success(password: &str) -> Result<()> {
    store_master_key(password)?;
    Ok(())
}

/// Prompt for a new master password with confirmation.
pub fn prompt_new_password() -> Result<String> {
    let password = rpassword::prompt_password("🔐 Set master password: ")?;
    let confirm = rpassword::prompt_password("🔐 Confirm master password: ")?;

    if password != confirm {
        anyhow::bail!("Passwords do not match");
    }

    if password.is_empty() {
        anyhow::bail!("Password cannot be empty");
    }

    Ok(password)
}
