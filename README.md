# 🔐 2fas-cli

A secure, hybrid terminal 2FA authenticator for **TOTP** and **HOTP**, written in Rust.

- **Interactive TUI** — launches with `2fas`, live countdown bars, search, clipboard copy
- **Scriptable CLI** — `add`, `code`, `list`, `rm`, `lock`, `passwd`, `import`, `export`
- **Encrypted vault** — AES-256-GCM with Argon2id KDF
- **macOS Keychain** — master password cached via `keyring`, no repeated prompts
- **Import/Export** — 2FAS backups (encrypted & plain), Aegis JSON, `otpauth://` URIs

---

## Installation

```bash
git clone https://github.com/quangtruongnb/2fas-cli
cd 2fas-cli
cargo build --release
# Optionally install to PATH:
cargo install --path .
```

> **Requirements:** Rust 1.75+ · macOS (Keychain integration)

---

## Quick Start

```bash
# Add a TOTP entry
2fas add github --secret JBSWY3DPEHPK3PXP

# Or import from an otpauth:// URI
2fas add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

# Generate a code (+ copy to clipboard)
2fas code github --copy

# Launch the interactive TUI (no subcommand needed)
2fas
```

---

## TUI

Run `2fas` (no arguments) to open the interactive interface.

```
🔐  2FAS  Terminal Authenticator
╭─────────────────────────────────────────────────── 3 entries ╮
│  NAME         ISSUER      CODE        EXPIRES        TYPE     │
│▶ github       GitHub      482 916     ████████░░ 18s TOTP/30  │
│  aws-prod     Amazon      731 205     ██████████ 28s TOTP/30  │
│  cloudflare   Cloudflare  159 847     █░░░░░░░░░  4s TOTP/30  │
╰───────────────────────────────────────────────────────────────╯
│  📋  github · SHA1·6d                                         │
╰───────────────────────────────────────────────────────────────╯
 [j/k ↑↓] navigate  [Enter/c] copy  [/] search  [d] delete  [q] quit
```

| Key | Action |
|-----|--------|
| `j` / `↓` | Next entry |
| `k` / `↑` | Previous entry |
| `c` / `Enter` | Copy code to clipboard |
| `/` | Search / filter (Esc to cancel) |
| `d` | Delete entry (Y/N confirm) |
| `q` / `Esc` | Quit |

Countdown bar color: 🟢 >10s · 🟡 ≤10s · 🔴 ≤5s

---

## CLI Reference

```bash
2fas add <name> --secret <BASE32>          # Add TOTP entry
2fas add <name> --secret <S> --hotp        # Add HOTP entry
2fas add --uri "otpauth://..."             # Import from URI

2fas code <name>                           # Print OTP code
2fas code <name> --copy                    # Copy to clipboard

2fas list                                  # List all entries
2fas rm <name>                             # Remove entry
2fas rm <name> --force                     # Skip confirmation

2fas lock                                  # Clear keychain cache
2fas passwd                                # Change master password

2fas import backup.2fas                    # Import 2FAS backup (auto-decrypts if encrypted)
2fas import aegis-export.json              # Import Aegis export
2fas import backup.2fas --skip-duplicates  # Skip conflicting names

2fas export                                # JSON to stdout
2fas export -f uri                         # otpauth:// URIs to stdout
2fas export -o backup.json                 # Write JSON to file
```

---

## Import / Export

| Format | Import | Export |
|--------|--------|--------|
| 2FAS `.2fas` (unencrypted) | ✅ | — |
| 2FAS `.2fas` (encrypted) | ✅ prompts for backup password | — |
| Aegis JSON (unencrypted) | ✅ | — |
| Plain JSON | — | ✅ `--format json` |
| `otpauth://` URI list | — | ✅ `--format uri` |

---

## Security

| Layer | Detail |
|-------|--------|
| Vault encryption | AES-256-GCM authenticated encryption |
| Key derivation | Argon2id (from master password + random salt) |
| Vault file format | `[16-byte salt][12-byte nonce][ciphertext+tag]` |
| File permissions | Directory `0700`, vault file `0600` |
| Password caching | macOS Keychain via `keyring` |
| Memory safety | Secrets zeroed on drop via `zeroize` |
| 2FAS backup decrypt | PBKDF2-SHA256 + AES-256-GCM |

Vault is stored at `~/.2fas/vault.enc`.

---

## Standards Compliance

- **TOTP** — RFC 6238 (verified against Appendix B test vectors)
- **HOTP** — RFC 4226 (verified against Appendix D test vectors)
- **otpauth://** URI scheme — Google Authenticator Key URI Format

---

## License

[MIT](LICENSE)
