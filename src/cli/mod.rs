pub mod add;
pub mod code;
pub mod list;
pub mod lock;
pub mod passwd;
pub mod rm;

use clap::{Parser, Subcommand};

/// 🔐 2FAS — Terminal TOTP/HOTP Authenticator
#[derive(Parser)]
#[command(name = "2fas", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Add a new OTP entry
    Add(add::AddArgs),

    /// Generate an OTP code
    Code(code::CodeArgs),

    /// List all entries
    List,

    /// Remove an entry
    Rm(rm::RmArgs),

    /// Clear cached master password from keychain
    Lock,

    /// Change the vault master password
    Passwd,
}
