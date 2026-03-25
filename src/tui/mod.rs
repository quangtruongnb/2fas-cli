pub mod app;
pub mod event;
pub mod ui;

use anyhow::Result;
use crossterm::{
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io;

use crate::crypto::keychain;
use crate::crypto::vault::Vault;

/// Launch the interactive TUI.
pub fn run() -> Result<()> {
    let vault_path = Vault::default_path()?;

    if !vault_path.exists() {
        println!("No vault found. Add an entry with: 2fas add --secret <SECRET> <name>");
        println!("Or import from a URI: 2fas add --uri \"otpauth://totp/...\"");
        return Ok(());
    }

    let (password, from_prompt) = keychain::get_or_prompt_password()?;
    let vault = Vault::load(&vault_path, &password)?;
    if from_prompt {
        keychain::cache_password_after_success(&password)?;
    }

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    // Run app
    let mut app = app::App::new(vault.entries);
    let result = event::run_event_loop(&mut terminal, &mut app);

    // Restore terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}
