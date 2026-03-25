use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{Terminal, backend::Backend};
use std::time::{Duration, Instant};

use super::app::{App, ConfirmAction, Mode};

const TICK_RATE_MS: u64 = 1000; // 1-second tick

/// Main event loop: draws UI, polls for keyboard events, ticks every second.
pub fn run_event_loop<B: Backend>(terminal: &mut Terminal<B>, app: &mut App) -> Result<()> {
    let mut last_tick = Instant::now();

    loop {
        terminal.draw(|f| super::ui::draw(f, app))?;

        let timeout = TICK_RATE_MS
            .saturating_sub(last_tick.elapsed().as_millis() as u64);

        if event::poll(Duration::from_millis(timeout))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                handle_key(app, key.code, key.modifiers);
            }
        }

        if last_tick.elapsed() >= Duration::from_millis(TICK_RATE_MS) {
            app.on_tick();
            last_tick = Instant::now();
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    match &app.mode.clone() {
        Mode::Normal => handle_normal(app, code, modifiers),
        Mode::Search => handle_search(app, code),
        Mode::Confirm(action) => handle_confirm(app, code, action.clone()),
        Mode::Message(_) => {
            // Any key dismisses the message
            app.mode = Mode::Normal;
        }
    }
}

fn handle_normal(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    match code {
        // Quit
        KeyCode::Char('q') | KeyCode::Esc => {
            app.should_quit = true;
        }
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
            app.should_quit = true;
        }

        // Navigation
        KeyCode::Down | KeyCode::Char('j') => app.next(),
        KeyCode::Up | KeyCode::Char('k') => app.prev(),

        // Copy to clipboard
        KeyCode::Char('c') | KeyCode::Enter => {
            app.copy_to_clipboard();
        }

        // Search
        KeyCode::Char('/') => {
            app.search.clear();
            app.mode = Mode::Search;
        }

        // Delete entry
        KeyCode::Char('d') => {
            let filtered = app.filtered_indices();
            if !filtered.is_empty() {
                let idx = filtered
                    .iter()
                    .position(|&i| i == app.selected)
                    .map(|p| filtered[p])
                    .unwrap_or(app.selected);
                app.mode = Mode::Confirm(ConfirmAction::Delete(idx));
            }
        }

        _ => {}
    }
}

fn handle_search(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc => {
            app.search.clear();
            app.mode = Mode::Normal;
            app.clamp_selection();
        }
        KeyCode::Enter => {
            // Confirm search, stay on current selection
            app.mode = Mode::Normal;
            app.clamp_selection();
        }
        KeyCode::Backspace => {
            app.search.pop();
            app.clamp_selection();
        }
        KeyCode::Char(c) => {
            app.search.push(c);
            app.clamp_selection();
        }
        _ => {}
    }
}

fn handle_confirm(app: &mut App, code: KeyCode, action: ConfirmAction) {
    match code {
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            match action {
                ConfirmAction::Delete(idx) => {
                    if idx < app.entries.len() {
                        let name = app.entries[idx].entry.name.clone();
                        app.entries.remove(idx);
                        // Clamp selected
                        if app.selected >= app.entries.len() && !app.entries.is_empty() {
                            app.selected = app.entries.len() - 1;
                        }
                        app.mode = Mode::Message(format!("🗑️  Removed '{}'", name));
                    }
                }
            }
        }
        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
            app.mode = Mode::Normal;
        }
        _ => {}
    }
}
