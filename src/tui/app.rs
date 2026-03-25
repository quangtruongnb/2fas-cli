use crate::core::entry::{OtpEntry, OtpType};
use crate::core::otp;

/// Current UI mode.
#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    /// Normal browsing — arrow keys to navigate, keybindings active
    Normal,
    /// Text search is active — typing filters the list
    Search,
    /// Confirmation dialog visible (e.g. delete)
    Confirm(ConfirmAction),
    /// Non-fatal message shown in status bar
    Message(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConfirmAction {
    Delete(usize), // index into `entries`
}

/// A displayable OTP entry with the cached current code.
pub struct EntryView {
    pub entry: OtpEntry,
    pub code: String,
    pub time_remaining: u32,
    pub period: u32,
}

impl EntryView {
    pub fn from_entry(entry: OtpEntry) -> Self {
        let code = otp::generate_code(&entry).unwrap_or_else(|_| "------".to_string());
        let (time_remaining, period) = match &entry.otp_type {
            OtpType::Totp { period } => (otp::time_remaining(*period), *period),
            OtpType::Hotp { .. } => (0, 30),
        };
        Self {
            entry,
            code,
            time_remaining,
            period,
        }
    }

    /// Refresh the code (called each tick).
    pub fn refresh(&mut self) {
        self.code = otp::generate_code(&self.entry).unwrap_or_else(|_| "------".to_string());
        if let OtpType::Totp { period } = &self.entry.otp_type {
            self.time_remaining = otp::time_remaining(*period);
            self.period = *period;
        }
    }

    /// Formatted code with a space in the middle.
    pub fn formatted_code(&self) -> String {
        let c = &self.code;
        match c.len() {
            6 => format!("{} {}", &c[..3], &c[3..]),
            8 => format!("{} {}", &c[..4], &c[4..]),
            _ => c.clone(),
        }
    }

    pub fn is_totp(&self) -> bool {
        matches!(self.entry.otp_type, OtpType::Totp { .. })
    }
}

/// Full application state.
pub struct App {
    /// All entries from the vault.
    pub entries: Vec<EntryView>,
    /// Currently selected index in the *filtered* list.
    pub selected: usize,
    /// Current UI mode.
    pub mode: Mode,
    /// Search / filter string.
    pub search: String,
    /// Whether the app should exit.
    pub should_quit: bool,
    /// Last clipboard action message.
    pub clipboard_msg: Option<String>,
    /// Tick counter (incremented by the event loop timer).
    pub tick: u64,
}

impl App {
    pub fn new(entries: Vec<OtpEntry>) -> Self {
        let views = entries.into_iter().map(EntryView::from_entry).collect();
        Self {
            entries: views,
            selected: 0,
            mode: Mode::Normal,
            search: String::new(),
            should_quit: false,
            clipboard_msg: None,
            tick: 0,
        }
    }

    /// Indices of entries that match the current search string.
    pub fn filtered_indices(&self) -> Vec<usize> {
        if self.search.is_empty() {
            (0..self.entries.len()).collect()
        } else {
            let query = self.search.to_lowercase();
            self.entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    e.entry.name.to_lowercase().contains(&query)
                        || e.entry
                            .issuer
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                })
                .map(|(i, _)| i)
                .collect()
        }
    }

    /// Move selection down.
    pub fn next(&mut self) {
        let filtered = self.filtered_indices();
        if filtered.is_empty() {
            return;
        }
        let pos = filtered
            .iter()
            .position(|&i| self.entries[i].entry.name == self.selected_name())
            .unwrap_or(0);
        let next_pos = (pos + 1) % filtered.len();
        self.selected = filtered[next_pos];
    }

    /// Move selection up.
    pub fn prev(&mut self) {
        let filtered = self.filtered_indices();
        if filtered.is_empty() {
            return;
        }
        let pos = filtered
            .iter()
            .position(|&i| self.entries[i].entry.name == self.selected_name())
            .unwrap_or(0);
        let prev_pos = if pos == 0 { filtered.len() - 1 } else { pos - 1 };
        self.selected = filtered[prev_pos];
    }

    fn selected_name(&self) -> String {
        self.entries
            .get(self.selected)
            .map(|e| e.entry.name.clone())
            .unwrap_or_default()
    }

    /// Copy current entry's code to clipboard.
    pub fn copy_to_clipboard(&mut self) {
        if let Some(entry) = self.entries.get(self.selected) {
            match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(&entry.code)) {
                Ok(()) => {
                    self.clipboard_msg = Some(format!("📋 Copied {} to clipboard!", entry.entry.name));
                }
                Err(e) => {
                    self.clipboard_msg = Some(format!("⚠️  Clipboard error: {}", e));
                }
            }
        }
    }

    /// Refresh all TOTP codes on each tick.
    pub fn on_tick(&mut self) {
        self.tick += 1;
        for entry in &mut self.entries {
            entry.refresh();
        }
        // Clear clipboard message after ~3 ticks (3 seconds)
        if self.tick % 3 == 0 {
            self.clipboard_msg = None;
        }
    }

    /// Ensure selected index is valid for the current filter.
    pub fn clamp_selection(&mut self) {
        let filtered = self.filtered_indices();
        if filtered.is_empty() {
            return;
        }
        if !filtered.contains(&self.selected) {
            self.selected = filtered[0];
        }
    }
}
