use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState},
};

use super::app::{App, ConfirmAction, Mode};
use crate::core::entry::OtpType;

// ─── Color palette ────────────────────────────────────────────────────────────
const C_BG: Color = Color::Rgb(18, 18, 30);         // Near-black blue-tinted bg
const C_SURFACE: Color = Color::Rgb(28, 28, 46);    // Panel surface
const C_BORDER: Color = Color::Rgb(80, 80, 130);    // Muted border
const C_ACCENT: Color = Color::Rgb(130, 100, 240);  // Purple accent
const C_TEXT: Color = Color::Rgb(220, 220, 235);    // Primary text
const C_DIM: Color = Color::Rgb(110, 110, 140);     // Dimmed text
const C_GREEN: Color = Color::Rgb(80, 220, 140);    // Healthy time
const C_YELLOW: Color = Color::Rgb(255, 200, 80);   // Warning time
const C_RED: Color = Color::Rgb(255, 90, 90);       // Critical time
const C_SELECTED: Color = Color::Rgb(50, 40, 90);   // Selected row bg
const C_CODE: Color = Color::Rgb(160, 230, 255);    // OTP code digits
const C_COPY_FG: Color = Color::Rgb(18, 18, 30);
const C_COPY_BG: Color = Color::Rgb(130, 100, 240);

// ─── Top-level draw ────────────────────────────────────────────────────────────
pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();

    // Background
    f.render_widget(
        Block::default().style(Style::default().bg(C_BG)),
        area,
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Min(5),    // entry list
            Constraint::Length(3), // status bar / search
            Constraint::Length(1), // keybindings hint
        ])
        .split(area);

    draw_header(f, chunks[0]);
    draw_entries(f, app, chunks[1]);
    draw_status(f, app, chunks[2]);
    draw_hints(f, app, chunks[3]);

    // Overlays
    if let Mode::Confirm(action) = &app.mode {
        draw_confirm(f, action, area);
    }
}

// ─── Header ────────────────────────────────────────────────────────────────────
fn draw_header(f: &mut Frame, area: Rect) {
    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(C_ACCENT))
        .border_type(BorderType::Thick)
        .style(Style::default().bg(C_SURFACE));

    let title = Paragraph::new(Line::from(vec![
        Span::styled("🔐 ", Style::default()),
        Span::styled("2FAS", Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled(
            "  Terminal Authenticator",
            Style::default().fg(C_DIM),
        ),
    ]))
    .block(block)
    .alignment(Alignment::Left);

    f.render_widget(title, area);
}

// ─── Entry Table ───────────────────────────────────────────────────────────────
fn draw_entries(f: &mut Frame, app: &App, area: Rect) {
    let filtered = app.filtered_indices();

    let header = Row::new(vec![
        Cell::from("  NAME").style(Style::default().fg(C_DIM).add_modifier(Modifier::BOLD)),
        Cell::from("ISSUER").style(Style::default().fg(C_DIM).add_modifier(Modifier::BOLD)),
        Cell::from("CODE").style(Style::default().fg(C_DIM).add_modifier(Modifier::BOLD)),
        Cell::from("EXPIRES").style(Style::default().fg(C_DIM).add_modifier(Modifier::BOLD)),
        Cell::from("TYPE").style(Style::default().fg(C_DIM).add_modifier(Modifier::BOLD)),
    ])
    .height(1);

    let rows: Vec<Row> = filtered
        .iter()
        .map(|&idx| {
            let ev = &app.entries[idx];
            let is_selected = idx == app.selected;

            // Name column (with selection indicator)
            let name_prefix = if is_selected { "▶ " } else { "  " };
            let name_style = if is_selected {
                Style::default().fg(C_TEXT).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(C_TEXT)
            };
            let name_cell = Cell::from(format!("{}{}", name_prefix, ev.entry.name))
                .style(name_style);

            // Issuer
            let issuer = ev.entry.issuer.as_deref().unwrap_or("—").to_string();
            let issuer_cell = Cell::from(issuer).style(Style::default().fg(C_DIM));

            // Code — big and bold
            let code_cell = Cell::from(ev.formatted_code())
                .style(Style::default().fg(C_CODE).add_modifier(Modifier::BOLD));

            // Countdown bar / HOTP indicator
            let expire_cell = if ev.is_totp() {
                let bar = build_progress_bar(ev.time_remaining, ev.period, 12);
                let bar_color = time_color(ev.time_remaining);
                Cell::from(format!("{} {}s", bar, ev.time_remaining))
                    .style(Style::default().fg(bar_color))
            } else {
                Cell::from("HOTP").style(Style::default().fg(C_DIM))
            };

            // Type label
            let type_label = match &ev.entry.otp_type {
                OtpType::Totp { period } => format!("TOTP/{}s", period),
                OtpType::Hotp { counter } => format!("HOTP/{}", counter),
            };
            let type_cell = Cell::from(type_label).style(Style::default().fg(C_DIM));

            let row_style = if is_selected {
                Style::default().bg(C_SELECTED)
            } else {
                Style::default().bg(C_BG)
            };

            Row::new(vec![name_cell, issuer_cell, code_cell, expire_cell, type_cell])
                .style(row_style)
                .height(1)
        })
        .collect();

    let empty_msg = if app.entries.is_empty() {
        "  No entries found. Press 'q' to quit and use: 2fas add --secret <S> <name>"
    } else {
        "  No matching entries"
    };

    let table = if rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from(empty_msg).style(Style::default().fg(C_DIM)),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Percentage(30),
                Constraint::Percentage(20),
                Constraint::Percentage(18),
                Constraint::Percentage(22),
                Constraint::Percentage(10),
            ],
        )
    } else {
        Table::new(
            rows,
            [
                Constraint::Percentage(28),
                Constraint::Percentage(18),
                Constraint::Percentage(18),
                Constraint::Percentage(26),
                Constraint::Percentage(10),
            ],
        )
    };

    let table = table
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(C_BORDER))
                .style(Style::default().bg(C_SURFACE))
                .title(Span::styled(
                    format!(" {} entries ", filtered.len()),
                    Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD),
                ))
                .title_alignment(Alignment::Right),
        )
        .row_highlight_style(Style::default().bg(C_SELECTED));

    // Use TableState for proper highlight — but since we're manually marking via ▶,
    // we pass a dummy TableState to avoid double-highlight.
    let mut state = TableState::default();
    f.render_stateful_widget(table, area, &mut state);
}

// ─── Status bar / Search ───────────────────────────────────────────────────────
fn draw_status(f: &mut Frame, app: &App, area: Rect) {
    let content: Line = match &app.mode {
        Mode::Search => Line::from(vec![
            Span::styled(
                " 🔍 Search: ",
                Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                app.search.as_str(),
                Style::default().fg(C_TEXT),
            ),
            Span::styled("█", Style::default().fg(C_ACCENT)), // cursor
        ]),
        Mode::Message(msg) => Line::from(vec![Span::styled(
            format!(" {}", msg),
            Style::default().fg(C_GREEN).add_modifier(Modifier::BOLD),
        )]),
        _ => {
            if let Some(msg) = &app.clipboard_msg {
                Line::from(vec![
                    Span::styled(" ", Style::default()),
                    Span::styled(
                        msg.as_str(),
                        Style::default().fg(C_COPY_FG).bg(C_COPY_BG).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" ", Style::default()),
                ])
            } else {
                // Show selected entry details
                if let Some(ev) = app.entries.get(app.selected) {
                    let algo = ev.entry.algorithm.to_string();
                    let digits = ev.entry.digits;
                    Line::from(vec![
                        Span::styled(" 📋 ", Style::default()),
                        Span::styled(&ev.entry.name, Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD)),
                        Span::styled(
                            format!("  {}·{}d", algo, digits),
                            Style::default().fg(C_DIM),
                        ),
                    ])
                } else {
                    Line::from("")
                }
            }
        }
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(C_BORDER))
        .style(Style::default().bg(C_SURFACE));

    f.render_widget(Paragraph::new(content).block(block), area);
}

// ─── Keybinding hints ─────────────────────────────────────────────────────────
fn draw_hints(f: &mut Frame, app: &App, area: Rect) {
    let hints = match &app.mode {
        Mode::Search => vec![
            hint("Enter", "confirm"),
            hint("Esc", "cancel"),
            hint("Backspace", "delete char"),
        ],
        _ => vec![
            hint("j/k ↑↓", "navigate"),
            hint("Enter/c", "copy"),
            hint("/", "search"),
            hint("d", "delete"),
            hint("q", "quit"),
        ],
    };

    let mut spans = vec![Span::styled(" ", Style::default())];
    for (i, (key, desc)) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ", Style::default()));
        }
        spans.push(Span::styled(
            format!("[{}]", key),
            Style::default()
                .fg(C_BG)
                .bg(C_ACCENT)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}", desc),
            Style::default().fg(C_DIM),
        ));
    }

    f.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(C_BG)),
        area,
    );
}

fn hint(key: &str, desc: &str) -> (String, String) {
    (key.to_string(), desc.to_string())
}

// ─── Confirm dialog ───────────────────────────────────────────────────────────
fn draw_confirm(f: &mut Frame, action: &ConfirmAction, area: Rect) {
    let msg = match action {
        ConfirmAction::Delete(idx) => format!("Delete entry #{}?", idx + 1),
    };

    let dialog_area = centered_rect(50, 7, area);

    f.render_widget(Clear, dialog_area);

    let block = Block::default()
        .title(Span::styled(
            " ⚠️  Confirm ",
            Style::default().fg(C_RED).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(C_RED))
        .style(Style::default().bg(C_SURFACE));

    let content = Paragraph::new(vec![
        Line::from(""),
        Line::from(Span::styled(
            msg,
            Style::default().fg(C_TEXT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [Y]", Style::default().fg(C_BG).bg(C_RED).add_modifier(Modifier::BOLD)),
            Span::styled(" Yes   ", Style::default().fg(C_DIM)),
            Span::styled("[N]", Style::default().fg(C_BG).bg(C_ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(" No", Style::default().fg(C_DIM)),
        ]),
    ])
    .block(block)
    .alignment(Alignment::Center);

    f.render_widget(content, dialog_area);
}

// ─── Helpers ──────────────────────────────────────────────────────────────────
fn build_progress_bar(remaining: u32, period: u32, width: u32) -> String {
    if period == 0 {
        return "░".repeat(width as usize);
    }
    let filled = ((remaining as f32 / period as f32) * width as f32).round() as u32;
    let filled = filled.min(width);
    let empty = width - filled;
    format!("{}{}", "█".repeat(filled as usize), "░".repeat(empty as usize))
}

fn time_color(remaining: u32) -> Color {
    if remaining <= 5 {
        C_RED
    } else if remaining <= 10 {
        C_YELLOW
    } else {
        C_GREEN
    }
}

/// Create a centered rectangle of `percent_x` width and `height` lines.
fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
