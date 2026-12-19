use std::collections::BTreeMap;
use std::net::SocketAddr;

use chrono::{Local, TimeZone};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::config::AppConfig;
use crate::protocol::udp::PeerStatus;
use crate::state::{ChatMessage, PeerInfo, PeerSource, TransferDirection};
use crate::storage::history::MessageKind;
use crate::ui::file_picker::FilePickerState;
use crate::ui::input::InputBuffer;

const MAX_SYSTEM_LOGS: usize = 200;

#[derive(Debug, Clone, Copy)]
pub struct CommandSpec {
    pub cmd: &'static str,
    pub usage: &'static str,
    pub desc: &'static str,
    pub has_arg: bool,
}

pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        cmd: "/list",
        usage: "/list",
        desc: "Show online users",
        has_arg: false,
    },
    CommandSpec {
        cmd: "/chat",
        usage: "/chat <name|number>",
        desc: "Open chat with a peer",
        has_arg: true,
    },
    CommandSpec {
        cmd: "/send",
        usage: "/send [file]",
        desc: "Pick or send file to partner",
        has_arg: true,
    },
    CommandSpec {
        cmd: "/leave",
        usage: "/leave",
        desc: "Close current chat",
        has_arg: false,
    },
    CommandSpec {
        cmd: "/status",
        usage: "/status <online|away>",
        desc: "Change your presence status",
        has_arg: true,
    },
    CommandSpec {
        cmd: "/help",
        usage: "/help",
        desc: "Show all commands",
        has_arg: false,
    },
    CommandSpec {
        cmd: "/quit",
        usage: "/quit",
        desc: "Exit the program",
        has_arg: false,
    },
];

/// Returns matching command suggestions while typing a `/command` prefix (before arguments).
pub fn matching_commands(input: &str) -> Vec<&'static CommandSpec> {
    if !input.starts_with('/') || input.contains(char::is_whitespace) {
        return Vec::new();
    }
    let lower = input.to_ascii_lowercase();
    COMMANDS
        .iter()
        .filter(|spec| spec.cmd.starts_with(&lower))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Input,
    Peers,
}

#[derive(Debug, Clone)]
pub struct TransferView {
    pub direction: TransferDirection,
    pub peer_name: String,
    pub filename: String,
    pub transferred: u64,
    pub total: u64,
}

/// Complete client-side TUI view state owned by the main thread.
pub struct UiState {
    pub my_status: PeerStatus,
    pub focus: FocusPane,
    pub selected_peer: usize,
    pub selected_suggestion: usize,
    pub chat_scroll_from_bottom: usize,
    pub input: InputBuffer,
    pub system_logs: Vec<String>,
    pub active_transfers: BTreeMap<u64, TransferView>,
    pub file_picker: Option<FilePickerState>,
}

impl UiState {
    pub fn new(config: &AppConfig) -> Self {
        let logs = vec![
            format!(
                "[*] Node '{}' listening on TCP {} & UDP {}",
                config.name, config.tcp_port, config.udp_port
            ),
            "[*] Type /help for commands, Ctrl+F to browse files, or Tab to pick a peer."
                .to_string(),
        ];
        Self {
            my_status: PeerStatus::Online,
            focus: FocusPane::Input,
            selected_peer: 0,
            selected_suggestion: 0,
            chat_scroll_from_bottom: 0,
            input: InputBuffer::new(),
            system_logs: logs,
            active_transfers: BTreeMap::new(),
            file_picker: None,
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        self.system_logs.push(msg.into());
        if self.system_logs.len() > MAX_SYSTEM_LOGS {
            let excess = self.system_logs.len() - MAX_SYSTEM_LOGS;
            self.system_logs.drain(0..excess);
        }
    }

    pub fn clamp_selection(&mut self, peer_count: usize) {
        if peer_count == 0 {
            self.selected_peer = 0;
        } else if self.selected_peer >= peer_count {
            self.selected_peer = peer_count - 1;
        }
    }
}

pub struct RenderSnapshot<'a> {
    pub config: &'a AppConfig,
    pub peers: &'a [PeerInfo],
    pub unread_counts: &'a [(SocketAddr, usize)],
    pub active_partner: Option<&'a (String, SocketAddr)>,
    pub messages: &'a [ChatMessage],
    pub ui: &'a UiState,
}

/// Draws the entire multi-pane terminal dashboard.
pub fn draw_dashboard(frame: &mut Frame, snap: &RenderSnapshot<'_>) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top Header
            Constraint::Min(10),   // Main body (Peers | Chat + Transfers + Input)
            Constraint::Length(1), // Footer hints
        ])
        .split(frame.area());

    draw_header(frame, root[0], snap);

    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(root[1]);

    draw_peers_pane(frame, columns[0], snap);
    draw_right_pane(frame, columns[1], snap);
    draw_footer(frame, root[2]);
}

fn draw_header(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let (status_dot, status_color) = match snap.ui.my_status {
        PeerStatus::Online => ("● online", Color::Green),
        PeerStatus::Away => ("◐ away", Color::Yellow),
    };

    let partner_span = match snap.active_partner {
        Some((name, addr)) => Span::styled(
            format!("Chatting with {name} ({addr})"),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        None => Span::styled("Lobby (no active chat)", Style::default().fg(Color::DarkGray)),
    };

    let line = Line::from(vec![
        Span::styled(
            format!(" {} ", snap.config.name),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(status_dot, Style::default().fg(status_color).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!("  |  TCP:{}  UDP:{}  |  ", snap.config.tcp_port, snap.config.udp_port),
            Style::default().fg(Color::Gray),
        ),
        Span::styled("[E2EE] ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        partner_span,
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(" LAN Chat & File Sharing ");
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn draw_peers_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let border_color = if snap.ui.focus == FocusPane::Peers {
        Color::Cyan
    } else {
        Color::DarkGray
    };

    let title = format!(" Online Peers ({}) ", snap.peers.len());
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(title);

    if snap.peers.is_empty() {
        let empty = Paragraph::new("Waiting for peers...\n(UDP broadcast every 3s)")
            .style(Style::default().fg(Color::DarkGray))
            .wrap(Wrap { trim: true })
            .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let items: Vec<ListItem> = snap
        .peers
        .iter()
        .enumerate()
        .map(|(idx, peer)| {
            let is_active = snap
                .active_partner
                .map(|(_, addr)| *addr == peer.addr)
                .unwrap_or(false);
            let unread = snap
                .unread_counts
                .iter()
                .find(|(addr, _)| *addr == peer.addr)
                .map(|(_, c)| *c)
                .unwrap_or(0);

            let (dot, dot_color) = match peer.status {
                PeerStatus::Online => ("●", Color::Green),
                PeerStatus::Away => ("◐", Color::Yellow),
            };
            let prefix = if is_active { "▶ " } else { "  " };

            let mut spans = vec![
                Span::styled(prefix, Style::default().fg(Color::Cyan)),
                Span::styled(format!("{}. ", idx + 1), Style::default().fg(Color::DarkGray)),
                Span::styled(dot, Style::default().fg(dot_color)),
                Span::raw(" "),
                Span::styled(
                    peer.name.clone(),
                    if is_active {
                        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    },
                ),
                Span::styled(
                    match &peer.source {
                        PeerSource::Lan => " [LAN]",
                        PeerSource::Wan { .. } => " [WAN]",
                    },
                    Style::default().fg(match &peer.source {
                        PeerSource::Lan => Color::DarkGray,
                        PeerSource::Wan { .. } => Color::Blue,
                    }),
                ),
            ];
            if unread > 0 {
                spans.push(Span::styled(
                    format!(" [{unread}]"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut list_state = ListState::default();
    if snap.ui.focus == FocusPane::Peers {
        list_state.select(Some(snap.ui.selected_peer.min(snap.peers.len() - 1)));
    }

    let list = List::new(items).block(block).highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn draw_right_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let transfer_height = if snap.ui.active_transfers.is_empty() {
        0
    } else {
        (snap.ui.active_transfers.len() as u16).min(3) + 2
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(6),                  // Chat / Lobby messages
            Constraint::Length(transfer_height), // Active file transfers
            Constraint::Length(6),               // Recent alerts / AI / E2EE log
            Constraint::Length(3),               // Input box
        ])
        .split(area);

    draw_chat_pane(frame, chunks[0], snap);
    if transfer_height > 0 {
        draw_transfers_pane(frame, chunks[1], snap);
    }
    draw_alerts_pane(frame, chunks[2], snap);
    draw_input_pane(frame, chunks[3], snap);

    if let Some(picker) = &snap.ui.file_picker {
        draw_file_picker_modal(frame, picker);
    } else if snap.ui.focus == FocusPane::Input {
        let suggestions = matching_commands(snap.ui.input.text());
        if !suggestions.is_empty() {
            draw_command_suggestions(frame, chunks[3], &suggestions, snap.ui.selected_suggestion);
        }
    }
}

fn draw_chat_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let title = match snap.active_partner {
        Some((name, addr)) => format!(" Chat — {} <-> {name} ({addr}) ", snap.config.name),
        None => format!(" Chat — {} (Lobby) ", snap.config.name),
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue))
        .title(title);

    let lines: Vec<Line> = if snap.active_partner.is_some() {
        if snap.messages.is_empty() {
            vec![Line::from(Span::styled(
                "No messages yet. Type below and press Enter to start chatting!",
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            snap.messages.iter().map(format_chat_line).collect()
        }
    } else {
        snap.ui
            .system_logs
            .iter()
            .map(|l| Line::from(Span::raw(l.as_str())))
            .collect()
    };

    let inner_height = area.height.saturating_sub(2) as usize;
    let total_lines = lines.len();
    let max_scroll = total_lines.saturating_sub(inner_height);
    let scroll_from_top = max_scroll.saturating_sub(snap.ui.chat_scroll_from_bottom.min(max_scroll));

    let para = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_from_top as u16, 0));
    frame.render_widget(para, area);
}

fn format_chat_line(msg: &ChatMessage) -> Line<'static> {
    let time_str = format_hhmmss(msg.timestamp_ms);
    let (sender_style, text_style) = if msg.kind == MessageKind::File {
        (
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
            Style::default().fg(Color::Magenta),
        )
    } else if msg.from_self {
        (
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
            Style::default().fg(Color::White),
        )
    } else {
        (
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
            Style::default().fg(Color::White),
        )
    };

    Line::from(vec![
        Span::styled(format!("[{time_str}] "), Style::default().fg(Color::DarkGray)),
        Span::styled(format!("[{}] ", msg.sender_name), sender_style),
        Span::styled(msg.text.clone(), text_style),
    ])
}

fn draw_transfers_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta))
        .title(" File Transfers ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let count = snap.ui.active_transfers.len().min(3);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(vec![Constraint::Length(1); count])
        .split(inner);

    for (row, transfer) in rows.iter().zip(snap.ui.active_transfers.values().take(3)) {
        let pct = if transfer.total == 0 {
            100
        } else {
            ((transfer.transferred * 100) / transfer.total).min(100)
        };
        let arrow = match transfer.direction {
            TransferDirection::Send => "↑",
            TransferDirection::Receive => "↓",
        };
        let label = format!(
            "{arrow} {} ({}) — {}% ({}/{})",
            transfer.filename,
            transfer.peer_name,
            pct,
            human_bytes(transfer.transferred),
            human_bytes(transfer.total),
        );
        let gauge = Gauge::default()
            .gauge_style(Style::default().fg(Color::Magenta).bg(Color::Black))
            .percent(pct as u16)
            .label(label);
        frame.render_widget(gauge, *row);
    }
}

fn draw_alerts_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(" Events & Notifications ");

    let tail_start = snap.ui.system_logs.len().saturating_sub(4);
    let lines: Vec<Line> = snap.ui.system_logs[tail_start..]
        .iter()
        .map(|s| Line::from(Span::styled(s.as_str(), Style::default().fg(Color::Gray))))
        .collect();

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), area);
}

fn draw_input_pane(frame: &mut Frame, area: Rect, snap: &RenderSnapshot<'_>) {
    let border_color = if snap.ui.focus == FocusPane::Input {
        Color::Green
    } else {
        Color::DarkGray
    };

    let prompt_title = match snap.active_partner {
        Some((partner, _)) => format!(" [{} -> {partner}] > ", snap.config.name),
        None => format!(" [{}] > ", snap.config.name),
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(prompt_title);

    let input_text = snap.ui.input.text();
    let para = Paragraph::new(input_text).block(block);
    frame.render_widget(para, area);

    if snap.ui.focus == FocusPane::Input && snap.ui.file_picker.is_none() {
        let inner_width = area.width.saturating_sub(2) as usize;
        let col = snap.ui.input.cursor_char_col().min(inner_width.saturating_sub(1));
        frame.set_cursor_position((area.x + 1 + col as u16, area.y + 1));
    }
}

fn draw_file_picker_modal(frame: &mut Frame, picker: &FilePickerState) {
    let area = frame.area();
    let width = (area.width * 72 / 100).max(40).min(area.width);
    let height = (area.height * 72 / 100).max(12).min(area.height);
    let modal = Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    };

    let items: Vec<ListItem> = picker
        .entries
        .iter()
        .map(|entry| {
            if entry.is_parent {
                ListItem::new(Line::from(Span::styled(
                    "  [..] (Parent Directory)",
                    Style::default().fg(Color::Yellow),
                )))
            } else if entry.is_dir {
                ListItem::new(Line::from(vec![
                    Span::styled("  [DIR]  ", Style::default().fg(Color::Cyan)),
                    Span::styled(&entry.name, Style::default().fg(Color::Cyan)),
                ]))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled("  [FILE] ", Style::default().fg(Color::Green)),
                    Span::styled(
                        format!("{:<36} ", entry.name),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        human_bytes(entry.size),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            }
        })
        .collect();

    let mut list_state = ListState::default();
    if !picker.entries.is_empty() {
        list_state.select(Some(picker.selected.min(picker.entries.len() - 1)));
    }

    let title = format!(
        " Select File ({}) — Enter: Open/Send | Backspace: Up | Esc: Cancel ",
        picker.current_dir.display()
    );
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Magenta))
                .title(title),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

    frame.render_widget(Clear, modal);
    frame.render_stateful_widget(list, modal, &mut list_state);
}

fn draw_command_suggestions(
    frame: &mut Frame,
    input_area: Rect,
    suggestions: &[&CommandSpec],
    selected: usize,
) {
    let height = (suggestions.len() as u16 + 2).min(input_area.y);
    if height < 3 {
        return;
    }
    let popup_area = Rect {
        x: input_area.x,
        y: input_area.y.saturating_sub(height),
        width: input_area.width.min(62),
        height,
    };

    let items: Vec<ListItem> = suggestions
        .iter()
        .map(|spec| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<24}", spec.usage),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(spec.desc, Style::default().fg(Color::Gray)),
            ]))
        })
        .collect();

    let mut list_state = ListState::default();
    list_state.select(Some(selected.min(suggestions.len() - 1)));

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Commands (Tab: autocomplete, ↑/↓: choose) "),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    frame.render_widget(Clear, popup_area);
    frame.render_stateful_widget(list, popup_area, &mut list_state);
}

fn draw_footer(frame: &mut Frame, area: Rect) {
    let hint = Paragraph::new(
        " /list  /chat  /send  /leave  /status  /help  /quit  |  Ctrl+F: Pick File  |  Tab: Focus/Complete  PgUp/PgDn: Scroll",
    )
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(hint, area);
}

fn format_hhmmss(timestamp_ms: u64) -> String {
    let secs = (timestamp_ms / 1000) as i64;
    let nanos = ((timestamp_ms % 1000) * 1_000_000) as u32;
    Local
        .timestamp_opt(secs, nanos)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".to_string())
}

pub fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
