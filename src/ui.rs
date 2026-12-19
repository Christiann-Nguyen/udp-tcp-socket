pub mod file_picker;
pub mod input;
pub mod layout;

use std::io::{self, Stdout};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen, SetTitle,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::config::AppConfig;
use crate::net::discovery::DiscoveryHandle;
use crate::net::tcp::TcpChatManager;
use crate::net::wan::WanHandle;
use crate::protocol::udp::PeerStatus;
use crate::state::{AppEvent, ChatState, DiscoveryEvent, PeerRegistry, TransferDirection};
use crate::ui::file_picker::{complete_path_prefix, FilePickerState};
use crate::ui::layout::{
    draw_dashboard, human_bytes, matching_commands, FocusPane, RenderSnapshot, TransferView, UiState,
};

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter(initial_title: &str) -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, SetTitle(initial_title))?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));
}

fn update_window_title(my_name: &str, tcp_port: u16, partner: Option<&str>) {
    let title = match partner {
        Some(p) => format!("LAN Chat — {my_name} <-> {p}"),
        None => format!("LAN Chat — {my_name} (TCP:{tcp_port})"),
    };
    let _ = execute!(io::stdout(), SetTitle(title));
}

/// Runs the interactive Terminal Dashboard until the user runs `/quit` or presses `Ctrl+C`.
pub fn run_tui(
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    discovery: &DiscoveryHandle,
    wan_handle: Option<&WanHandle>,
    tcp_mgr: &TcpChatManager,
    event_rx: mpsc::Receiver<AppEvent>,
) -> io::Result<()> {
    install_panic_hook();
    let initial_title = format!("LAN Chat — {} (TCP:{})", config.name, config.tcp_port);
    let mut guard = TerminalGuard::enter(&initial_title)?;
    let mut ui = UiState::new(config);

    loop {
        drain_network_events(config, chat_state, &event_rx, &mut ui);

        let peers = registry.lock().unwrap().list();
        ui.clamp_selection(peers.len());

        let (unread_counts, active_partner, messages) = {
            let chat = chat_state.lock().unwrap();
            let unreads: Vec<(SocketAddr, usize)> = peers
                .iter()
                .map(|p| (p.addr, chat.unread_count(p.addr)))
                .collect();
            let partner = chat.active_partner_info();
            let msgs = partner
                .as_ref()
                .map(|(_, addr)| chat.history_for(*addr).to_vec())
                .unwrap_or_default();
            (unreads, partner, msgs)
        };

        let snap = RenderSnapshot {
            config,
            peers: &peers,
            unread_counts: &unread_counts,
            active_partner: active_partner.as_ref(),
            messages: &messages,
            ui: &ui,
        };
        guard.terminal.draw(|frame| draw_dashboard(frame, &snap))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                let should_quit = handle_key_event(
                    key,
                    config,
                    registry,
                    chat_state,
                    discovery,
                    wan_handle,
                    tcp_mgr,
                    &mut ui,
                );
                if should_quit {
                    break;
                }
            }
        }
    }

    Ok(())
}

fn drain_network_events(
    config: &AppConfig,
    chat_state: &Arc<Mutex<ChatState>>,
    event_rx: &mpsc::Receiver<AppEvent>,
    ui: &mut UiState,
) {
    while let Ok(event) = event_rx.try_recv() {
        match event {
            AppEvent::Discovery(DiscoveryEvent::PeerOnline(p)) => {
                ui.push_log(format!(
                    "[+] Online: {} ({}) [{}]",
                    p.name,
                    p.addr,
                    p.status.as_str()
                ));
            }
            AppEvent::Discovery(DiscoveryEvent::PeerStatusChanged(p)) => {
                ui.push_log(format!(
                    "[*] Status: {} ({}) -> {}",
                    p.name,
                    p.addr,
                    p.status.as_str()
                ));
            }
            AppEvent::Discovery(DiscoveryEvent::PeerOffline(p)) => {
                ui.push_log(format!("[-] Offline: {} ({}) (timeout)", p.name, p.addr));
            }
            AppEvent::IncomingMessage(_) => {
                ui.chat_scroll_from_bottom = 0;
            }
            AppEvent::UnreadNotice {
                peer_name, count, ..
            } => {
                ui.push_log(format!(
                    "[*] New message from {peer_name} ({count} unread)"
                ));
            }
            AppEvent::PeerDisconnected {
                peer_name,
                reason,
                ..
            } => {
                ui.push_log(format!("[*] {peer_name} {reason}"));
            }
            AppEvent::SystemNotice(msg) => {
                ui.push_log(msg);
            }
            AppEvent::TransferProgress {
                id,
                direction,
                peer_name,
                filename,
                transferred,
                total,
            } => {
                ui.active_transfers.insert(
                    id,
                    TransferView {
                        direction,
                        peer_name,
                        filename,
                        transferred,
                        total,
                    },
                );
            }
            AppEvent::TransferCompleted {
                id,
                direction,
                peer_name,
                peer_addr,
                filename,
                saved_path,
                total,
            } => {
                ui.active_transfers.remove(&id);
                let size_str = human_bytes(total);
                let (sender, from_self, notice) = match direction {
                    TransferDirection::Send => (
                        config.name.clone(),
                        true,
                        format!("Sent file '{filename}' ({size_str}) — 100% Done"),
                    ),
                    TransferDirection::Receive => {
                        let dest = saved_path.unwrap_or_else(|| filename.clone());
                        (
                            peer_name.clone(),
                            false,
                            format!("Received file '{filename}' ({size_str}) -> {dest}"),
                        )
                    }
                };
                chat_state.lock().unwrap().record_file_notice(
                    &peer_name,
                    peer_addr,
                    &sender,
                    from_self,
                    notice.clone(),
                );
                ui.push_log(format!("[*] {notice}"));
                ui.chat_scroll_from_bottom = 0;
            }
            AppEvent::TransferFailed {
                id,
                filename,
                error,
                ..
            } => {
                ui.active_transfers.remove(&id);
                ui.push_log(format!("[!] Transfer failed ({filename}): {error}"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_key_event(
    key: KeyEvent,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    discovery: &DiscoveryHandle,
    wan_handle: Option<&WanHandle>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('f') {
        open_file_picker(ui);
        return false;
    }

    if ui.file_picker.is_some() {
        handle_file_picker_key(key.code, chat_state, tcp_mgr, ui);
        return false;
    }

    match key.code {
        KeyCode::Tab => {
            if ui.focus == FocusPane::Input {
                if let Some(partial) = ui.input.text().strip_prefix("/send ") {
                    if let Some(completed) = complete_path_prefix(partial) {
                        ui.input.set_text(format!("/send {completed}"));
                    }
                    return false;
                }
                let suggestions = matching_commands(ui.input.text());
                if !suggestions.is_empty() {
                    let idx = ui.selected_suggestion.min(suggestions.len() - 1);
                    let spec = suggestions[idx];
                    let completed = if spec.has_arg {
                        format!("{} ", spec.cmd)
                    } else {
                        spec.cmd.to_string()
                    };
                    ui.input.set_text(completed);
                    ui.selected_suggestion = 0;
                    return false;
                }
            }
            ui.focus = match ui.focus {
                FocusPane::Input => FocusPane::Peers,
                FocusPane::Peers => FocusPane::Input,
            };
            return false;
        }
        KeyCode::PageUp => {
            ui.chat_scroll_from_bottom = ui.chat_scroll_from_bottom.saturating_add(5);
            return false;
        }
        KeyCode::PageDown => {
            ui.chat_scroll_from_bottom = ui.chat_scroll_from_bottom.saturating_sub(5);
            return false;
        }
        _ => {}
    }

    if ui.focus == FocusPane::Peers {
        return handle_peers_focus_key(key.code, config, registry, chat_state, tcp_mgr, ui);
    }

    handle_input_focus_key(
        key.code,
        config,
        registry,
        chat_state,
        discovery,
        wan_handle,
        tcp_mgr,
        ui,
    )
}

fn handle_peers_focus_key(
    code: KeyCode,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) -> bool {
    let peers = registry.lock().unwrap().list();
    match code {
        KeyCode::Esc => ui.focus = FocusPane::Input,
        KeyCode::Up => {
            ui.selected_peer = ui.selected_peer.saturating_sub(1);
        }
        KeyCode::Down if !peers.is_empty() => {
            ui.selected_peer = (ui.selected_peer + 1).min(peers.len() - 1);
        }
        KeyCode::Enter => {
            if let Some(peer) = peers.get(ui.selected_peer) {
                open_chat_with_peer(
                    &peer.name,
                    peer.addr,
                    config,
                    chat_state,
                    tcp_mgr,
                    ui,
                );
                ui.focus = FocusPane::Input;
            }
        }
        _ => {}
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn handle_input_focus_key(
    code: KeyCode,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    discovery: &DiscoveryHandle,
    wan_handle: Option<&WanHandle>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) -> bool {
    let suggestions = matching_commands(ui.input.text());
    match code {
        KeyCode::Char(c) => {
            ui.input.insert_char(c);
            ui.selected_suggestion = 0;
        }
        KeyCode::Backspace => {
            ui.input.backspace();
            ui.selected_suggestion = 0;
        }
        KeyCode::Delete => {
            ui.input.delete();
            ui.selected_suggestion = 0;
        }
        KeyCode::Left => ui.input.move_left(),
        KeyCode::Right => ui.input.move_right(),
        KeyCode::Home => ui.input.move_home(),
        KeyCode::End => ui.input.move_end(),
        KeyCode::Up => {
            if !suggestions.is_empty() {
                ui.selected_suggestion = ui.selected_suggestion.saturating_sub(1);
            } else {
                ui.input.history_prev();
            }
        }
        KeyCode::Down => {
            if !suggestions.is_empty() {
                ui.selected_suggestion = (ui.selected_suggestion + 1).min(suggestions.len() - 1);
            } else {
                ui.input.history_next();
            }
        }
        KeyCode::Enter => {
            ui.selected_suggestion = 0;
            let line = ui.input.submit();
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return false;
            }
            return dispatch_line(
                &line,
                trimmed,
                config,
                registry,
                chat_state,
                discovery,
                wan_handle,
                tcp_mgr,
                ui,
            );
        }
        _ => {}
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn dispatch_line(
    raw_line: &str,
    trimmed: &str,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    discovery: &DiscoveryHandle,
    wan_handle: Option<&WanHandle>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) -> bool {
    if let Some(cmd) = trimmed.strip_prefix('/') {
        let mut parts = cmd.splitn(2, char::is_whitespace);
        let name = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("").trim();

        match name {
            "list" => cmd_list(registry, chat_state, ui),
            "chat" => cmd_chat(arg, config, registry, chat_state, tcp_mgr, ui),
            "send" => cmd_send(arg, chat_state, tcp_mgr, ui),
            "leave" => cmd_leave(config, chat_state, tcp_mgr, ui),
            "status" => cmd_status(arg, discovery, wan_handle, ui),
            "help" => cmd_help(ui),
            "quit" => return true,
            _ => ui.push_log("[?] Unknown command. Type /help for available commands."),
        }
        return false;
    }

    send_chat_message(raw_line, config, registry, chat_state, tcp_mgr, ui);
    false
}

fn cmd_list(
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    ui: &mut UiState,
) {
    let peers = registry.lock().unwrap().list();
    if peers.is_empty() {
        ui.push_log("[*] Online users: (none)");
        return;
    }
    let chat = chat_state.lock().unwrap();
    ui.push_log("[*] Online users:");
    for (i, p) in peers.iter().enumerate() {
        let unread = chat.unread_count(p.addr);
        if unread > 0 {
            ui.push_log(format!(
                "  {}. {} ({})  {}  [{} unread]",
                i + 1,
                p.name,
                p.addr,
                p.status.as_str(),
                unread
            ));
        } else {
            ui.push_log(format!(
                "  {}. {} ({})  {}",
                i + 1,
                p.name,
                p.addr,
                p.status.as_str()
            ));
        }
    }
}

fn cmd_chat(
    target: &str,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    if target.is_empty() {
        ui.push_log("[?] Usage: /chat <name|number>");
        return;
    }
    let Some(peer) = registry.lock().unwrap().resolve(target) else {
        ui.push_log(format!("[!] Peer '{target}' not found or offline. Use /list."));
        return;
    };
    open_chat_with_peer(&peer.name, peer.addr, config, chat_state, tcp_mgr, ui);
}

fn open_chat_with_peer(
    peer_name: &str,
    peer_addr: SocketAddr,
    config: &AppConfig,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    if let Err(err) = tcp_mgr.ensure_connected(peer_name, peer_addr) {
        ui.push_log(format!("[!] {err}"));
        return;
    }
    let res = chat_state.lock().unwrap().switch_partner(peer_name, peer_addr);
    update_window_title(&config.name, config.tcp_port, Some(peer_name));
    ui.chat_scroll_from_bottom = 0;

    if res.unread_count > 0 {
        ui.push_log(format!(
            "[*] Switched to {peer_name} ({peer_addr}) — {} unread loaded",
            res.unread_count
        ));
    } else {
        ui.push_log(format!(
            "[*] Connected to {peer_name} ({peer_addr}) — {} history messages",
            res.messages.len()
        ));
    }
}

fn open_file_picker(ui: &mut UiState) {
    match FilePickerState::open_default() {
        Ok(picker) => ui.file_picker = Some(picker),
        Err(err) => ui.push_log(format!("[!] Cannot open file picker: {err}")),
    }
}

fn handle_file_picker_key(
    code: KeyCode,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    let mut chosen_file: Option<PathBuf> = None;
    if let Some(picker) = ui.file_picker.as_mut() {
        match code {
            KeyCode::Esc => {
                ui.file_picker = None;
                return;
            }
            KeyCode::Up => picker.move_up(),
            KeyCode::Down => picker.move_down(),
            KeyCode::Backspace => {
                if let Err(err) = picker.go_parent() {
                    ui.push_log(format!("[!] {err}"));
                }
            }
            KeyCode::Enter => match picker.activate_selected() {
                Ok(Some(path)) => chosen_file = Some(path),
                Ok(None) => {}
                Err(err) => ui.push_log(format!("[!] {err}")),
            },
            _ => {}
        }
    }

    if let Some(path) = chosen_file {
        ui.file_picker = None;
        send_file_path(&path.to_string_lossy(), chat_state, tcp_mgr, ui);
    }
}

fn cmd_send(
    file_arg: &str,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    if file_arg.is_empty() {
        open_file_picker(ui);
        return;
    }
    let trimmed_path = file_arg.trim_matches('"');
    send_file_path(trimmed_path, chat_state, tcp_mgr, ui);
}

fn send_file_path(
    file_path: &str,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    let partner = chat_state.lock().unwrap().active_partner_info();
    let Some((peer_name, peer_addr)) = partner else {
        ui.push_log("[!] Open a chat first (/chat <name|number>) before sending a file.");
        return;
    };

    match tcp_mgr.send_file_async(&peer_name, peer_addr, file_path) {
        Ok(filename) => {
            ui.push_log(format!("[*] Sending '{filename}' to {peer_name}..."));
        }
        Err(err) => {
            ui.push_log(format!("[!] {err}"));
        }
    }
}

fn cmd_leave(
    config: &AppConfig,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    let prev = chat_state.lock().unwrap().leave_partner();
    update_window_title(&config.name, config.tcp_port, None);
    ui.chat_scroll_from_bottom = 0;
    if let Some(addr) = prev {
        tcp_mgr.close_peer(addr);
        ui.push_log(format!("[*] Left chat with {addr}"));
    } else {
        ui.push_log("[*] You are not in an active chat.");
    }
}

fn cmd_status(
    arg: &str,
    discovery: &DiscoveryHandle,
    wan_handle: Option<&WanHandle>,
    ui: &mut UiState,
) {
    match arg {
        "online" => {
            discovery.set_status(PeerStatus::Online);
            if let Some(wan) = wan_handle {
                wan.update_status(PeerStatus::Online);
            }
            ui.my_status = PeerStatus::Online;
            ui.push_log("[*] Status set to online");
        }
        "away" => {
            discovery.set_status(PeerStatus::Away);
            if let Some(wan) = wan_handle {
                wan.update_status(PeerStatus::Away);
            }
            ui.my_status = PeerStatus::Away;
            ui.push_log("[*] Status set to away");
        }
        _ => ui.push_log("[?] Usage: /status <online|away>"),
    }
}

fn cmd_help(ui: &mut UiState) {
    ui.push_log("Commands: /list | /chat <peer> | /send [file] | /leave | /status <online|away> | /quit");
    ui.push_log("Shortcuts: Ctrl+F = Pick File | / + Tab = Autocomplete | Tab = Focus/Complete | PgUp/PgDn = Scroll");
}

fn send_chat_message(
    text: &str,
    config: &AppConfig,
    registry: &Arc<Mutex<PeerRegistry>>,
    chat_state: &Arc<Mutex<ChatState>>,
    tcp_mgr: &TcpChatManager,
    ui: &mut UiState,
) {
    let partner_addr = chat_state.lock().unwrap().active_partner();
    let Some(peer_addr) = partner_addr else {
        ui.push_log("[!] Not in a chat. Use /list and /chat <name|number> (or Tab to select).");
        return;
    };

    let peer_name = registry
        .lock()
        .unwrap()
        .list()
        .into_iter()
        .find(|p| p.addr == peer_addr)
        .map(|p| p.name)
        .unwrap_or_else(|| peer_addr.to_string());

    match tcp_mgr.send_text(&peer_name, peer_addr, text.to_string()) {
        Ok(()) => {
            chat_state.lock().unwrap().record_outgoing(
                &config.name,
                &peer_name,
                peer_addr,
                text.to_string(),
            );
            ui.chat_scroll_from_bottom = 0;
        }
        Err(err) => {
            ui.push_log(format!("[!] {err}"));
        }
    }
}
