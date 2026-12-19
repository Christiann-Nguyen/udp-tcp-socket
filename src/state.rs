use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::protocol::relay::WanPeerInfo;
use crate::protocol::udp::PeerStatus;
use crate::storage::history::{HistoryRecord, HistoryStore, MessageKind};

const MAX_LOADED_HISTORY: usize = 200;

/// Transport origin of a discovered peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerSource {
    Lan,
    Wan { peer_id: String },
}

/// Information tracked for each discovered online peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub name: String,
    /// TCP socket address (`ip:tcp_port`) or synthetic CGNAT address for WAN peers.
    pub addr: SocketAddr,
    pub status: PeerStatus,
    pub source: PeerSource,
    pub last_seen: Instant,
}

/// Discovery state transitions emitted to the UI / event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    PeerOnline(PeerInfo),
    PeerStatusChanged(PeerInfo),
    PeerOffline(PeerInfo),
}

/// Single chat message stored in memory and persisted as JSON Lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub timestamp_ms: u64,
    pub sender_name: String,
    pub peer_addr: SocketAddr,
    pub from_self: bool,
    pub kind: MessageKind,
    pub text: String,
}

/// Result returned when switching to a peer's conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchResult {
    pub messages: Vec<ChatMessage>,
    pub unread_count: usize,
}

/// Result of recording an incoming chat message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingOutcome {
    DisplayNow(ChatMessage),
    Unread {
        peer_name: String,
        peer_addr: SocketAddr,
        count: usize,
    },
}

/// Direction of a concurrent TCP file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Send,
    Receive,
}

/// Unified events sent from background network threads to the UI/main loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    Discovery(DiscoveryEvent),
    IncomingMessage(ChatMessage),
    UnreadNotice {
        peer_name: String,
        peer_addr: SocketAddr,
        count: usize,
    },
    PeerDisconnected {
        peer_name: String,
        peer_addr: SocketAddr,
        reason: String,
    },
    SystemNotice(String),
    TransferProgress {
        id: u64,
        direction: TransferDirection,
        peer_name: String,
        filename: String,
        transferred: u64,
        total: u64,
    },
    TransferCompleted {
        id: u64,
        direction: TransferDirection,
        peer_name: String,
        peer_addr: SocketAddr,
        filename: String,
        saved_path: Option<String>,
        total: u64,
    },
    TransferFailed {
        id: u64,
        direction: TransferDirection,
        peer_name: String,
        filename: String,
        error: String,
    },
}

/// Thread-safe registry of currently active peers (protected externally by `Mutex`).
#[derive(Debug, Default)]
pub struct PeerRegistry {
    peers: HashMap<SocketAddr, PeerInfo>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or refreshes a peer heartbeat, returning an event only when state changes.
    pub fn upsert(
        &mut self,
        name: String,
        addr: SocketAddr,
        status: PeerStatus,
        now: Instant,
    ) -> Option<DiscoveryEvent> {
        if let Some(existing) = self.peers.get_mut(&addr) {
            let changed = existing.status != status || existing.name != name;
            existing.name = name;
            existing.status = status;
            existing.last_seen = now;
            if changed {
                return Some(DiscoveryEvent::PeerStatusChanged(existing.clone()));
            }
            return None;
        }

        let info = PeerInfo {
            name,
            addr,
            status,
            source: PeerSource::Lan,
            last_seen: now,
        };
        self.peers.insert(addr, info.clone());
        Some(DiscoveryEvent::PeerOnline(info))
    }

    /// Synchronizes WAN peers reported by the WebSocket Relay Server.
    pub fn sync_wan_peers(&mut self, wan_peers: &[WanPeerInfo]) -> Vec<DiscoveryEvent> {
        let now = Instant::now();
        let mut events = Vec::new();
        let mut active_wan_addrs = HashSet::new();

        for wp in wan_peers {
            let addr = wan_synthetic_addr(&wp.peer_id);
            active_wan_addrs.insert(addr);
            let status = if wp.status.eq_ignore_ascii_case("away") {
                PeerStatus::Away
            } else {
                PeerStatus::Online
            };

            if let Some(existing) = self.peers.get_mut(&addr) {
                let changed = existing.status != status || existing.name != wp.name;
                existing.name = wp.name.clone();
                existing.status = status;
                existing.last_seen = now;
                if changed {
                    events.push(DiscoveryEvent::PeerStatusChanged(existing.clone()));
                }
            } else {
                let info = PeerInfo {
                    name: wp.name.clone(),
                    addr,
                    status,
                    source: PeerSource::Wan {
                        peer_id: wp.peer_id.clone(),
                    },
                    last_seen: now,
                };
                self.peers.insert(addr, info.clone());
                events.push(DiscoveryEvent::PeerOnline(info));
            }
        }

        let gone: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(addr, info)| {
                matches!(info.source, PeerSource::Wan { .. }) && !active_wan_addrs.contains(addr)
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in gone {
            if let Some(info) = self.peers.remove(&addr) {
                events.push(DiscoveryEvent::PeerOffline(info));
            }
        }
        events
    }

    /// Removes LAN peers whose last heartbeat is older than `timeout` and returns them.
    pub fn remove_expired(&mut self, timeout: Duration, now: Instant) -> Vec<PeerInfo> {
        let expired_addrs: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, info)| {
                info.source == PeerSource::Lan && now.duration_since(info.last_seen) >= timeout
            })
            .map(|(addr, _)| *addr)
            .collect();

        let mut removed = Vec::with_capacity(expired_addrs.len());
        for addr in expired_addrs {
            if let Some(info) = self.peers.remove(&addr) {
                removed.push(info);
            }
        }
        removed.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.addr.cmp(&b.addr)));
        removed
    }

    /// Returns a deterministically sorted snapshot of currently online peers.
    pub fn list(&self) -> Vec<PeerInfo> {
        let mut peers: Vec<PeerInfo> = self.peers.values().cloned().collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.addr.cmp(&b.addr)));
        peers
    }

    /// Resolves a peer by 1-based list index or case-insensitive name.
    pub fn resolve(&self, query: &str) -> Option<PeerInfo> {
        let trimmed = query.trim();
        let peers = self.list();
        if let Ok(index) = trimmed.parse::<usize>() {
            if index >= 1 {
                return peers.get(index - 1).cloned();
            }
            return None;
        }
        peers
            .into_iter()
            .find(|p| p.name.eq_ignore_ascii_case(trimmed))
    }

    pub fn get_by_addr(&self, addr: SocketAddr) -> Option<PeerInfo> {
        self.peers.get(&addr).cloned()
    }
}

/// Maps a WAN `peer_id` deterministically into `100.64.0.0/10` so it never collides with LAN IPs.
pub fn wan_synthetic_addr(peer_id: &str) -> SocketAddr {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in peer_id.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let b1 = 64 | (((h >> 8) as u8) & 0x3F);
    let b2 = (h >> 16) as u8;
    let b3 = (h >> 24) as u8;
    let port = 40000 + ((h >> 32) as u16 % 20000);
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, b1, b2, b3)), port)
}

/// Manages the active chat partner, per-peer message history, and unread counts.
#[derive(Debug, Default)]
pub struct ChatState {
    active_partner: Option<(String, SocketAddr)>,
    histories: HashMap<SocketAddr, Vec<ChatMessage>>,
    unread: HashMap<SocketAddr, usize>,
    loaded_peers: HashSet<SocketAddr>,
    history_store: Option<HistoryStore>,
}

impl ChatState {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_history(history_store: HistoryStore) -> Self {
        Self {
            history_store: Some(history_store),
            ..Self::default()
        }
    }

    pub fn active_partner(&self) -> Option<SocketAddr> {
        self.active_partner.as_ref().map(|(_, addr)| *addr)
    }

    pub fn active_partner_info(&self) -> Option<(String, SocketAddr)> {
        self.active_partner.clone()
    }

    pub fn unread_count(&self, peer_addr: SocketAddr) -> usize {
        self.unread.get(&peer_addr).copied().unwrap_or(0)
    }

    pub fn history_for(&self, peer_addr: SocketAddr) -> &[ChatMessage] {
        self.histories
            .get(&peer_addr)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Loads persisted `.jsonl` history from disk the first time a peer is accessed.
    fn ensure_loaded(&mut self, peer_name: &str, peer_addr: SocketAddr) {
        if !self.loaded_peers.insert(peer_addr) {
            return;
        }
        let Some(store) = &self.history_store else {
            return;
        };
        if let Ok(records) = store.load_recent(peer_name, peer_addr, MAX_LOADED_HISTORY) {
            let loaded: Vec<ChatMessage> = records
                .into_iter()
                .map(|r| ChatMessage {
                    timestamp_ms: r.timestamp_ms,
                    sender_name: r.sender,
                    peer_addr,
                    from_self: r.from_self,
                    kind: r.kind,
                    text: r.text,
                })
                .collect();
            let entry = self.histories.entry(peer_addr).or_default();
            if entry.is_empty() {
                *entry = loaded;
            } else {
                let mut combined = loaded;
                combined.append(entry);
                *entry = combined;
            }
        }
    }

    fn persist_message(&self, peer_name: &str, peer_addr: SocketAddr, msg: &ChatMessage) {
        let Some(store) = &self.history_store else {
            return;
        };
        let record = HistoryRecord {
            timestamp_ms: msg.timestamp_ms,
            sender: msg.sender_name.clone(),
            from_self: msg.from_self,
            kind: msg.kind,
            text: msg.text.clone(),
        };
        let _ = store.append(peer_name, peer_addr, &record);
    }

    /// Switches to `peer_addr`, loads history if needed, clears unread, and returns messages.
    pub fn switch_partner(&mut self, peer_name: &str, peer_addr: SocketAddr) -> SwitchResult {
        self.ensure_loaded(peer_name, peer_addr);
        self.active_partner = Some((peer_name.to_string(), peer_addr));
        let unread_count = self.unread.remove(&peer_addr).unwrap_or(0);
        let messages = self.history_for(peer_addr).to_vec();
        SwitchResult {
            messages,
            unread_count,
        }
    }

    /// Clears the current chat partner and returns the previous partner address if any.
    pub fn leave_partner(&mut self) -> Option<SocketAddr> {
        self.active_partner.take().map(|(_, addr)| addr)
    }

    /// Records a message sent by us to `peer_addr` and persists it to `.jsonl`.
    pub fn record_outgoing(
        &mut self,
        my_name: &str,
        peer_name: &str,
        peer_addr: SocketAddr,
        text: String,
    ) -> ChatMessage {
        self.ensure_loaded(peer_name, peer_addr);
        let msg = ChatMessage {
            timestamp_ms: now_millis(),
            sender_name: my_name.to_string(),
            peer_addr,
            from_self: true,
            kind: MessageKind::Text,
            text,
        };
        self.persist_message(peer_name, peer_addr, &msg);
        self.histories.entry(peer_addr).or_default().push(msg.clone());
        msg
    }

    /// Records a file transfer event into conversation history.
    pub fn record_file_notice(
        &mut self,
        peer_name: &str,
        peer_addr: SocketAddr,
        sender_name: &str,
        from_self: bool,
        text: String,
    ) -> ChatMessage {
        self.ensure_loaded(peer_name, peer_addr);
        let msg = ChatMessage {
            timestamp_ms: now_millis(),
            sender_name: sender_name.to_string(),
            peer_addr,
            from_self,
            kind: MessageKind::File,
            text,
        };
        self.persist_message(peer_name, peer_addr, &msg);
        self.histories.entry(peer_addr).or_default().push(msg.clone());
        msg
    }

    /// Records an incoming message, persists it, and returns display vs unread decision.
    pub fn record_incoming(
        &mut self,
        peer_name: String,
        peer_addr: SocketAddr,
        text: String,
    ) -> IncomingOutcome {
        self.ensure_loaded(&peer_name, peer_addr);
        let msg = ChatMessage {
            timestamp_ms: now_millis(),
            sender_name: peer_name.clone(),
            peer_addr,
            from_self: false,
            kind: MessageKind::Text,
            text,
        };
        self.persist_message(&peer_name, peer_addr, &msg);
        self.histories.entry(peer_addr).or_default().push(msg.clone());

        if self.active_partner() == Some(peer_addr) {
            IncomingOutcome::DisplayNow(msg)
        } else {
            let entry = self.unread.entry(peer_addr).or_insert(0);
            *entry += 1;
            IncomingOutcome::Unread {
                peer_name,
                peer_addr,
                count: *entry,
            }
        }
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    fn sample_addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), port)
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("lanchat_state_{label}_{nanos}"))
    }

    #[test]
    fn tracks_online_status_change_and_timeout() {
        let mut reg = PeerRegistry::new();
        let t0 = Instant::now();
        let addr = sample_addr(5001);

        assert!(matches!(
            reg.upsert("Minh".into(), addr, PeerStatus::Online, t0),
            Some(DiscoveryEvent::PeerOnline(_))
        ));

        assert_eq!(
            reg.upsert("Minh".into(), addr, PeerStatus::Online, t0 + Duration::from_secs(3)),
            None
        );

        assert!(matches!(
            reg.upsert("Minh".into(), addr, PeerStatus::Away, t0 + Duration::from_secs(6)),
            Some(DiscoveryEvent::PeerStatusChanged(_))
        ));

        assert!(reg
            .remove_expired(Duration::from_secs(10), t0 + Duration::from_secs(15))
            .is_empty());

        let expired = reg.remove_expired(Duration::from_secs(10), t0 + Duration::from_secs(16));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].name, "Minh");
        assert!(reg.list().is_empty());
    }

    #[test]
    fn resolves_peer_by_number_or_case_insensitive_name() {
        let mut reg = PeerRegistry::new();
        let now = Instant::now();
        reg.upsert("Minh".into(), sample_addr(5001), PeerStatus::Online, now);
        reg.upsert("Lan".into(), sample_addr(5002), PeerStatus::Away, now);

        assert_eq!(reg.resolve("1").unwrap().name, "Lan");
        assert_eq!(reg.resolve("minh").unwrap().addr.port(), 5001);
        assert!(reg.resolve("0").is_none());
        assert!(reg.resolve("Huy").is_none());
    }

    #[test]
    fn tracks_unread_messages_and_drains_on_switch() {
        let mut chat = ChatState::new();
        let minh = sample_addr(5001);
        let huy = sample_addr(5002);

        chat.switch_partner("Huy", huy);

        let o1 = chat.record_incoming("Minh".into(), minh, "Hi".into());
        let o2 = chat.record_incoming("Minh".into(), minh, "Ready?".into());
        assert!(matches!(o1, IncomingOutcome::Unread { count: 1, .. }));
        assert!(matches!(o2, IncomingOutcome::Unread { count: 2, .. }));
        assert_eq!(chat.unread_count(minh), 2);

        let res = chat.switch_partner("Minh", minh);
        assert_eq!(res.unread_count, 2);
        assert_eq!(res.messages.len(), 2);
        assert_eq!(chat.unread_count(minh), 0);

        let o3 = chat.record_incoming("Minh".into(), minh, "Now".into());
        assert!(matches!(o3, IncomingOutcome::DisplayNow(_)));
    }

    #[test]
    fn persists_and_reloads_chat_history_across_restarts() {
        let dir = temp_dir("persist");
        let minh = sample_addr(5001);

        {
            let store = HistoryStore::new(&dir, "Quan", 5000).unwrap();
            let mut chat = ChatState::with_history(store);
            chat.switch_partner("Minh", minh);
            chat.record_outgoing("Quan", "Minh", minh, "Hello!".into());
            chat.record_incoming("Minh".into(), minh, "Hi Quan!".into());
        }

        // Simulate restarting app and opening chat with Minh again
        let store2 = HistoryStore::new(&dir, "Quan", 5000).unwrap();
        let mut chat2 = ChatState::with_history(store2);
        let res = chat2.switch_partner("Minh", minh);
        assert_eq!(res.unread_count, 0);
        assert_eq!(res.messages.len(), 2);
        assert_eq!(res.messages[0].text, "Hello!");
        assert!(res.messages[0].from_self);
        assert_eq!(res.messages[1].text, "Hi Quan!");
        assert!(!res.messages[1].from_self);

        let _ = fs::remove_dir_all(dir);
    }
}
