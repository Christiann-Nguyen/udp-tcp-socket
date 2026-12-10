use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Category of a persisted chat history entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    File,
}

/// Single JSON Lines record persisted per conversation line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub timestamp_ms: u64,
    pub sender: String,
    pub from_self: bool,
    pub kind: MessageKind,
    pub text: String,
}

/// Append-only JSON Lines (`.jsonl`) history store scoped per local node and remote peer.
#[derive(Debug, Clone)]
pub struct HistoryStore {
    history_dir: PathBuf,
}

impl HistoryStore {
    /// Creates a history store rooted at `<data_dir>/<node_name>_<tcp_port>/history`.
    pub fn new(data_dir: &Path, my_name: &str, my_tcp_port: u16) -> std::io::Result<Self> {
        let node_folder = format!("{}_{}", sanitize_component(my_name), my_tcp_port);
        let history_dir = data_dir.join(node_folder).join("history");
        fs::create_dir_all(&history_dir)?;
        Ok(Self { history_dir })
    }

    /// Appends one record as a single JSON line to the peer's `.jsonl` file.
    pub fn append(
        &self,
        peer_name: &str,
        peer_addr: SocketAddr,
        record: &HistoryRecord,
    ) -> std::io::Result<()> {
        let path = self.peer_file_path(peer_name, peer_addr);
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let line = serde_json::to_string(record).map_err(std::io::Error::other)?;
        writeln!(file, "{line}")?;
        Ok(())
    }

    /// Loads up to `limit` most recent valid records for `(peer_name, peer_addr)`.
    ///
    /// Corrupted or blank lines are skipped so a partial crash write never breaks startup.
    pub fn load_recent(
        &self,
        peer_name: &str,
        peer_addr: SocketAddr,
        limit: usize,
    ) -> std::io::Result<Vec<HistoryRecord>> {
        let path = self.peer_file_path(peer_name, peer_addr);
        if !path.exists() {
            return Ok(Vec::new());
        }

        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<HistoryRecord>(trimmed) {
                records.push(rec);
            }
        }

        if records.len() > limit {
            let start = records.len() - limit;
            records.drain(0..start);
        }
        Ok(records)
    }

    pub fn peer_file_path(&self, peer_name: &str, peer_addr: SocketAddr) -> PathBuf {
        let ip = peer_addr.ip().to_string().replace(['.', ':'], "_");
        let file_name = format!(
            "{}_{}_{}.jsonl",
            sanitize_component(peer_name),
            ip,
            peer_addr.port()
        );
        self.history_dir.join(file_name)
    }
}

/// Replaces characters disallowed on Windows/POSIX filenames with `_`.
pub fn sanitize_component(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        "peer".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("lanchat_test_{label}_{nanos}"))
    }

    #[test]
    fn appends_and_reloads_jsonl_history_skipping_corrupt_lines() {
        let dir = temp_dir("jsonl");
        let store = HistoryStore::new(&dir, "Quan", 5000).unwrap();
        let peer_addr: SocketAddr = "127.0.0.1:5001".parse().unwrap();

        for i in 1..=5 {
            store
                .append(
                    "Minh",
                    peer_addr,
                    &HistoryRecord {
                        timestamp_ms: 1000 + i,
                        sender: if i % 2 == 0 { "Minh".into() } else { "Quan".into() },
                        from_self: i % 2 != 0,
                        kind: MessageKind::Text,
                        text: format!("Message {i}"),
                    },
                )
                .unwrap();
        }

        // Simulate an interrupted write at the end of the file.
        let path = store.peer_file_path("Minh", peer_addr);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{\"broken_json\":").unwrap();

        let loaded = store.load_recent("Minh", peer_addr, 3).unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].text, "Message 3");
        assert_eq!(loaded[2].text, "Message 5");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sanitizes_cross_os_forbidden_characters() {
        assert_eq!(sanitize_component("Minh:dev/1?"), "Minh_dev_1_");
        assert_eq!(sanitize_component("..."), "peer");
    }
}
