use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Magic bytes identifying LAN Chat binary protocol packets (`"LC"`).
pub const PROTOCOL_MAGIC: [u8; 2] = *b"LC";

/// Current binary protocol version (Phase 1).
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed TCP binary frame header size in bytes:
/// Magic (2) + Version (1) + Flags (1) + MsgType (1) + PayloadLen (4).
pub const FRAME_HEADER_SIZE: usize = 9;

/// Maximum allowed TCP frame payload size (16 MiB) to guard against malformed headers.
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;

/// Chunk size used when streaming files over TCP (64 KiB).
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;

/// Default TCP listening port for chat and file transfers.
pub const DEFAULT_TCP_PORT: u16 = 5000;

/// Default UDP port for LAN peer discovery broadcasts.
pub const DEFAULT_UDP_PORT: u16 = 9999;

/// Interval between UDP presence broadcasts (seconds).
pub const BROADCAST_INTERVAL_SECS: u64 = 3;

/// Time without UDP presence before a peer is considered offline (seconds).
pub const PEER_TIMEOUT_SECS: u64 = 10;

/// Runtime configuration parsed from CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub name: String,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub data_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub local_only: bool,
    pub broadcast_ip: Option<Ipv4Addr>,
    pub relay_url: Option<String>,
    pub room: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: default_username(),
            tcp_port: DEFAULT_TCP_PORT,
            udp_port: DEFAULT_UDP_PORT,
            data_dir: PathBuf::from("data"),
            downloads_dir: PathBuf::from("downloads"),
            local_only: false,
            broadcast_ip: None,
            relay_url: None,
            room: "default".to_string(),
        }
    }
}

impl AppConfig {
    /// Parses configuration from process CLI arguments (`std::env::args`).
    pub fn from_env() -> Result<Self, String> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(&args)
    }

    /// Parses configuration from a slice of CLI argument strings.
    pub fn parse_from(args: &[String]) -> Result<Self, String> {
        let mut config = Self::default();
        let mut i = 0;

        while i < args.len() {
            match args[i].as_str() {
                "--name" => {
                    config.name = next_value(args, &mut i, "--name")?;
                }
                "--port" => {
                    let raw = next_value(args, &mut i, "--port")?;
                    config.tcp_port = raw
                        .parse::<u16>()
                        .map_err(|_| format!("Invalid TCP port: {raw}"))?;
                }
                "--udp-port" => {
                    let raw = next_value(args, &mut i, "--udp-port")?;
                    config.udp_port = raw
                        .parse::<u16>()
                        .map_err(|_| format!("Invalid UDP port: {raw}"))?;
                }
                "--data-dir" => {
                    config.data_dir = PathBuf::from(next_value(args, &mut i, "--data-dir")?);
                }
                "--downloads-dir" => {
                    config.downloads_dir =
                        PathBuf::from(next_value(args, &mut i, "--downloads-dir")?);
                }
                "--local" => {
                    config.local_only = true;
                }
                "--broadcast" => {
                    let raw = next_value(args, &mut i, "--broadcast")?;
                    let ip = raw
                        .parse::<Ipv4Addr>()
                        .map_err(|_| format!("Invalid broadcast IPv4: {raw}"))?;
                    config.broadcast_ip = Some(ip);
                }
                "--relay" => {
                    config.relay_url = Some(next_value(args, &mut i, "--relay")?);
                }
                "--room" => {
                    config.room = next_value(args, &mut i, "--room")?;
                }
                flag => return Err(format!("Unknown argument: {flag}")),
            }
            i += 1;
        }

        if config.name.trim().is_empty() {
            return Err("Peer name cannot be empty".to_string());
        }

        Ok(config)
    }
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn default_username() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "Peer".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_custom_cli_arguments() {
        let args: Vec<String> = vec![
            "--name",
            "Quan",
            "--port",
            "5001",
            "--udp-port",
            "9998",
            "--data-dir",
            "custom_data",
            "--downloads-dir",
            "custom_dl",
            "--local",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let cfg = AppConfig::parse_from(&args).expect("should parse valid args");
        assert_eq!(cfg.name, "Quan");
        assert_eq!(cfg.tcp_port, 5001);
        assert_eq!(cfg.udp_port, 9998);
        assert_eq!(cfg.data_dir, PathBuf::from("custom_data"));
        assert_eq!(cfg.downloads_dir, PathBuf::from("custom_dl"));
        assert!(cfg.local_only);
    }

    #[test]
    fn rejects_invalid_port_and_missing_value() {
        let bad_port = vec!["--port".to_string(), "not_a_number".to_string()];
        assert!(AppConfig::parse_from(&bad_port).is_err());

        let missing = vec!["--name".to_string()];
        assert!(AppConfig::parse_from(&missing).is_err());
    }
}
