use serde::{Deserialize, Serialize};

/// Online peer metadata shared over the WAN WebSocket Relay control channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanPeerInfo {
    pub peer_id: String,
    pub name: String,
    pub status: String,
}

/// Control-plane messages sent from Client -> Relay Server as JSON text frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayClientMsg {
    Register {
        peer_id: String,
        name: String,
        room: String,
        status: String,
    },
    UpdateStatus {
        status: String,
    },
    DialRequest {
        target_peer_id: String,
        tunnel_id: String,
    },
    JoinTunnel {
        tunnel_id: String,
    },
}

/// Control-plane messages sent from Relay Server -> Client as JSON text frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayServerMsg {
    PeerList {
        peers: Vec<WanPeerInfo>,
    },
    IncomingTunnel {
        from_peer_id: String,
        from_name: String,
        tunnel_id: String,
    },
    TunnelReady {
        tunnel_id: String,
    },
    Error {
        message: String,
    },
}
