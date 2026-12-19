#[path = "../protocol/relay.rs"]
mod relay;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay::{RelayClientMsg, RelayServerMsg, WanPeerInfo};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type WsTx = mpsc::UnboundedSender<Message>;

struct PeerEntry {
    name: String,
    room: String,
    status: String,
    tx: WsTx,
}

#[derive(Default)]
struct RelayState {
    peers: HashMap<String, PeerEntry>,
    tunnels: HashMap<String, oneshot::Sender<WebSocketStream<TcpStream>>>,
}

#[tokio::main]
async fn main() {
    let port = parse_port().unwrap_or(8080);
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind relay WebSocket listener");

    println!("[relay_server] Listening on ws://{bind_addr}");
    println!("[relay_server] Expose via Cloudflare Tunnel: cloudflared tunnel --url http://localhost:{port}");

    let state = Arc::new(Mutex::new(RelayState::default()));

    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let state_cloned = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, state_cloned).await {
                        eprintln!("[relay_server] {addr} ended: {err}");
                    }
                });
            }
            Err(err) => {
                eprintln!("[relay_server] accept error: {err}");
            }
        }
    }
}

fn parse_port() -> Option<u16> {
    let args: Vec<String> = std::env::args().collect();
    args.windows(2)
        .find(|w| w[0] == "--port")
        .and_then(|w| w[1].parse::<u16>().ok())
}

async fn handle_connection(
    stream: TcpStream,
    state: Arc<Mutex<RelayState>>,
) -> Result<(), String> {
    let mut ws = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|e| format!("WebSocket handshake failed: {e}"))?;

    let first_msg = ws
        .next()
        .await
        .ok_or_else(|| "Connection closed before initial message".to_string())?
        .map_err(|e| format!("Read error: {e}"))?;

    let Message::Text(text) = first_msg else {
        return Err("Expected initial JSON text frame".into());
    };

    let init: RelayClientMsg =
        serde_json::from_str(&text).map_err(|e| format!("Invalid control JSON: {e}"))?;

    match init {
        RelayClientMsg::Register {
            peer_id,
            name,
            room,
            status,
        } => handle_control_peer(ws, state, peer_id, name, room, status).await,
        RelayClientMsg::JoinTunnel { tunnel_id } => handle_tunnel_join(ws, state, tunnel_id).await,
        _ => Err("First message must be Register or JoinTunnel".into()),
    }
}

async fn handle_control_peer(
    ws: WebSocketStream<TcpStream>,
    state: Arc<Mutex<RelayState>>,
    peer_id: String,
    name: String,
    room: String,
    status: String,
) -> Result<(), String> {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

    {
        let mut guard = state.lock().await;
        guard.peers.insert(
            peer_id.clone(),
            PeerEntry {
                name: name.clone(),
                room: room.clone(),
                status,
                tx,
            },
        );
        broadcast_room_peers(&guard, &room);
    }

    println!("[relay_server] Registered '{name}' ({peer_id}) in room '{room}'");

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_stream.next().await {
        match msg {
            Message::Text(txt) => {
                let Ok(cmd) = serde_json::from_str::<RelayClientMsg>(&txt) else {
                    continue;
                };
                match cmd {
                    RelayClientMsg::UpdateStatus { status } => {
                        let mut guard = state.lock().await;
                        if let Some(entry) = guard.peers.get_mut(&peer_id) {
                            entry.status = status;
                        }
                        broadcast_room_peers(&guard, &room);
                    }
                    RelayClientMsg::DialRequest {
                        target_peer_id,
                        tunnel_id,
                    } => {
                        let guard = state.lock().await;
                        if let Some(target) = guard.peers.get(&target_peer_id) {
                            let notice = RelayServerMsg::IncomingTunnel {
                                from_peer_id: peer_id.clone(),
                                from_name: name.clone(),
                                tunnel_id,
                            };
                            if let Ok(json) = serde_json::to_string(&notice) {
                                let _ = target.tx.send(Message::Text(json.into()));
                            }
                        } else if let Some(me) = guard.peers.get(&peer_id) {
                            let err = RelayServerMsg::Error {
                                message: format!("Target peer '{target_peer_id}' is offline"),
                            };
                            if let Ok(json) = serde_json::to_string(&err) {
                                let _ = me.tx.send(Message::Text(json.into()));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    {
        let mut guard = state.lock().await;
        guard.peers.remove(&peer_id);
        broadcast_room_peers(&guard, &room);
    }
    writer_task.abort();
    println!("[relay_server] Disconnected '{name}' ({peer_id})");
    Ok(())
}

fn broadcast_room_peers(state: &RelayState, room: &str) {
    let room_peers: Vec<WanPeerInfo> = state
        .peers
        .iter()
        .filter(|(_, p)| p.room == room)
        .map(|(id, p)| WanPeerInfo {
            peer_id: id.clone(),
            name: p.name.clone(),
            status: p.status.clone(),
        })
        .collect();

    for (recipient_id, recipient) in &state.peers {
        if recipient.room != room {
            continue;
        }
        let filtered: Vec<WanPeerInfo> = room_peers
            .iter()
            .filter(|p| &p.peer_id != recipient_id)
            .cloned()
            .collect();
        if let Ok(json) = serde_json::to_string(&RelayServerMsg::PeerList { peers: filtered }) {
            let _ = recipient.tx.send(Message::Text(json.into()));
        }
    }
}

async fn handle_tunnel_join(
    ws: WebSocketStream<TcpStream>,
    state: Arc<Mutex<RelayState>>,
    tunnel_id: String,
) -> Result<(), String> {
    enum Role {
        Waiter(oneshot::Receiver<WebSocketStream<TcpStream>>),
        Joiner(oneshot::Sender<WebSocketStream<TcpStream>>),
    }

    let role = {
        let mut guard = state.lock().await;
        if let Some(waiter_tx) = guard.tunnels.remove(&tunnel_id) {
            Role::Joiner(waiter_tx)
        } else {
            let (tx, rx) = oneshot::channel();
            guard.tunnels.insert(tunnel_id.clone(), tx);
            Role::Waiter(rx)
        }
    };

    match role {
        Role::Joiner(waiter_tx) => {
            waiter_tx
                .send(ws)
                .map_err(|_| "Waiting peer disconnected before tunnel paired".to_string())?;
            Ok(())
        }
        Role::Waiter(rx) => {
            let peer_ws = match tokio::time::timeout(Duration::from_secs(20), rx).await {
                Ok(Ok(stream)) => stream,
                _ => {
                    state.lock().await.tunnels.remove(&tunnel_id);
                    return Err(format!("Tunnel '{tunnel_id}' timed out waiting for peer"));
                }
            };
            bridge_tunnels(ws, peer_ws, &tunnel_id).await;
            Ok(())
        }
    }
}

async fn bridge_tunnels(
    mut ws_a: WebSocketStream<TcpStream>,
    mut ws_b: WebSocketStream<TcpStream>,
    tunnel_id: &str,
) {
    let ready = serde_json::to_string(&RelayServerMsg::TunnelReady {
        tunnel_id: tunnel_id.to_string(),
    })
    .unwrap();
    let _ = ws_a.send(Message::Text(ready.clone().into())).await;
    let _ = ws_b.send(Message::Text(ready.into())).await;

    let (mut sink_a, mut stream_a) = ws_a.split();
    let (mut sink_b, mut stream_b) = ws_b.split();

    let a_to_b = async {
        while let Some(Ok(msg)) = stream_a.next().await {
            match msg {
                Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {
                    if sink_b.send(msg).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => {
                    let _ = sink_b.close().await;
                    break;
                }
                _ => {}
            }
        }
    };

    let b_to_a = async {
        while let Some(Ok(msg)) = stream_b.next().await {
            match msg {
                Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {
                    if sink_a.send(msg).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => {
                    let _ = sink_a.close().await;
                    break;
                }
                _ => {}
            }
        }
    };

    tokio::select! {
        _ = a_to_b => {},
        _ = b_to_a => {},
    }
}
