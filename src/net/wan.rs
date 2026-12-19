use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc as tokio_mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

use crate::net::transport::{PeerReader, PeerWriter, TunnelOutMsg};
use crate::protocol::relay::{RelayClientMsg, RelayServerMsg};
use crate::protocol::udp::PeerStatus;
use crate::state::{wan_synthetic_addr, AppEvent, PeerRegistry};

static NEXT_TUNNEL_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct IncomingWanTunnel {
    pub peer_name: String,
    pub peer_addr: SocketAddr,
    pub reader: PeerReader,
    pub writer: PeerWriter,
}

enum WanCmd {
    UpdateStatus(PeerStatus),
    Dial {
        target_peer_id: String,
        reply: oneshot::Sender<Result<(PeerReader, PeerWriter), String>>,
    },
    Shutdown,
}

/// Handle to the background WAN WebSocket Relay client (`tokio` runtime in a dedicated thread).
#[derive(Clone)]
pub struct WanHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<WanCmd>,
    shutdown: Arc<AtomicBool>,
    thread: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl WanHandle {
    pub fn update_status(&self, status: PeerStatus) {
        let _ = self.cmd_tx.send(WanCmd::UpdateStatus(status));
    }

    pub fn dial_tunnel(&self, target_peer_id: &str) -> Result<(PeerReader, PeerWriter), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(WanCmd::Dial {
                target_peer_id: target_peer_id.to_string(),
                reply: tx,
            })
            .map_err(|_| "WAN relay client is not running".to_string())?;

        rx.blocking_recv()
            .map_err(|_| "WAN dial cancelled".to_string())?
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(WanCmd::Shutdown);
        if let Some(handle) = self.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

pub fn start_wan_client(
    relay_url: String,
    my_peer_id: String,
    my_name: String,
    room: String,
    registry: Arc<Mutex<PeerRegistry>>,
    event_tx: mpsc::Sender<AppEvent>,
    incoming_tx: mpsc::Sender<IncomingWanTunnel>,
) -> WanHandle {
    let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel::<WanCmd>();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_cloned = Arc::clone(&shutdown);

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let handle = thread::Builder::new()
        .name("wan-relay-client".into())
        .spawn(move || {
            let rt = Runtime::new().expect("failed to start tokio runtime for WAN client");
            rt.block_on(run_wan_loop(
                relay_url,
                my_peer_id,
                my_name,
                room,
                registry,
                event_tx,
                incoming_tx,
                cmd_rx,
                shutdown_cloned,
            ));
        })
        .expect("failed to spawn wan-relay-client thread");

    WanHandle {
        cmd_tx,
        shutdown,
        thread: Arc::new(Mutex::new(Some(handle))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_wan_loop(
    relay_url: String,
    my_peer_id: String,
    my_name: String,
    room: String,
    registry: Arc<Mutex<PeerRegistry>>,
    event_tx: mpsc::Sender<AppEvent>,
    incoming_tx: mpsc::Sender<IncomingWanTunnel>,
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<WanCmd>,
    shutdown: Arc<AtomicBool>,
) {
    let mut current_status = PeerStatus::Online;

    while !shutdown.load(Ordering::SeqCst) {
        let ws = match tokio_tungstenite::connect_async(&relay_url).await {
            Ok((ws, _)) => {
                let _ = event_tx.send(AppEvent::SystemNotice(format!(
                    "[WAN] Connected to relay {relay_url} (room: {room})"
                )));
                ws
            }
            Err(err) => {
                let _ = event_tx.send(AppEvent::SystemNotice(format!(
                    "[WAN] Relay connect failed ({err}), retrying in 3s..."
                )));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(WanCmd::UpdateStatus(s)) => current_status = s,
                            Some(WanCmd::Dial { reply, .. }) => {
                                let _ = reply.send(Err("Not connected to WAN relay".into()));
                            }
                            Some(WanCmd::Shutdown) | None => break,
                        }
                        continue;
                    }
                }
            }
        };

        let (mut ws_sink, mut ws_stream) = ws.split();
        let reg_msg = serde_json::to_string(&RelayClientMsg::Register {
            peer_id: my_peer_id.clone(),
            name: my_name.clone(),
            room: room.clone(),
            status: current_status.as_str().to_string(),
        })
        .unwrap();
        if ws_sink.send(Message::Text(reg_msg.into())).await.is_err() {
            continue;
        }

        loop {
            tokio::select! {
                incoming = ws_stream.next() => {
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            let Ok(srv_msg) = serde_json::from_str::<RelayServerMsg>(&txt) else {
                                continue;
                            };
                            match srv_msg {
                                RelayServerMsg::PeerList { peers } => {
                                    let events = registry.lock().unwrap().sync_wan_peers(&peers);
                                    for ev in events {
                                        let _ = event_tx.send(AppEvent::Discovery(ev));
                                    }
                                }
                                RelayServerMsg::IncomingTunnel { from_peer_id, from_name, tunnel_id } => {
                                    let url_c = relay_url.clone();
                                    let inc_tx = incoming_tx.clone();
                                    tokio::spawn(async move {
                                        if let Ok((reader, writer)) = open_tunnel_stream(&url_c, &tunnel_id).await {
                                            let peer_addr = wan_synthetic_addr(&from_peer_id);
                                            let _ = inc_tx.send(IncomingWanTunnel {
                                                peer_name: from_name,
                                                peer_addr,
                                                reader,
                                                writer,
                                            });
                                        }
                                    });
                                }
                                RelayServerMsg::Error { message } => {
                                    let _ = event_tx.send(AppEvent::SystemNotice(format!("[WAN] {message}")));
                                }
                                RelayServerMsg::TunnelReady { .. } => {}
                            }
                        }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            let empty_events = registry.lock().unwrap().sync_wan_peers(&[]);
                            for ev in empty_events {
                                let _ = event_tx.send(AppEvent::Discovery(ev));
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(WanCmd::UpdateStatus(s)) => {
                            current_status = s;
                            let upd = serde_json::to_string(&RelayClientMsg::UpdateStatus {
                                status: s.as_str().to_string(),
                            }).unwrap();
                            let _ = ws_sink.send(Message::Text(upd.into())).await;
                        }
                        Some(WanCmd::Dial { target_peer_id, reply }) => {
                            let seq = NEXT_TUNNEL_SEQ.fetch_add(1, Ordering::Relaxed);
                            let tunnel_id = format!("{}-{}-{}", my_peer_id, target_peer_id, seq);
                            let req = serde_json::to_string(&RelayClientMsg::DialRequest {
                                target_peer_id,
                                tunnel_id: tunnel_id.clone(),
                            }).unwrap();
                            if ws_sink.send(Message::Text(req.into())).await.is_err() {
                                let _ = reply.send(Err("Failed to send DialRequest to relay".into()));
                                break;
                            }
                            let url_c = relay_url.clone();
                            tokio::spawn(async move {
                                let res = open_tunnel_stream(&url_c, &tunnel_id).await;
                                let _ = reply.send(res);
                            });
                        }
                        Some(WanCmd::Shutdown) | None => {
                            let _ = ws_sink.close().await;
                            return;
                        }
                    }
                }
            }
        }
    }
}

async fn open_tunnel_stream(
    relay_url: &str,
    tunnel_id: &str,
) -> Result<(PeerReader, PeerWriter), String> {
    let (mut ws, _) = tokio_tungstenite::connect_async(relay_url)
        .await
        .map_err(|e| format!("Tunnel connect error: {e}"))?;

    let join = serde_json::to_string(&RelayClientMsg::JoinTunnel {
        tunnel_id: tunnel_id.to_string(),
    })
    .unwrap();
    ws.send(Message::Text(join.into()))
        .await
        .map_err(|e| format!("Failed sending JoinTunnel: {e}"))?;

    // Wait up to 15s for the remote peer to join the same tunnel_id.
    let ready = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(msg) = ws.next().await {
            match msg {
                Ok(Message::Text(txt)) => {
                    if let Ok(RelayServerMsg::TunnelReady { .. }) =
                        serde_json::from_str::<RelayServerMsg>(&txt)
                    {
                        return Ok(());
                    }
                }
                Ok(Message::Close(_)) | Err(_) => {
                    return Err("Tunnel closed before peer joined".to_string());
                }
                _ => {}
            }
        }
        Err("Tunnel ended unexpectedly".to_string())
    })
    .await
    .map_err(|_| "Timed out waiting for peer to accept WAN tunnel".to_string())?;

    ready?;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
    let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<TunnelOutMsg>();

    tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_stream.next().await {
            match msg {
                Message::Binary(bytes) => {
                    if in_tx.send(bytes.to_vec()).is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            match msg {
                TunnelOutMsg::Data(bytes) => {
                    if ws_sink.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                TunnelOutMsg::Close => {
                    let _ = ws_sink.close().await;
                    break;
                }
            }
        }
    });

    Ok((PeerReader::from_tunnel(in_rx), PeerWriter::from_tunnel(out_tx)))
}
