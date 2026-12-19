mod config;
mod crypto;
mod net;
mod protocol;
mod state;
mod storage;
mod transfer;
mod ui;

use std::sync::{mpsc, Arc, Mutex};

use config::AppConfig;
use crypto::identity::{NodeIdentity, TofuStore};
use net::discovery::start_discovery;
use net::tcp::TcpChatManager;
use net::wan::{start_wan_client, IncomingWanTunnel, WanHandle};
use state::{AppEvent, ChatState, PeerRegistry};
use storage::history::{sanitize_component, HistoryStore};

fn main() {
    let config = match AppConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Configuration error: {err}");
            std::process::exit(1);
        }
    };

    let history_store = match HistoryStore::new(&config.data_dir, &config.name, config.tcp_port) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("Failed to initialize chat history directory: {err}");
            std::process::exit(1);
        }
    };

    let identity = match NodeIdentity::load_or_create(&config.data_dir, &config.name, config.tcp_port) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("Failed to initialize node identity: {err}");
            std::process::exit(1);
        }
    };
    let my_fingerprint = identity.fingerprint();
    let tofu = match TofuStore::load_or_create(&config.data_dir, &config.name, config.tcp_port) {
        Ok(store) => Arc::new(Mutex::new(store)),
        Err(err) => {
            eprintln!("Failed to initialize known peers store: {err}");
            std::process::exit(1);
        }
    };

    let registry = Arc::new(Mutex::new(PeerRegistry::new()));
    let chat_state = Arc::new(Mutex::new(ChatState::with_history(history_store)));
    let (event_tx, event_rx) = mpsc::channel::<AppEvent>();

    let discovery = match start_discovery(&config, Arc::clone(&registry), event_tx.clone()) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!(
                "Failed to start UDP discovery on port {}: {err}",
                config.udp_port
            );
            std::process::exit(1);
        }
    };

    let _ = event_tx.send(AppEvent::SystemNotice(format!(
        "[E2EE] Identity fingerprint: {my_fingerprint}"
    )));

    let (wan_handle, wan_incoming_rx): (
        Option<WanHandle>,
        Option<mpsc::Receiver<IncomingWanTunnel>>,
    ) = if let Some(relay_url) = config.relay_url.clone() {
        let (in_tx, in_rx) = mpsc::channel();
        let handle = start_wan_client(
            relay_url,
            my_fingerprint.clone(),
            config.name.clone(),
            config.room.clone(),
            Arc::clone(&registry),
            event_tx.clone(),
            in_tx,
        );
        (Some(handle), Some(in_rx))
    } else {
        (None, None)
    };

    let node_downloads_dir = config.downloads_dir.join(format!(
        "{}_{}",
        sanitize_component(&config.name),
        config.tcp_port
    ));

    let tcp_mgr = match TcpChatManager::start(
        config.name.clone(),
        config.tcp_port,
        node_downloads_dir,
        identity,
        tofu,
        Arc::clone(&registry),
        wan_handle.clone(),
        wan_incoming_rx,
        Arc::clone(&chat_state),
        event_tx,
    ) {
        Ok(mgr) => mgr,
        Err(err) => {
            eprintln!("Failed to start TCP listener on port {}: {err}", config.tcp_port);
            if let Some(wan) = wan_handle {
                wan.stop();
            }
            discovery.stop();
            std::process::exit(1);
        }
    };

    if let Err(err) = ui::run_tui(
        &config,
        &registry,
        &chat_state,
        &discovery,
        wan_handle.as_ref(),
        &tcp_mgr,
        event_rx,
    ) {
        eprintln!("Terminal UI error: {err}");
    }

    if let Some(wan) = wan_handle {
        wan.stop();
    }
    tcp_mgr.stop();
    discovery.stop();
}
