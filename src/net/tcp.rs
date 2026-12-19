use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::config::FILE_CHUNK_SIZE;
use crate::crypto::cipher::{RecvCipher, SendCipher};
use crate::crypto::handshake::{begin_key_exchange, finish_key_exchange, KeyExchangePayload};
use crate::crypto::identity::{NodeIdentity, TofuStatus, TofuStore};
use crate::net::transport::{PeerReader, PeerWriter};
use crate::net::wan::{IncomingWanTunnel, WanHandle};
use crate::protocol::frame::{TcpFrame, TcpMessage};
use crate::state::{
    AppEvent, ChatState, IncomingOutcome, PeerRegistry, PeerSource, TransferDirection,
};
use crate::storage::history::sanitize_component;
use crate::transfer::chunker::{build_manifest, FileManifest, SmartReceiveSession};

struct WriterState {
    stream: PeerWriter,
    cipher: Option<SendCipher>,
}

type SharedWriter = Arc<Mutex<WriterState>>;

static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);

fn next_transfer_id() -> u64 {
    NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed)
}

/// Thread-safe map of active TCP chat writers keyed by peer listening `SocketAddr`.
#[derive(Clone, Default)]
struct ConnectionPool {
    writers: Arc<Mutex<HashMap<SocketAddr, SharedWriter>>>,
}

impl ConnectionPool {
    fn get(&self, addr: SocketAddr) -> Option<SharedWriter> {
        self.writers.lock().unwrap().get(&addr).cloned()
    }

    fn insert(&self, addr: SocketAddr, writer: SharedWriter) {
        self.writers.lock().unwrap().insert(addr, writer);
    }

    fn insert_if_absent(&self, addr: SocketAddr, writer: SharedWriter) {
        self.writers.lock().unwrap().entry(addr).or_insert(writer);
    }

    /// Removes the entry only if it still points to the exact same `Arc` instance.
    fn remove_if_same(&self, addr: SocketAddr, target: &SharedWriter) -> bool {
        let mut map = self.writers.lock().unwrap();
        if let Some(current) = map.get(&addr) {
            if Arc::ptr_eq(current, target) {
                map.remove(&addr);
                return true;
            }
        }
        false
    }

    fn remove(&self, addr: SocketAddr) -> Option<SharedWriter> {
        self.writers.lock().unwrap().remove(&addr)
    }

    fn drain_all(&self) -> Vec<SharedWriter> {
        let mut map = self.writers.lock().unwrap();
        map.drain().map(|(_, w)| w).collect()
    }
}

/// Manages TCP & WAN tunnel accepting, per-connection receiver threads, chat, and file transfers.
pub struct TcpChatManager {
    my_name: String,
    my_tcp_port: u16,
    downloads_dir: PathBuf,
    identity: NodeIdentity,
    tofu: Arc<Mutex<TofuStore>>,
    registry: Arc<Mutex<PeerRegistry>>,
    wan_handle: Option<WanHandle>,
    pool: ConnectionPool,
    chat_state: Arc<Mutex<ChatState>>,
    event_tx: mpsc::Sender<AppEvent>,
    shutdown: Arc<AtomicBool>,
    acceptor_handle: Option<JoinHandle<()>>,
}

impl TcpChatManager {
    /// Starts the TCP listener, acceptor thread, and optional WAN tunnel acceptor.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        my_name: String,
        tcp_port: u16,
        downloads_dir: PathBuf,
        identity: NodeIdentity,
        tofu: Arc<Mutex<TofuStore>>,
        registry: Arc<Mutex<PeerRegistry>>,
        wan_handle: Option<WanHandle>,
        wan_incoming_rx: Option<mpsc::Receiver<IncomingWanTunnel>>,
        chat_state: Arc<Mutex<ChatState>>,
        event_tx: mpsc::Sender<AppEvent>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", tcp_port))?;
        listener.set_nonblocking(true)?;

        let pool = ConnectionPool::default();
        let shutdown = Arc::new(AtomicBool::new(false));

        let acceptor_handle = spawn_acceptor(
            listener,
            downloads_dir.clone(),
            identity.clone(),
            Arc::clone(&tofu),
            pool.clone(),
            Arc::clone(&chat_state),
            event_tx.clone(),
            Arc::clone(&shutdown),
        );

        if let Some(rx) = wan_incoming_rx {
            spawn_wan_acceptor(
                rx,
                downloads_dir.clone(),
                identity.clone(),
                Arc::clone(&tofu),
                pool.clone(),
                Arc::clone(&chat_state),
                event_tx.clone(),
                Arc::clone(&shutdown),
            );
        }

        Ok(Self {
            my_name,
            my_tcp_port: tcp_port,
            downloads_dir,
            identity,
            tofu,
            registry,
            wan_handle,
            pool,
            chat_state,
            event_tx,
            shutdown,
            acceptor_handle: Some(acceptor_handle),
        })
    }

    fn open_transport_pair(
        &self,
        peer_name: &str,
        peer_addr: SocketAddr,
    ) -> Result<(PeerReader, PeerWriter), String> {
        open_transport_pair_with(
            peer_name,
            peer_addr,
            &self.registry,
            self.wan_handle.as_ref(),
        )
    }

    /// Opens an E2EE chat connection (LAN TCP or WAN WebSocket tunnel) if not already active.
    pub fn ensure_connected(&self, peer_name: &str, peer_addr: SocketAddr) -> Result<(), String> {
        if self.pool.get(peer_addr).is_some() {
            return Ok(());
        }

        let (mut reader, mut writer_stream) = self.open_transport_pair(peer_name, peer_addr)?;

        TcpFrame::new(TcpMessage::Hello {
            name: self.my_name.clone(),
            tcp_port: self.my_tcp_port,
        })
        .write_to(&mut writer_stream)
        .map_err(|e| format!("Handshake failed with {peer_name}: {e}"))?;

        let (send_cipher, recv_cipher, tofu_status) = perform_initiator_kex(
            &mut reader,
            &mut writer_stream,
            &self.identity,
            &self.tofu,
            &format!("{peer_name}@{peer_addr}"),
        )?;

        let _ = self.event_tx.send(AppEvent::SystemNotice(format_tofu_notice(
            peer_name,
            &tofu_status,
        )));

        let writer = Arc::new(Mutex::new(WriterState {
            stream: writer_stream,
            cipher: Some(send_cipher),
        }));
        self.pool.insert(peer_addr, Arc::clone(&writer));

        spawn_receiver(
            reader,
            Some((peer_name.to_string(), peer_addr)),
            Some(recv_cipher),
            self.downloads_dir.clone(),
            self.identity.clone(),
            Arc::clone(&self.tofu),
            writer,
            self.pool.clone(),
            Arc::clone(&self.chat_state),
            self.event_tx.clone(),
            Arc::clone(&self.shutdown),
        );

        Ok(())
    }

    /// Sends a UTF-8 chat message to `peer_addr`, reconnecting once if the cached stream broke.
    pub fn send_text(
        &self,
        peer_name: &str,
        peer_addr: SocketAddr,
        text: String,
    ) -> Result<(), String> {
        self.ensure_connected(peer_name, peer_addr)?;

        let frame = TcpFrame::new(TcpMessage::TextMsg { text });
        if let Some(writer) = self.pool.get(peer_addr) {
            if write_frame_locked(&writer, &frame).is_ok() {
                return Ok(());
            }
            self.pool.remove_if_same(peer_addr, &writer);
        }

        self.ensure_connected(peer_name, peer_addr)?;
        let writer = self
            .pool
            .get(peer_addr)
            .ok_or_else(|| format!("Lost connection to {peer_name}"))?;
        write_frame_locked(&writer, &frame)
            .map_err(|e| format!("Failed to send message to {peer_name}: {e}"))
    }

    /// Validates `file_path` and spawns a dedicated `file-sender` thread without blocking chat.
    pub fn send_file_async(
        &self,
        peer_name: &str,
        peer_addr: SocketAddr,
        file_path: &str,
    ) -> Result<String, String> {
        let path = PathBuf::from(file_path);
        let meta = fs::metadata(&path)
            .map_err(|e| format!("Cannot access file '{file_path}': {e}"))?;
        if !meta.is_file() {
            return Err(format!("'{file_path}' is not a regular file"));
        }

        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("Invalid file name in '{file_path}'"))?
            .to_string();
        let total_size = meta.len();

        let id = next_transfer_id();
        let my_name = self.my_name.clone();
        let my_tcp_port = self.my_tcp_port;
        let peer_name_owned = peer_name.to_string();
        let identity = self.identity.clone();
        let tofu = Arc::clone(&self.tofu);
        let registry = Arc::clone(&self.registry);
        let wan_handle = self.wan_handle.clone();
        let event_tx = self.event_tx.clone();
        let shutdown = Arc::clone(&self.shutdown);
        let filename_ret = filename.clone();

        thread::Builder::new()
            .name(format!("file-sender-{id}"))
            .spawn(move || {
                if let Err(err) = run_file_sender(
                    id,
                    &my_name,
                    my_tcp_port,
                    &peer_name_owned,
                    peer_addr,
                    &identity,
                    &tofu,
                    &registry,
                    wan_handle.as_ref(),
                    &path,
                    &filename,
                    total_size,
                    &event_tx,
                    &shutdown,
                ) {
                    let _ = event_tx.send(AppEvent::TransferFailed {
                        id,
                        direction: TransferDirection::Send,
                        peer_name: peer_name_owned,
                        filename,
                        error: err,
                    });
                }
            })
            .map_err(|e| format!("Failed to spawn file sender thread: {e}"))?;

        Ok(filename_ret)
    }

    /// Gracefully sends `Bye` and closes the active TCP chat connection to `peer_addr`.
    pub fn close_peer(&self, peer_addr: SocketAddr) {
        if let Some(writer) = self.pool.remove(peer_addr) {
            let _ = write_frame_locked(&writer, &TcpFrame::new(TcpMessage::Bye));
            if let Ok(guard) = writer.lock() {
                guard.stream.shutdown_both();
            }
        }
    }

    /// Stops the TCP acceptor and closes all open peer connections.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for writer in self.pool.drain_all() {
            let _ = write_frame_locked(&writer, &TcpFrame::new(TcpMessage::Bye));
            if let Ok(guard) = writer.lock() {
                guard.stream.shutdown_both();
            }
        }
        if let Some(handle) = self.acceptor_handle.take() {
            let _ = handle.join();
        }
    }
}

fn open_transport_pair_with(
    peer_name: &str,
    peer_addr: SocketAddr,
    registry: &Arc<Mutex<PeerRegistry>>,
    wan_handle: Option<&WanHandle>,
) -> Result<(PeerReader, PeerWriter), String> {
    let source = registry
        .lock()
        .unwrap()
        .get_by_addr(peer_addr)
        .map(|p| p.source);

    if let Some(PeerSource::Wan { peer_id }) = source {
        let wan = wan_handle.ok_or_else(|| "WAN relay is not configured".to_string())?;
        return wan.dial_tunnel(&peer_id);
    }

    let stream = TcpStream::connect_timeout(&peer_addr, Duration::from_secs(3))
        .map_err(|e| format!("Cannot connect to {peer_name} ({peer_addr}): {e}"))?;
    let writer_stream = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone TCP stream: {e}"))?;
    Ok((PeerReader::Tcp(stream), PeerWriter::Tcp(writer_stream)))
}

fn perform_initiator_kex(
    reader: &mut PeerReader,
    writer: &mut PeerWriter,
    identity: &NodeIdentity,
    tofu: &Arc<Mutex<TofuStore>>,
    tofu_key: &str,
) -> Result<(SendCipher, RecvCipher, TofuStatus), String> {
    let (eph_secret, kex_payload) = begin_key_exchange(identity);
    TcpFrame::new(TcpMessage::KeyExchange {
        payload: kex_payload.to_bytes(),
    })
    .write_to(writer)
    .map_err(|e| format!("Failed to send KeyExchange: {e}"))?;

    let reply = TcpFrame::read_decrypted(reader, None)
        .map_err(|e| format!("Failed to read KeyExchange reply: {e}"))?
        .ok_or_else(|| "Peer closed connection during E2EE handshake".to_string())?;

    let remote_bytes = match reply.message {
        TcpMessage::KeyExchange { payload } => payload,
        other => return Err(format!("Expected KeyExchange frame, got {other:?}")),
    };
    let remote_kex = KeyExchangePayload::from_bytes(&remote_bytes)?;

    let mut tofu_guard = tofu.lock().unwrap();
    let (session_cipher, tofu_status) =
        finish_key_exchange(eph_secret, &remote_kex, tofu_key, &mut tofu_guard, true)?;
    let (send_cipher, recv_cipher) = session_cipher.into_split();
    Ok((send_cipher, recv_cipher, tofu_status))
}

fn format_tofu_notice(peer_name: &str, status: &TofuStatus) -> String {
    match status {
        TofuStatus::TrustedNew { fingerprint } => {
            format!("[E2EE] Trusted new key for {peer_name} (FP: {fingerprint})")
        }
        TofuStatus::Verified { fingerprint } => {
            format!("[E2EE] Verified {peer_name} (FP: {fingerprint})")
        }
        TofuStatus::Mismatch {
            expected_fp,
            actual_fp,
        } => {
            format!("[E2EE WARNING] Key mismatch for {peer_name}: {expected_fp} != {actual_fp}")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_file_sender(
    id: u64,
    my_name: &str,
    my_tcp_port: u16,
    peer_name: &str,
    peer_addr: SocketAddr,
    identity: &NodeIdentity,
    tofu: &Arc<Mutex<TofuStore>>,
    registry: &Arc<Mutex<PeerRegistry>>,
    wan_handle: Option<&WanHandle>,
    path: &Path,
    filename: &str,
    total_size: u64,
    event_tx: &mpsc::Sender<AppEvent>,
    shutdown: &AtomicBool,
) -> Result<(), String> {
    const MAX_CHUNK_RETRIES: u8 = 3;

    let manifest = build_manifest(path, filename, FILE_CHUNK_SIZE)?;
    let manifest_json =
        serde_json::to_string(&manifest).map_err(|e| format!("Manifest encode error: {e}"))?;

    let mut file = File::open(path).map_err(|e| format!("Failed to open file: {e}"))?;
    let (mut reader, mut writer) =
        open_transport_pair_with(peer_name, peer_addr, registry, wan_handle)?;

    TcpFrame::new(TcpMessage::Hello {
        name: my_name.to_string(),
        tcp_port: my_tcp_port,
    })
    .write_to(&mut writer)
    .map_err(|e| format!("Handshake error: {e}"))?;

    let (mut send_cipher, mut recv_cipher, _) = perform_initiator_kex(
        &mut reader,
        &mut writer,
        identity,
        tofu,
        &format!("{peer_name}@{peer_addr}"),
    )?;

    TcpFrame::new(TcpMessage::FileManifest {
        json: manifest_json,
    })
    .write_encrypted(&mut writer, &mut send_cipher)
    .map_err(|e| format!("Failed to send file manifest: {e}"))?;

    let bitmap_frame = TcpFrame::read_decrypted(&mut reader, Some(&mut recv_cipher))
        .map_err(|e| format!("Failed to read resume bitmap: {e}"))?
        .ok_or_else(|| "Receiver closed before sending resume bitmap".to_string())?;

    let missing = match bitmap_frame.message {
        TcpMessage::FileBitmap { missing } => missing,
        other => return Err(format!("Expected FileBitmap, got {other:?}")),
    };

    let total_chunks = manifest.chunk_hashes.len();
    let resumed_chunks = total_chunks.saturating_sub(missing.len());
    let mut sent_bytes = ((resumed_chunks as u64) * FILE_CHUNK_SIZE as u64).min(total_size);
    let mut last_pct = percentage(sent_bytes, total_size);

    let _ = event_tx.send(AppEvent::TransferProgress {
        id,
        direction: TransferDirection::Send,
        peer_name: peer_name.to_string(),
        filename: filename.to_string(),
        transferred: sent_bytes,
        total: total_size,
    });

    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    for chunk_idx in missing {
        if shutdown.load(Ordering::SeqCst) {
            return Err("Transfer cancelled on shutdown".into());
        }

        let offset = chunk_idx as u64 * FILE_CHUNK_SIZE as u64;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("Disk seek error: {e}"))?;
        let chunk_len = read_up_to(&mut file, &mut buf)
            .map_err(|e| format!("Disk read error: {e}"))?;

        let mut attempt = 0u8;
        loop {
            TcpFrame::new(TcpMessage::FileChunk {
                index: chunk_idx,
                data: buf[..chunk_len].to_vec(),
            })
            .write_encrypted(&mut writer, &mut send_cipher)
            .map_err(|e| format!("Transfer interrupted: {e}"))?;

            let ack_frame = TcpFrame::read_decrypted(&mut reader, Some(&mut recv_cipher))
                .map_err(|e| format!("Failed reading chunk ACK: {e}"))?
                .ok_or_else(|| "Connection closed while awaiting chunk ACK".to_string())?;

            match ack_frame.message {
                TcpMessage::FileAck { index } if index == chunk_idx => break,
                TcpMessage::FileNack { index } if index == chunk_idx => {
                    attempt += 1;
                    if attempt >= MAX_CHUNK_RETRIES {
                        return Err(format!(
                            "Chunk {chunk_idx} failed integrity check {MAX_CHUNK_RETRIES} times"
                        ));
                    }
                }
                other => return Err(format!("Unexpected reply during file transfer: {other:?}")),
            }
        }

        sent_bytes = (sent_bytes + chunk_len as u64).min(total_size);
        let pct = percentage(sent_bytes, total_size);
        if pct > last_pct || sent_bytes == total_size {
            last_pct = pct;
            let _ = event_tx.send(AppEvent::TransferProgress {
                id,
                direction: TransferDirection::Send,
                peer_name: peer_name.to_string(),
                filename: filename.to_string(),
                transferred: sent_bytes,
                total: total_size,
            });
        }
    }

    TcpFrame::new(TcpMessage::FileEnd)
        .write_encrypted(&mut writer, &mut send_cipher)
        .map_err(|e| format!("Failed to finalize transfer: {e}"))?;
    writer.shutdown_both();

    let _ = event_tx.send(AppEvent::TransferCompleted {
        id,
        direction: TransferDirection::Send,
        peer_name: peer_name.to_string(),
        peer_addr,
        filename: filename.to_string(),
        saved_path: None,
        total: total_size,
    });
    Ok(())
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// RAII guard for an incoming file transfer; deletes `.part` automatically if dropped unfinished.
struct ActiveFileReceive {
    id: u64,
    peer_name: String,
    peer_addr: SocketAddr,
    filename: String,
    downloads_dir: PathBuf,
    part_path: PathBuf,
    file: Option<File>,
    received: u64,
    total_size: u64,
    last_pct: u64,
    completed: bool,
}

impl ActiveFileReceive {
    fn start(
        downloads_dir: PathBuf,
        peer_name: String,
        peer_addr: SocketAddr,
        raw_filename: &str,
        total_size: u64,
    ) -> Result<Self, String> {
        fs::create_dir_all(&downloads_dir)
            .map_err(|e| format!("Cannot create downloads directory: {e}"))?;

        let base = Path::new(raw_filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("received_file");
        let safe_name = sanitize_component(base);
        let id = next_transfer_id();
        let part_path = downloads_dir.join(format!(".{safe_name}.{id}.part"));

        let file = File::create(&part_path)
            .map_err(|e| format!("Cannot create temp file '{}': {e}", part_path.display()))?;

        Ok(Self {
            id,
            peer_name,
            peer_addr,
            filename: safe_name,
            downloads_dir,
            part_path,
            file: Some(file),
            received: 0,
            total_size,
            last_pct: 0,
            completed: false,
        })
    }

    fn write_chunk(&mut self, bytes: &[u8], event_tx: &mpsc::Sender<AppEvent>) -> Result<(), String> {
        let next_total = self.received.saturating_add(bytes.len() as u64);
        if next_total > self.total_size {
            return Err("Received more bytes than announced file size".into());
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| "File handle already closed".to_string())?;
        file.write_all(bytes)
            .map_err(|e| format!("Disk write error: {e}"))?;

        self.received = next_total;
        let pct = percentage(self.received, self.total_size);
        if pct > self.last_pct || self.received == self.total_size {
            self.last_pct = pct;
            let _ = event_tx.send(AppEvent::TransferProgress {
                id: self.id,
                direction: TransferDirection::Receive,
                peer_name: self.peer_name.clone(),
                filename: self.filename.clone(),
                transferred: self.received,
                total: self.total_size,
            });
        }
        Ok(())
    }

    fn finish(mut self, event_tx: &mpsc::Sender<AppEvent>) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(|e| format!("Flush error: {e}"))?;
        }
        if self.received != self.total_size {
            return Err(format!(
                "Incomplete file ({}/{} bytes)",
                self.received, self.total_size
            ));
        }

        let final_path = unique_download_path(&self.downloads_dir, &self.filename);
        fs::rename(&self.part_path, &final_path)
            .map_err(|e| format!("Failed to save downloaded file: {e}"))?;

        self.completed = true;
        let _ = event_tx.send(AppEvent::TransferCompleted {
            id: self.id,
            direction: TransferDirection::Receive,
            peer_name: self.peer_name.clone(),
            peer_addr: self.peer_addr,
            filename: self.filename.clone(),
            saved_path: Some(final_path.to_string_lossy().into_owned()),
            total: self.total_size,
        });
        Ok(())
    }
}

impl Drop for ActiveFileReceive {
    fn drop(&mut self) {
        if !self.completed {
            self.file.take();
            let _ = fs::remove_file(&self.part_path);
        }
    }
}

fn unique_download_path(dir: &Path, safe_name: &str) -> PathBuf {
    let candidate = dir.join(safe_name);
    if !candidate.exists() {
        return candidate;
    }

    let path = Path::new(safe_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(safe_name);
    let ext = path.extension().and_then(|s| s.to_str());

    let mut counter = 1u32;
    loop {
        let numbered = match ext {
            Some(e) => format!("{stem} ({counter}).{e}"),
            None => format!("{stem} ({counter})"),
        };
        let next = dir.join(numbered);
        if !next.exists() {
            return next;
        }
        counter += 1;
    }
}

fn percentage(done: u64, total: u64) -> u64 {
    if total == 0 {
        100
    } else {
        ((done * 100) / total).min(100)
    }
}

fn write_frame_locked(writer: &SharedWriter, frame: &TcpFrame) -> Result<(), String> {
    let mut guard = writer.lock().map_err(|_| "Writer lock poisoned".to_string())?;
    let WriterState { stream, cipher } = &mut *guard;
    match cipher {
        Some(c) => frame.write_encrypted(stream, c).map_err(|e| e.to_string()),
        None => frame.write_to(stream).map_err(|e| e.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_acceptor(
    listener: TcpListener,
    downloads_dir: PathBuf,
    identity: NodeIdentity,
    tofu: Arc<Mutex<TofuStore>>,
    pool: ConnectionPool,
    chat_state: Arc<Mutex<ChatState>>,
    event_tx: mpsc::Sender<AppEvent>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("tcp-acceptor".into())
        .spawn(move || {
            while !shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _remote_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Ok(writer_stream) = stream.try_clone() {
                            let writer = Arc::new(Mutex::new(WriterState {
                                stream: PeerWriter::Tcp(writer_stream),
                                cipher: None,
                            }));
                            spawn_receiver(
                                PeerReader::Tcp(stream),
                                None,
                                None,
                                downloads_dir.clone(),
                                identity.clone(),
                                Arc::clone(&tofu),
                                writer,
                                pool.clone(),
                                Arc::clone(&chat_state),
                                event_tx.clone(),
                                Arc::clone(&shutdown),
                            );
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        })
        .expect("failed to spawn tcp-acceptor thread")
}

#[allow(clippy::too_many_arguments)]
fn spawn_wan_acceptor(
    incoming_rx: mpsc::Receiver<IncomingWanTunnel>,
    downloads_dir: PathBuf,
    identity: NodeIdentity,
    tofu: Arc<Mutex<TofuStore>>,
    pool: ConnectionPool,
    chat_state: Arc<Mutex<ChatState>>,
    event_tx: mpsc::Sender<AppEvent>,
    shutdown: Arc<AtomicBool>,
) {
    thread::Builder::new()
        .name("wan-acceptor".into())
        .spawn(move || {
            while let Ok(tunnel) = incoming_rx.recv() {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let writer = Arc::new(Mutex::new(WriterState {
                    stream: tunnel.writer,
                    cipher: None,
                }));
                spawn_receiver(
                    tunnel.reader,
                    Some((tunnel.peer_name, tunnel.peer_addr)),
                    None,
                    downloads_dir.clone(),
                    identity.clone(),
                    Arc::clone(&tofu),
                    writer,
                    pool.clone(),
                    Arc::clone(&chat_state),
                    event_tx.clone(),
                    Arc::clone(&shutdown),
                );
            }
        })
        .expect("failed to spawn wan-acceptor thread");
}

#[allow(clippy::too_many_arguments)]
fn spawn_receiver(
    mut stream: PeerReader,
    initial_peer: Option<(String, SocketAddr)>,
    initial_recv_cipher: Option<RecvCipher>,
    downloads_dir: PathBuf,
    identity: NodeIdentity,
    tofu: Arc<Mutex<TofuStore>>,
    writer: SharedWriter,
    pool: ConnectionPool,
    chat_state: Arc<Mutex<ChatState>>,
    event_tx: mpsc::Sender<AppEvent>,
    shutdown: Arc<AtomicBool>,
) {
    let remote_ip = stream.remote_ip();

    thread::Builder::new()
        .name("tcp-receiver".into())
        .spawn(move || {
            let mut peer_identity = initial_peer;
            let mut recv_cipher = initial_recv_cipher;
            let mut active_file: Option<ActiveFileReceive> = None;
            let mut smart_file: Option<(u64, String, SocketAddr, SmartReceiveSession, u64)> = None;
            let mut is_file_stream = false;
            let disconnect_reason: String;

            loop {
                match TcpFrame::read_decrypted(&mut stream, recv_cipher.as_mut()) {
                    Ok(Some(frame)) => match frame.message {
                        TcpMessage::Hello { name, tcp_port } => {
                            if let Some(ip) = remote_ip {
                                let canonical_addr = SocketAddr::new(ip, tcp_port);
                                peer_identity = Some((name, canonical_addr));
                                pool.insert_if_absent(canonical_addr, Arc::clone(&writer));
                            } else if let Some((_, addr)) = &peer_identity {
                                pool.insert_if_absent(*addr, Arc::clone(&writer));
                            }
                        }
                        TcpMessage::KeyExchange { payload } => {
                            let (peer_name, peer_addr) = resolve_peer_id(&peer_identity, &stream);
                            let remote_kex = match KeyExchangePayload::from_bytes(&payload) {
                                Ok(k) => k,
                                Err(err) => {
                                    disconnect_reason = format!("invalid E2EE handshake ({err})");
                                    break;
                                }
                            };
                            let (eph_secret, our_kex) = begin_key_exchange(&identity);
                            if write_frame_locked(
                                &writer,
                                &TcpFrame::new(TcpMessage::KeyExchange {
                                    payload: our_kex.to_bytes(),
                                }),
                            )
                            .is_err()
                            {
                                disconnect_reason = "failed to reply KeyExchange".into();
                                break;
                            }
                            let mut tofu_guard = tofu.lock().unwrap();
                            match finish_key_exchange(
                                eph_secret,
                                &remote_kex,
                                &format!("{peer_name}@{peer_addr}"),
                                &mut tofu_guard,
                                false,
                            ) {
                                Ok((session_cipher, tofu_status)) => {
                                    let (sc, rc) = session_cipher.into_split();
                                    writer.lock().unwrap().cipher = Some(sc);
                                    recv_cipher = Some(rc);
                                    if !is_file_stream {
                                        let _ = event_tx.send(AppEvent::SystemNotice(
                                            format_tofu_notice(&peer_name, &tofu_status),
                                        ));
                                    }
                                }
                                Err(err) => {
                                    disconnect_reason = format!("E2EE verification failed ({err})");
                                    break;
                                }
                            }
                        }
                        TcpMessage::TextMsg { text } => {
                            let (name, addr) = resolve_peer_id(&peer_identity, &stream);
                            pool.insert_if_absent(addr, Arc::clone(&writer));

                            let outcome = chat_state
                                .lock()
                                .unwrap()
                                .record_incoming(name, addr, text);

                            match outcome {
                                IncomingOutcome::DisplayNow(msg) => {
                                    let _ = event_tx.send(AppEvent::IncomingMessage(msg));
                                }
                                IncomingOutcome::Unread {
                                    peer_name,
                                    peer_addr,
                                    count,
                                } => {
                                    let _ = event_tx.send(AppEvent::UnreadNotice {
                                        peer_name,
                                        peer_addr,
                                        count,
                                    });
                                }
                            }
                        }
                        TcpMessage::FileStart {
                            filename,
                            total_size,
                        } => {
                            is_file_stream = true;
                            let (peer_name, peer_addr) = resolve_peer_id(&peer_identity, &stream);
                            // Ensure temporary file stream never replaces the chat connection in pool.
                            pool.remove_if_same(peer_addr, &writer);
                            let peer_dir = downloads_dir.join(sanitize_component(&peer_name));

                            match ActiveFileReceive::start(
                                peer_dir,
                                peer_name.clone(),
                                peer_addr,
                                &filename,
                                total_size,
                            ) {
                                Ok(recv) => {
                                    let _ = event_tx.send(AppEvent::TransferProgress {
                                        id: recv.id,
                                        direction: TransferDirection::Receive,
                                        peer_name,
                                        filename: recv.filename.clone(),
                                        transferred: 0,
                                        total: total_size,
                                    });
                                    active_file = Some(recv);
                                }
                                Err(err) => {
                                    let _ = event_tx.send(AppEvent::TransferFailed {
                                        id: next_transfer_id(),
                                        direction: TransferDirection::Receive,
                                        peer_name,
                                        filename,
                                        error: err,
                                    });
                                    disconnect_reason = "file receive setup failed".into();
                                    break;
                                }
                            }
                        }
                        TcpMessage::FileData { bytes } => {
                            if let Some(recv) = active_file.as_mut() {
                                if let Err(err) = recv.write_chunk(&bytes, &event_tx) {
                                    let failed = active_file.take().unwrap();
                                    let _ = event_tx.send(AppEvent::TransferFailed {
                                        id: failed.id,
                                        direction: TransferDirection::Receive,
                                        peer_name: failed.peer_name.clone(),
                                        filename: failed.filename.clone(),
                                        error: err,
                                    });
                                    disconnect_reason = "file write error".into();
                                    break;
                                }
                            }
                        }
                        TcpMessage::FileEnd => {
                            if let Some(recv) = active_file.take() {
                                let id = recv.id;
                                let peer_name = recv.peer_name.clone();
                                let filename = recv.filename.clone();
                                if let Err(err) = recv.finish(&event_tx) {
                                    let _ = event_tx.send(AppEvent::TransferFailed {
                                        id,
                                        direction: TransferDirection::Receive,
                                        peer_name,
                                        filename,
                                        error: err,
                                    });
                                }
                            } else if let Some((id, peer_name, peer_addr, session, _)) =
                                smart_file.take()
                            {
                                let filename = session.safe_name.clone();
                                let total = session.manifest.total_size;
                                let peer_dir = downloads_dir.join(sanitize_component(&peer_name));
                                let final_path = unique_download_path(&peer_dir, &filename);
                                match session.finalize(&final_path) {
                                    Ok(()) => {
                                        let _ = event_tx.send(AppEvent::TransferCompleted {
                                            id,
                                            direction: TransferDirection::Receive,
                                            peer_name,
                                            peer_addr,
                                            filename,
                                            saved_path: Some(
                                                final_path.to_string_lossy().into_owned(),
                                            ),
                                            total,
                                        });
                                    }
                                    Err(err) => {
                                        let _ = event_tx.send(AppEvent::TransferFailed {
                                            id,
                                            direction: TransferDirection::Receive,
                                            peer_name,
                                            filename,
                                            error: err,
                                        });
                                    }
                                }
                            }
                        }
                        TcpMessage::FileManifest { json } => {
                            is_file_stream = true;
                            let (peer_name, peer_addr) = resolve_peer_id(&peer_identity, &stream);
                            pool.remove_if_same(peer_addr, &writer);

                            let manifest: FileManifest = match serde_json::from_str(&json) {
                                Ok(m) => m,
                                Err(err) => {
                                    disconnect_reason = format!("invalid FileManifest ({err})");
                                    break;
                                }
                            };
                            let id = next_transfer_id();
                            let peer_dir = downloads_dir.join(sanitize_component(&peer_name));
                            match SmartReceiveSession::open_or_resume(&peer_dir, manifest) {
                                Ok(session) => {
                                    let missing = session.missing_indices();
                                    let done_bytes = session.completed_bytes();
                                    let total = session.manifest.total_size;
                                    let last_pct = percentage(done_bytes, total);

                                    if write_frame_locked(
                                        &writer,
                                        &TcpFrame::new(TcpMessage::FileBitmap { missing }),
                                    )
                                    .is_err()
                                    {
                                        disconnect_reason = "failed sending FileBitmap".into();
                                        break;
                                    }

                                    let _ = event_tx.send(AppEvent::TransferProgress {
                                        id,
                                        direction: TransferDirection::Receive,
                                        peer_name: peer_name.clone(),
                                        filename: session.safe_name.clone(),
                                        transferred: done_bytes,
                                        total,
                                    });
                                    smart_file = Some((id, peer_name, peer_addr, session, last_pct));
                                }
                                Err(err) => {
                                    let _ = event_tx.send(AppEvent::TransferFailed {
                                        id,
                                        direction: TransferDirection::Receive,
                                        peer_name,
                                        filename: "unknown".into(),
                                        error: err,
                                    });
                                    disconnect_reason = "smart receive init failed".into();
                                    break;
                                }
                            }
                        }
                        TcpMessage::FileChunk { index, data } => {
                            if let Some((id, peer_name, _, session, last_pct)) =
                                smart_file.as_mut()
                            {
                                let reply = match session.write_verified_chunk(index, &data) {
                                    Ok(()) => {
                                        let done = session.completed_bytes();
                                        let total = session.manifest.total_size;
                                        let pct = percentage(done, total);
                                        if pct > *last_pct || done == total {
                                            *last_pct = pct;
                                            let _ = event_tx.send(AppEvent::TransferProgress {
                                                id: *id,
                                                direction: TransferDirection::Receive,
                                                peer_name: peer_name.clone(),
                                                filename: session.safe_name.clone(),
                                                transferred: done,
                                                total,
                                            });
                                        }
                                        TcpMessage::FileAck { index }
                                    }
                                    Err(_) => TcpMessage::FileNack { index },
                                };
                                if write_frame_locked(&writer, &TcpFrame::new(reply)).is_err() {
                                    disconnect_reason = "failed sending chunk ACK".into();
                                    break;
                                }
                            }
                        }
                        TcpMessage::FileBitmap { .. }
                        | TcpMessage::FileAck { .. }
                        | TcpMessage::FileNack { .. } => {}
                        TcpMessage::Bye => {
                            disconnect_reason = "left the chat".to_string();
                            break;
                        }
                    },
                    Ok(None) => {
                        disconnect_reason = "closed connection".to_string();
                        break;
                    }
                    Err(err) => {
                        disconnect_reason = format!("connection error ({err})");
                        break;
                    }
                }
            }

            // Drop incomplete receive first so `.part` is deleted before emitting TransferFailed.
            if let Some(incomplete) = active_file.take() {
                let id = incomplete.id;
                let peer_name = incomplete.peer_name.clone();
                let filename = incomplete.filename.clone();
                drop(incomplete);
                let _ = event_tx.send(AppEvent::TransferFailed {
                    id,
                    direction: TransferDirection::Receive,
                    peer_name,
                    filename,
                    error: format!("Transfer interrupted: {disconnect_reason}"),
                });
            }

            if !is_file_stream {
                if let Some((peer_name, peer_addr)) = peer_identity {
                    let was_active = pool.remove_if_same(peer_addr, &writer);
                    if was_active && !shutdown.load(Ordering::SeqCst) {
                        let _ = event_tx.send(AppEvent::PeerDisconnected {
                            peer_name,
                            peer_addr,
                            reason: disconnect_reason,
                        });
                    }
                }
            }
        })
        .expect("failed to spawn tcp-receiver thread");
}

fn resolve_peer_id(
    peer_identity: &Option<(String, SocketAddr)>,
    reader: &PeerReader,
) -> (String, SocketAddr) {
    match peer_identity {
        Some((n, a)) => (n.clone(), *a),
        None => {
            let fallback = match reader {
                PeerReader::Tcp(s) => s
                    .peer_addr()
                    .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
                PeerReader::Tunnel { .. } => "0.0.0.0:0".parse().unwrap(),
            };
            (fallback.to_string(), fallback)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn free_tcp_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("lanchat_tcp_{label}_{nanos}"))
    }

    #[test]
    fn bidirectional_tcp_chat_and_bye() {
        let port_a = free_tcp_port();
        let port_b = free_tcp_port();
        let dl_a = temp_dir("dl_a");
        let dl_b = temp_dir("dl_b");

        let state_a = Arc::new(Mutex::new(ChatState::new()));
        let state_b = Arc::new(Mutex::new(ChatState::new()));
        let (tx_a, rx_a) = mpsc::channel();
        let (tx_b, rx_b) = mpsc::channel();

        let reg_a = Arc::new(Mutex::new(PeerRegistry::new()));
        let reg_b = Arc::new(Mutex::new(PeerRegistry::new()));

        let mgr_a = TcpChatManager::start(
            "Quan".into(),
            port_a,
            dl_a.clone(),
            NodeIdentity::generate_ephemeral(),
            Arc::new(Mutex::new(TofuStore::in_memory())),
            reg_a,
            None,
            None,
            Arc::clone(&state_a),
            tx_a,
        )
        .unwrap();
        let mgr_b = TcpChatManager::start(
            "Minh".into(),
            port_b,
            dl_b.clone(),
            NodeIdentity::generate_ephemeral(),
            Arc::new(Mutex::new(TofuStore::in_memory())),
            reg_b,
            None,
            None,
            Arc::clone(&state_b),
            tx_b,
        )
        .unwrap();

        let addr_a: SocketAddr = format!("127.0.0.1:{port_a}").parse().unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();

        state_a.lock().unwrap().switch_partner("Minh", addr_b);
        state_b.lock().unwrap().switch_partner("Quan", addr_a);

        mgr_a.send_text("Minh", addr_b, "Chào Minh".into()).unwrap();
        let ev_b = loop {
            match rx_b.recv_timeout(Duration::from_secs(2)).unwrap() {
                AppEvent::SystemNotice(_) => continue,
                other => break other,
            }
        };
        match ev_b {
            AppEvent::IncomingMessage(msg) => {
                assert_eq!(msg.sender_name, "Quan");
                assert_eq!(msg.text, "Chào Minh");
            }
            other => panic!("unexpected event on B: {other:?}"),
        }

        mgr_b.send_text("Quan", addr_a, "Sẵn sàng!".into()).unwrap();
        let ev_a = loop {
            match rx_a.recv_timeout(Duration::from_secs(2)).unwrap() {
                AppEvent::SystemNotice(_) => continue,
                other => break other,
            }
        };
        match ev_a {
            AppEvent::IncomingMessage(msg) => {
                assert_eq!(msg.sender_name, "Minh");
                assert_eq!(msg.text, "Sẵn sàng!");
            }
            other => panic!("unexpected event on A: {other:?}"),
        }

        mgr_a.close_peer(addr_b);
        let disc = rx_b.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(disc, AppEvent::PeerDisconnected { .. }));

        mgr_a.stop();
        mgr_b.stop();
        let _ = fs::remove_dir_all(dl_a);
        let _ = fs::remove_dir_all(dl_b);
    }

    #[test]
    fn transfers_multi_chunk_file_and_cleans_up_interrupted_part_file() {
        let port_a = free_tcp_port();
        let port_b = free_tcp_port();
        let root = temp_dir("file_xfer");
        let src_dir = root.join("src");
        let dl_a = root.join("dl_a");
        let dl_b = root.join("dl_b");
        fs::create_dir_all(&src_dir).unwrap();

        // Create a 150 KB file (> 2 x 64 KB chunks)
        let payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        let src_file = src_dir.join("slides.bin");
        fs::write(&src_file, &payload).unwrap();

        let state_a = Arc::new(Mutex::new(ChatState::new()));
        let state_b = Arc::new(Mutex::new(ChatState::new()));
        let (tx_a, rx_a) = mpsc::channel();
        let (tx_b, rx_b) = mpsc::channel();

        let reg_a = Arc::new(Mutex::new(PeerRegistry::new()));
        let reg_b = Arc::new(Mutex::new(PeerRegistry::new()));

        let mgr_a = TcpChatManager::start(
            "Quan".into(),
            port_a,
            dl_a,
            NodeIdentity::generate_ephemeral(),
            Arc::new(Mutex::new(TofuStore::in_memory())),
            reg_a,
            None,
            None,
            Arc::clone(&state_a),
            tx_a,
        )
        .unwrap();
        let mgr_b = TcpChatManager::start(
            "Minh".into(),
            port_b,
            dl_b.clone(),
            NodeIdentity::generate_ephemeral(),
            Arc::new(Mutex::new(TofuStore::in_memory())),
            reg_b,
            None,
            None,
            Arc::clone(&state_b),
            tx_b,
        )
        .unwrap();

        let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();
        mgr_a
            .send_file_async("Minh", addr_b, src_file.to_str().unwrap())
            .unwrap();

        let mut sent_done = false;
        for _ in 0..200 {
            if let Ok(AppEvent::TransferCompleted {
                direction: TransferDirection::Send,
                ..
            }) = rx_a.recv_timeout(Duration::from_secs(2))
            {
                sent_done = true;
                break;
            }
        }
        assert!(sent_done, "sender should emit TransferCompleted");

        let mut saved_path = None;
        for _ in 0..200 {
            if let Ok(AppEvent::TransferCompleted {
                direction: TransferDirection::Receive,
                saved_path: p,
                ..
            }) = rx_b.recv_timeout(Duration::from_secs(2))
            {
                saved_path = p;
                break;
            }
        }
        let saved = saved_path.expect("receiver should emit TransferCompleted with path");
        assert!(
            Path::new(&saved).starts_with(dl_b.join("Quan")),
            "expected file in sender-specific subfolder, got {saved}"
        );
        assert_eq!(fs::read(&saved).unwrap(), payload);

        // Now simulate an interrupted file transfer (drops mid-stream before FileEnd)
        let mut raw_stream = TcpStream::connect(addr_b).unwrap();
        TcpFrame::new(TcpMessage::FileStart {
            filename: "broken.bin".into(),
            total_size: 1000,
        })
        .write_to(&mut raw_stream)
        .unwrap();
        TcpFrame::new(TcpMessage::FileData {
            bytes: vec![42u8; 100],
        })
        .write_to(&mut raw_stream)
        .unwrap();
        drop(raw_stream);

        let mut failed = false;
        for _ in 0..50 {
            if let Ok(AppEvent::TransferFailed { filename, .. }) =
                rx_b.recv_timeout(Duration::from_secs(2))
            {
                if filename == "broken.bin" {
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed, "receiver should report TransferFailed on EOF mid-file");

        // Verify no .part files remain in downloads_dir or its subfolders
        let mut leftover_parts = Vec::new();
        for entry in fs::read_dir(&dl_b).unwrap().filter_map(Result::ok) {
            let p = entry.path();
            if p.is_dir() {
                for sub in fs::read_dir(&p).unwrap().filter_map(Result::ok) {
                    if sub.file_name().to_string_lossy().ends_with(".part") {
                        leftover_parts.push(sub.path());
                    }
                }
            } else if entry.file_name().to_string_lossy().ends_with(".part") {
                leftover_parts.push(p);
            }
        }
        assert!(leftover_parts.is_empty(), "partial file should be deleted");

        mgr_a.stop();
        mgr_b.stop();
        let _ = fs::remove_dir_all(root);
    }
}
