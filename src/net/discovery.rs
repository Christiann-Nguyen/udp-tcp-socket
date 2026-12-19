use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use crate::config::{AppConfig, BROADCAST_INTERVAL_SECS, PEER_TIMEOUT_SECS};
use crate::protocol::udp::{PeerStatus, PresencePacket};
use crate::state::{AppEvent, DiscoveryEvent, PeerRegistry};

/// Shared handle allowing the main thread to update status or shut down discovery cleanly.
pub struct DiscoveryHandle {
    status: Arc<(Mutex<PeerStatus>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl DiscoveryHandle {
    /// Updates our advertised status and wakes the broadcaster to send immediately.
    pub fn set_status(&self, new_status: PeerStatus) {
        let (lock, cvar) = &*self.status;
        if let Ok(mut guard) = lock.lock() {
            *guard = new_status;
            cvar.notify_all();
        }
    }

    /// Signals background discovery threads to exit and waits for them to join.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let (_, cvar) = &*self.status;
        cvar.notify_all();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Starts the UDP Broadcaster (every 3s) and UDP Listener (timeout 10s) threads.
pub fn start_discovery(
    config: &AppConfig,
    registry: Arc<Mutex<PeerRegistry>>,
    event_tx: mpsc::Sender<AppEvent>,
) -> std::io::Result<DiscoveryHandle> {
    let listener_socket = bind_reusable_udp(config.udp_port)?;
    let local_ip = detect_local_ip();
    let bind_ip = if config.local_only { None } else { local_ip };
    let broadcaster_socket = create_broadcast_udp(bind_ip)?;

    let status = Arc::new((Mutex::new(PeerStatus::Online), Condvar::new()));
    let shutdown = Arc::new(AtomicBool::new(false));

    let broadcast_target = broadcast_addr(config.udp_port, config.local_only, config.broadcast_ip);

    let b_handle = spawn_broadcaster(
        broadcaster_socket,
        config.name.clone(),
        config.tcp_port,
        config.udp_port,
        broadcast_target,
        Arc::clone(&status),
        Arc::clone(&shutdown),
        event_tx.clone(),
    );

    let l_handle = spawn_listener(
        listener_socket,
        config.tcp_port,
        local_ip,
        registry,
        event_tx,
        Arc::clone(&shutdown),
    );

    Ok(DiscoveryHandle {
        status,
        shutdown,
        threads: vec![b_handle, l_handle],
    })
}

/// Creates a UDP socket with `SO_REUSEADDR` (and `SO_REUSEPORT` on Unix) bound to `0.0.0.0:<port>`.
fn bind_reusable_udp(port: u16) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;

    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    socket.bind(&addr.into())?;

    let std_socket: UdpSocket = socket.into();
    std_socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    Ok(std_socket)
}

fn create_broadcast_udp(bind_ip: Option<IpAddr>) -> std::io::Result<UdpSocket> {
    let socket = match bind_ip {
        Some(IpAddr::V4(ip)) => UdpSocket::bind(SocketAddrV4::new(ip, 0))
            .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?,
        _ => UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?,
    };
    socket.set_broadcast(true)?;
    Ok(socket)
}

fn broadcast_addr(udp_port: u16, local_only: bool, override_ip: Option<Ipv4Addr>) -> SocketAddr {
    if let Some(ip) = override_ip {
        return SocketAddr::V4(SocketAddrV4::new(ip, udp_port));
    }
    #[cfg(unix)]
    let ip = if local_only {
        Ipv4Addr::new(127, 255, 255, 255)
    } else {
        Ipv4Addr::BROADCAST
    };
    #[cfg(not(unix))]
    let ip = {
        let _ = local_only;
        Ipv4Addr::BROADCAST
    };
    SocketAddr::V4(SocketAddrV4::new(ip, udp_port))
}

/// Best-effort detection of our primary outbound IPv4 address (no packets are sent).
fn detect_local_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip())
}

fn is_self_packet(
    sender_ip: IpAddr,
    packet_tcp_port: u16,
    my_tcp_port: u16,
    local_ip: Option<IpAddr>,
) -> bool {
    if packet_tcp_port != my_tcp_port {
        return false;
    }
    sender_ip.is_loopback() || local_ip == Some(sender_ip)
}

#[allow(clippy::too_many_arguments)]
fn spawn_broadcaster(
    socket: UdpSocket,
    name: String,
    tcp_port: u16,
    udp_port: u16,
    target: SocketAddr,
    status: Arc<(Mutex<PeerStatus>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    event_tx: mpsc::Sender<AppEvent>,
) -> JoinHandle<()> {
    let fallback_socket = create_broadcast_udp(None).ok();

    thread::Builder::new()
        .name("udp-broadcaster".into())
        .spawn(move || {
            let interval = Duration::from_secs(BROADCAST_INTERVAL_SECS);
            let (lock, cvar) = &*status;
            let mut reported_error = false;

            while !shutdown.load(Ordering::SeqCst) {
                let current_status = *lock.lock().unwrap();
                let packet = PresencePacket {
                    name: name.clone(),
                    tcp_port,
                    status: current_status,
                };

                if let Ok(bytes) = packet.encode() {
                    let res = socket.send_to(&bytes, target).or_else(|_| {
                        if let Some(fb) = &fallback_socket {
                            fb.send_to(&bytes, target).or_else(|_| {
                                let local_fb =
                                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp_port));
                                fb.send_to(&bytes, local_fb)
                            })
                        } else {
                            Err(std::io::Error::other("no broadcast socket"))
                        }
                    });

                    match res {
                        Ok(_) => reported_error = false,
                        Err(err) if !reported_error => {
                            reported_error = true;
                            let _ = event_tx.send(AppEvent::SystemNotice(format!(
                                "[!] UDP broadcast ({target}) failed: {err}. Try --broadcast <subnet_ip>"
                            )));
                        }
                        Err(_) => {}
                    }
                }

                // Wait up to 3s, waking early if status changes or shutdown is requested.
                let guard = lock.lock().unwrap();
                let _ = cvar.wait_timeout_while(guard, interval, |s| {
                    !shutdown.load(Ordering::SeqCst) && *s == current_status
                });
            }
        })
        .expect("failed to spawn udp-broadcaster thread")
}

fn spawn_listener(
    socket: UdpSocket,
    my_tcp_port: u16,
    local_ip: Option<IpAddr>,
    registry: Arc<Mutex<PeerRegistry>>,
    event_tx: mpsc::Sender<AppEvent>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("udp-listener".into())
        .spawn(move || {
            let mut buf = [0u8; 1024];
            let timeout = Duration::from_secs(PEER_TIMEOUT_SECS);

            while !shutdown.load(Ordering::SeqCst) {
                match socket.recv_from(&mut buf) {
                    Ok((len, src_addr)) => {
                        if let Ok(pkt) = PresencePacket::decode(&buf[..len]) {
                            if !is_self_packet(src_addr.ip(), pkt.tcp_port, my_tcp_port, local_ip) {
                                let peer_tcp_addr = SocketAddr::new(src_addr.ip(), pkt.tcp_port);
                                let event = registry
                                    .lock()
                                    .unwrap()
                                    .upsert(pkt.name, peer_tcp_addr, pkt.status, Instant::now());
                                if let Some(ev) = event {
                                    let _ = event_tx.send(AppEvent::Discovery(ev));
                                }
                            }
                        }
                    }
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => break,
                }

                let expired = registry
                    .lock()
                    .unwrap()
                    .remove_expired(timeout, Instant::now());
                for peer in expired {
                    let _ = event_tx.send(AppEvent::Discovery(DiscoveryEvent::PeerOffline(peer)));
                }
            }
        })
        .expect("failed to spawn udp-listener thread")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_reusable_udp_sockets_can_bind_same_port_and_receive() {
        let s1 = bind_reusable_udp(0).unwrap();
        let port = s1.local_addr().unwrap().port();
        let s2 = bind_reusable_udp(port).unwrap();
        s1.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        s2.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

        let sender = create_broadcast_udp(None).unwrap();
        let pkt = PresencePacket {
            name: "Probe".into(),
            tcp_port: 5555,
            status: PeerStatus::Online,
        }
        .encode()
        .unwrap();

        sender.send_to(&pkt, broadcast_addr(port, false, None)).unwrap();

        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let r1 = s1.recv_from(&mut b1).expect("socket 1 should receive broadcast");
        let r2 = s2.recv_from(&mut b2).expect("socket 2 should receive broadcast");

        assert_eq!(PresencePacket::decode(&b1[..r1.0]).unwrap().name, "Probe");
        assert_eq!(PresencePacket::decode(&b2[..r2.0]).unwrap().name, "Probe");
    }
}
