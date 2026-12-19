use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::mpsc;

use tokio::sync::mpsc as tokio_mpsc;

/// Messages sent from sync `PeerWriter` to the async WebSocket tunnel writer task.
pub enum TunnelOutMsg {
    Data(Vec<u8>),
    Close,
}

/// Abstract readable stream supporting both direct LAN `TcpStream` and WAN WebSocket tunnels.
pub enum PeerReader {
    Tcp(TcpStream),
    Tunnel {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    },
}

impl PeerReader {
    pub fn from_tunnel(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self::Tunnel {
            rx,
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub fn remote_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok().map(|a| a.ip()),
            Self::Tunnel { .. } => None,
        }
    }
}

impl Read for PeerReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(out),
            Self::Tunnel { rx, buf, pos } => {
                if out.is_empty() {
                    return Ok(0);
                }
                while *pos >= buf.len() {
                    match rx.recv() {
                        Ok(chunk) if chunk.is_empty() => continue,
                        Ok(chunk) => {
                            *buf = chunk;
                            *pos = 0;
                        }
                        Err(_) => return Ok(0), // Clean EOF when tunnel closes
                    }
                }
                let avail = buf.len() - *pos;
                let to_copy = avail.min(out.len());
                out[..to_copy].copy_from_slice(&buf[*pos..*pos + to_copy]);
                *pos += to_copy;
                Ok(to_copy)
            }
        }
    }
}

/// Abstract writable stream supporting both direct LAN `TcpStream` and WAN WebSocket tunnels.
pub enum PeerWriter {
    Tcp(TcpStream),
    Tunnel {
        tx: tokio_mpsc::UnboundedSender<TunnelOutMsg>,
    },
}

impl PeerWriter {
    pub fn from_tunnel(tx: tokio_mpsc::UnboundedSender<TunnelOutMsg>) -> Self {
        Self::Tunnel { tx }
    }

    pub fn shutdown_both(&self) {
        match self {
            Self::Tcp(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            Self::Tunnel { tx } => {
                let _ = tx.send(TunnelOutMsg::Close);
            }
        }
    }
}

impl Write for PeerWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Tunnel { tx } => {
                if buf.is_empty() {
                    return Ok(0);
                }
                tx.send(TunnelOutMsg::Data(buf.to_vec()))
                    .map_err(|_| io::Error::new(ErrorKind::BrokenPipe, "WAN tunnel closed"))?;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Tunnel { .. } => Ok(()),
        }
    }
}
