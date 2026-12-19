pub mod frame;
pub mod relay;
pub mod udp;

use std::fmt;

/// Errors produced when encoding or decoding binary protocol messages.
#[derive(Debug)]
pub enum ProtocolError {
    Io(std::io::Error),
    InvalidMagic([u8; 2]),
    UnsupportedVersion(u8),
    UnknownMsgType(u8),
    UnknownStatus(u8),
    PayloadTooLarge(usize),
    InvalidPayload(String),
    InvalidUtf8(std::string::FromUtf8Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported protocol version: {v}"),
            Self::UnknownMsgType(t) => write!(f, "Unknown TCP message type: 0x{t:02X}"),
            Self::UnknownStatus(s) => write!(f, "Unknown peer status byte: 0x{s:02X}"),
            Self::PayloadTooLarge(n) => write!(f, "Payload too large: {n} bytes"),
            Self::InvalidPayload(msg) => write!(f, "Invalid payload: {msg}"),
            Self::InvalidUtf8(err) => write!(f, "Invalid UTF-8 text: {err}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<std::io::Error> for ProtocolError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<std::string::FromUtf8Error> for ProtocolError {
    fn from(err: std::string::FromUtf8Error) -> Self {
        Self::InvalidUtf8(err)
    }
}
