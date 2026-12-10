use crate::config::{PROTOCOL_MAGIC, PROTOCOL_VERSION};
use crate::protocol::ProtocolError;

/// Online status advertised over UDP presence broadcasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerStatus {
    Online = 0x00,
    Away = 0x01,
}

impl PeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Away => "away",
        }
    }

    fn from_byte(byte: u8) -> Result<Self, ProtocolError> {
        match byte {
            0x00 => Ok(Self::Online),
            0x01 => Ok(Self::Away),
            other => Err(ProtocolError::UnknownStatus(other)),
        }
    }
}

/// Binary UDP presence datagram.
///
/// Wire layout (Big-Endian):
/// `[Magic: 2B ("LC")][Version: 1B][Status: 1B][TcpPort: 2B u16][NameLen: 1B][Name: UTF-8]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresencePacket {
    pub name: String,
    pub tcp_port: u16,
    pub status: PeerStatus,
}

impl PresencePacket {
    const MIN_LEN: usize = 7;

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let name_bytes = self.name.as_bytes();
        if self.name.trim().is_empty() || name_bytes.len() > u8::MAX as usize {
            return Err(ProtocolError::InvalidPayload(
                "Peer name must be 1..=255 UTF-8 bytes".into(),
            ));
        }

        let mut buf = Vec::with_capacity(Self::MIN_LEN + name_bytes.len());
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.push(self.status as u8);
        buf.extend_from_slice(&self.tcp_port.to_be_bytes());
        buf.push(name_bytes.len() as u8);
        buf.extend_from_slice(name_bytes);
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < Self::MIN_LEN {
            return Err(ProtocolError::InvalidPayload(
                "UDP presence packet too short".into(),
            ));
        }

        let magic = [bytes[0], bytes[1]];
        if magic != PROTOCOL_MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }
        if bytes[2] != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(bytes[2]));
        }

        let status = PeerStatus::from_byte(bytes[3])?;
        let tcp_port = u16::from_be_bytes([bytes[4], bytes[5]]);
        let name_len = bytes[6] as usize;

        if name_len == 0 || bytes.len() != Self::MIN_LEN + name_len {
            return Err(ProtocolError::InvalidPayload(
                "UDP presence name length mismatch".into(),
            ));
        }

        let name = String::from_utf8(bytes[Self::MIN_LEN..].to_vec())?;
        Ok(Self {
            name,
            tcp_port,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_presence_packet() {
        let pkt = PresencePacket {
            name: "Minh".into(),
            tcp_port: 5002,
            status: PeerStatus::Away,
        };

        let raw = pkt.encode().expect("encode should succeed");
        let decoded = PresencePacket::decode(&raw).expect("decode should succeed");
        assert_eq!(decoded, pkt);
        assert_eq!(decoded.status.as_str(), "away");
        assert_eq!(PeerStatus::Online.as_str(), "online");
    }

    #[test]
    fn rejects_corrupted_udp_packets() {
        assert!(PresencePacket::decode(b"LC\x01").is_err());

        let mut valid = PresencePacket {
            name: "Lan".into(),
            tcp_port: 5000,
            status: PeerStatus::Online,
        }
        .encode()
        .unwrap();

        valid[0] = b'X';
        assert!(matches!(
            PresencePacket::decode(&valid),
            Err(ProtocolError::InvalidMagic([b'X', b'C']))
        ));
    }
}
