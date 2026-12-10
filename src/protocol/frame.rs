use std::io::{ErrorKind, Read, Write};

use crate::config::{FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD, PROTOCOL_MAGIC, PROTOCOL_VERSION};
use crate::crypto::cipher::{RecvCipher, SendCipher};
use crate::protocol::ProtocolError;

/// Frame flag bits (Phase 1 uses `0x00`; Phase 2 sets `FLAG_ENCRYPTED`).
pub const FLAG_NONE: u8 = 0x00;
pub const FLAG_ENCRYPTED: u8 = 0x01;
#[allow(dead_code)]
pub const FLAG_COMPRESSED: u8 = 0x02;

/// Binary TCP message type identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 0x01,
    TextMsg = 0x02,
    FileStart = 0x03,
    FileData = 0x04,
    FileEnd = 0x05,
    Bye = 0x06,
    KeyExchange = 0x07,
    Encrypted = 0x08,
    FileManifest = 0x09,
    FileBitmap = 0x0A,
    FileChunk = 0x0B,
    FileAck = 0x0C,
    FileNack = 0x0D,
}

impl MsgType {
    fn from_byte(byte: u8) -> Result<Self, ProtocolError> {
        match byte {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::TextMsg),
            0x03 => Ok(Self::FileStart),
            0x04 => Ok(Self::FileData),
            0x05 => Ok(Self::FileEnd),
            0x06 => Ok(Self::Bye),
            0x07 => Ok(Self::KeyExchange),
            0x08 => Ok(Self::Encrypted),
            0x09 => Ok(Self::FileManifest),
            0x0A => Ok(Self::FileBitmap),
            0x0B => Ok(Self::FileChunk),
            0x0C => Ok(Self::FileAck),
            0x0D => Ok(Self::FileNack),
            other => Err(ProtocolError::UnknownMsgType(other)),
        }
    }
}

/// Fixed 9-byte binary header preceding every TCP payload.
///
/// Wire layout (Big-Endian):
/// `[Magic: 2B ("LC")][Version: 1B][Flags: 1B][MsgType: 1B][PayloadLen: 4B u32]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub flags: u8,
    pub msg_type: MsgType,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn to_bytes(self) -> [u8; FRAME_HEADER_SIZE] {
        let len_bytes = self.payload_len.to_be_bytes();
        [
            PROTOCOL_MAGIC[0],
            PROTOCOL_MAGIC[1],
            self.version,
            self.flags,
            self.msg_type as u8,
            len_bytes[0],
            len_bytes[1],
            len_bytes[2],
            len_bytes[3],
        ]
    }

    pub fn from_bytes(buf: [u8; FRAME_HEADER_SIZE]) -> Result<Self, ProtocolError> {
        let magic = [buf[0], buf[1]];
        if magic != PROTOCOL_MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }
        let version = buf[2];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let flags = buf[3];
        let msg_type = MsgType::from_byte(buf[4])?;
        let payload_len = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);

        if payload_len as usize > MAX_FRAME_PAYLOAD {
            return Err(ProtocolError::PayloadTooLarge(payload_len as usize));
        }

        Ok(Self {
            version,
            flags,
            msg_type,
            payload_len,
        })
    }
}

/// Typed application-layer messages carried inside a binary TCP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpMessage {
    /// Sent right after connecting so the receiver knows the peer's display name and listening port.
    Hello { name: String, tcp_port: u16 },
    /// UTF-8 chat message.
    TextMsg { text: String },
    /// Announces an incoming file transfer before streaming `FileData` chunks.
    FileStart { filename: String, total_size: u64 },
    /// Raw chunk of a file being transferred.
    FileData { bytes: Vec<u8> },
    /// Marks clean completion of the file transfer.
    FileEnd,
    /// Graceful session termination.
    Bye,
    /// Signed X25519 ephemeral key exchange payload for E2EE session setup.
    KeyExchange { payload: Vec<u8> },
    /// Phase 2 chunked file manifest (JSON-encoded `FileManifest`).
    FileManifest { json: String },
    /// Phase 2 receiver resume bitmap of missing chunk indices.
    FileBitmap { missing: Vec<u32> },
    /// Phase 2 indexed file chunk.
    FileChunk { index: u32, data: Vec<u8> },
    /// Phase 2 chunk integrity acknowledgement.
    FileAck { index: u32 },
    /// Phase 2 chunk integrity failure / retransmit request.
    FileNack { index: u32 },
}

/// Complete binary TCP frame containing flags and decoded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFrame {
    pub flags: u8,
    pub message: TcpMessage,
}

impl TcpFrame {
    pub fn new(message: TcpMessage) -> Self {
        Self {
            flags: FLAG_NONE,
            message,
        }
    }

    /// Serializes and writes the frame (9-byte header + payload) to a stream.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), ProtocolError> {
        let (msg_type, payload) = encode_payload(&self.message)?;
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(ProtocolError::PayloadTooLarge(payload.len()));
        }

        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            flags: self.flags,
            msg_type,
            payload_len: payload.len() as u32,
        };

        writer.write_all(&header.to_bytes())?;
        if !payload.is_empty() {
            writer.write_all(&payload)?;
        }
        writer.flush()?;
        Ok(())
    }

    /// Encrypts `[InnerMsgType(1B) || InnerPayload]` with `ChaCha20-Poly1305` and writes an outer `Encrypted` frame.
    pub fn write_encrypted<W: Write>(
        &self,
        writer: &mut W,
        cipher: &mut SendCipher,
    ) -> Result<(), ProtocolError> {
        let (inner_type, inner_payload) = encode_payload(&self.message)?;
        let mut plaintext = Vec::with_capacity(1 + inner_payload.len());
        plaintext.push(inner_type as u8);
        plaintext.extend_from_slice(&inner_payload);

        let sealed = cipher
            .encrypt(&plaintext)
            .map_err(ProtocolError::InvalidPayload)?;
        if sealed.len() > MAX_FRAME_PAYLOAD {
            return Err(ProtocolError::PayloadTooLarge(sealed.len()));
        }

        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            flags: self.flags | FLAG_ENCRYPTED,
            msg_type: MsgType::Encrypted,
            payload_len: sealed.len() as u32,
        };
        writer.write_all(&header.to_bytes())?;
        writer.write_all(&sealed)?;
        writer.flush()?;
        Ok(())
    }

    /// Reads one complete frame from a stream (plaintext only).
    #[allow(dead_code)]
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Option<Self>, ProtocolError> {
        Self::read_decrypted(reader, None)
    }

    /// Reads one frame, decrypting it if `FLAG_ENCRYPTED` is set and a `RecvCipher` is provided.
    pub fn read_decrypted<R: Read>(
        reader: &mut R,
        cipher: Option<&mut RecvCipher>,
    ) -> Result<Option<Self>, ProtocolError> {
        let mut header_buf = [0u8; FRAME_HEADER_SIZE];
        if !read_header_or_eof(reader, &mut header_buf)? {
            return Ok(None);
        }

        let header = FrameHeader::from_bytes(header_buf)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            reader.read_exact(&mut payload)?;
        }

        if (header.flags & FLAG_ENCRYPTED) != 0 && header.msg_type == MsgType::Encrypted {
            let cipher = cipher.ok_or_else(|| {
                ProtocolError::InvalidPayload("Received encrypted frame without active cipher".into())
            })?;
            let plaintext = cipher
                .decrypt(&payload)
                .map_err(ProtocolError::InvalidPayload)?;
            if plaintext.is_empty() {
                return Err(ProtocolError::InvalidPayload("Empty decrypted frame".into()));
            }
            let inner_type = MsgType::from_byte(plaintext[0])?;
            let message = decode_payload(inner_type, plaintext[1..].to_vec())?;
            return Ok(Some(Self {
                flags: header.flags,
                message,
            }));
        }

        let message = decode_payload(header.msg_type, payload)?;
        Ok(Some(Self {
            flags: header.flags,
            message,
        }))
    }
}

/// Reads the fixed-size header, distinguishing clean EOF before byte 0 from truncated reads.
fn read_header_or_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8; FRAME_HEADER_SIZE],
) -> Result<bool, std::io::Error> {
    let mut read_so_far = 0;
    while read_so_far < FRAME_HEADER_SIZE {
        match reader.read(&mut buf[read_so_far..]) {
            Ok(0) if read_so_far == 0 => return Ok(false),
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "Connection closed mid-frame header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(true)
}

fn encode_payload(msg: &TcpMessage) -> Result<(MsgType, Vec<u8>), ProtocolError> {
    match msg {
        TcpMessage::Hello { name, tcp_port } => {
            if name.trim().is_empty() {
                return Err(ProtocolError::InvalidPayload("Empty peer name".into()));
            }
            let name_bytes = name.as_bytes();
            let mut buf = Vec::with_capacity(2 + name_bytes.len());
            buf.extend_from_slice(&tcp_port.to_be_bytes());
            buf.extend_from_slice(name_bytes);
            Ok((MsgType::Hello, buf))
        }
        TcpMessage::TextMsg { text } => Ok((MsgType::TextMsg, text.as_bytes().to_vec())),
        TcpMessage::FileStart {
            filename,
            total_size,
        } => {
            let name_bytes = filename.as_bytes();
            if name_bytes.is_empty() || name_bytes.len() > u16::MAX as usize {
                return Err(ProtocolError::InvalidPayload("Invalid filename length".into()));
            }
            let mut buf = Vec::with_capacity(8 + 2 + name_bytes.len());
            buf.extend_from_slice(&total_size.to_be_bytes());
            buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            buf.extend_from_slice(name_bytes);
            Ok((MsgType::FileStart, buf))
        }
        TcpMessage::FileData { bytes } => Ok((MsgType::FileData, bytes.clone())),
        TcpMessage::FileEnd => Ok((MsgType::FileEnd, Vec::new())),
        TcpMessage::Bye => Ok((MsgType::Bye, Vec::new())),
        TcpMessage::KeyExchange { payload } => Ok((MsgType::KeyExchange, payload.clone())),
        TcpMessage::FileManifest { json } => Ok((MsgType::FileManifest, json.as_bytes().to_vec())),
        TcpMessage::FileBitmap { missing } => {
            let mut buf = Vec::with_capacity(4 + missing.len() * 4);
            buf.extend_from_slice(&(missing.len() as u32).to_be_bytes());
            for idx in missing {
                buf.extend_from_slice(&idx.to_be_bytes());
            }
            Ok((MsgType::FileBitmap, buf))
        }
        TcpMessage::FileChunk { index, data } => {
            let mut buf = Vec::with_capacity(4 + data.len());
            buf.extend_from_slice(&index.to_be_bytes());
            buf.extend_from_slice(data);
            Ok((MsgType::FileChunk, buf))
        }
        TcpMessage::FileAck { index } => Ok((MsgType::FileAck, index.to_be_bytes().to_vec())),
        TcpMessage::FileNack { index } => Ok((MsgType::FileNack, index.to_be_bytes().to_vec())),
    }
}

fn decode_payload(msg_type: MsgType, payload: Vec<u8>) -> Result<TcpMessage, ProtocolError> {
    match msg_type {
        MsgType::Hello => {
            if payload.len() < 3 {
                return Err(ProtocolError::InvalidPayload(
                    "Hello payload too short".into(),
                ));
            }
            let tcp_port = u16::from_be_bytes([payload[0], payload[1]]);
            let name = String::from_utf8(payload[2..].to_vec())?;
            Ok(TcpMessage::Hello { name, tcp_port })
        }
        MsgType::TextMsg => {
            let text = String::from_utf8(payload)?;
            Ok(TcpMessage::TextMsg { text })
        }
        MsgType::FileStart => {
            if payload.len() < 11 {
                return Err(ProtocolError::InvalidPayload(
                    "FileStart payload too short".into(),
                ));
            }
            let total_size = u64::from_be_bytes(payload[0..8].try_into().unwrap());
            let name_len = u16::from_be_bytes([payload[8], payload[9]]) as usize;
            if payload.len() != 10 + name_len {
                return Err(ProtocolError::InvalidPayload(
                    "FileStart filename length mismatch".into(),
                ));
            }
            let filename = String::from_utf8(payload[10..].to_vec())?;
            Ok(TcpMessage::FileStart {
                filename,
                total_size,
            })
        }
        MsgType::FileData => Ok(TcpMessage::FileData { bytes: payload }),
        MsgType::FileEnd => ensure_empty(payload, TcpMessage::FileEnd),
        MsgType::Bye => ensure_empty(payload, TcpMessage::Bye),
        MsgType::KeyExchange => Ok(TcpMessage::KeyExchange { payload }),
        MsgType::Encrypted => Err(ProtocolError::InvalidPayload(
            "Unexpected unflagged Encrypted frame".into(),
        )),
        MsgType::FileManifest => Ok(TcpMessage::FileManifest {
            json: String::from_utf8(payload)?,
        }),
        MsgType::FileBitmap => {
            if payload.len() < 4 || (payload.len() - 4) % 4 != 0 {
                return Err(ProtocolError::InvalidPayload("Invalid FileBitmap length".into()));
            }
            let count = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
            if payload.len() != 4 + count * 4 {
                return Err(ProtocolError::InvalidPayload("FileBitmap count mismatch".into()));
            }
            let mut missing = Vec::with_capacity(count);
            for chunk in payload[4..].chunks_exact(4) {
                missing.push(u32::from_be_bytes(chunk.try_into().unwrap()));
            }
            Ok(TcpMessage::FileBitmap { missing })
        }
        MsgType::FileChunk => {
            if payload.len() < 4 {
                return Err(ProtocolError::InvalidPayload("FileChunk too short".into()));
            }
            let index = u32::from_be_bytes(payload[0..4].try_into().unwrap());
            Ok(TcpMessage::FileChunk {
                index,
                data: payload[4..].to_vec(),
            })
        }
        MsgType::FileAck => {
            if payload.len() != 4 {
                return Err(ProtocolError::InvalidPayload("FileAck must be 4 bytes".into()));
            }
            Ok(TcpMessage::FileAck {
                index: u32::from_be_bytes(payload.try_into().unwrap()),
            })
        }
        MsgType::FileNack => {
            if payload.len() != 4 {
                return Err(ProtocolError::InvalidPayload("FileNack must be 4 bytes".into()));
            }
            Ok(TcpMessage::FileNack {
                index: u32::from_be_bytes(payload.try_into().unwrap()),
            })
        }
    }
}

fn ensure_empty(payload: Vec<u8>, message: TcpMessage) -> Result<TcpMessage, ProtocolError> {
    if !payload.is_empty() {
        return Err(ProtocolError::InvalidPayload(
            "Expected empty payload".into(),
        ));
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cipher::SessionCipher;
    use std::io::Cursor;

    #[test]
    fn roundtrip_all_frame_types() {
        let messages = vec![
            TcpMessage::Hello {
                name: "Quan".into(),
                tcp_port: 5000,
            },
            TcpMessage::TextMsg {
                text: "Xin chào TCP binary framing!".into(),
            },
            TcpMessage::FileStart {
                filename: "slides.pdf".into(),
                total_size: 2_400_000,
            },
            TcpMessage::FileData {
                bytes: vec![1, 2, 3, 4, 255],
            },
            TcpMessage::FileEnd,
            TcpMessage::Bye,
        ];

        let mut wire = Vec::new();
        for msg in &messages {
            TcpFrame::new(msg.clone())
                .write_to(&mut wire)
                .expect("write should succeed");
        }

        let mut cursor = Cursor::new(wire);
        for expected in &messages {
            let decoded = TcpFrame::read_from(&mut cursor)
                .expect("read should succeed")
                .expect("expected a frame");
            assert_eq!(decoded.flags, FLAG_NONE);
            assert_eq!(&decoded.message, expected);
        }

        assert_eq!(
            TcpFrame::read_from(&mut cursor).expect("clean EOF should return Ok(None)"),
            None
        );
    }

    #[test]
    fn handles_partial_reads_one_byte_at_a_time() {
        struct OneByteReader {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for OneByteReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }

        let frame = TcpFrame::new(TcpMessage::TextMsg {
            text: "Chunked arrival over TCP".into(),
        });
        let mut wire = Vec::new();
        frame.write_to(&mut wire).unwrap();

        let mut reader = OneByteReader { data: wire, pos: 0 };
        let decoded = TcpFrame::read_from(&mut reader).unwrap().unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn detects_truncated_header_and_invalid_magic() {
        let mut truncated = Cursor::new(vec![b'L', b'C', 1, 0]);
        assert!(TcpFrame::read_from(&mut truncated).is_err());

        let mut bad_magic = Cursor::new(vec![b'X', b'X', 1, 0, 0x06, 0, 0, 0, 0]);
        assert!(matches!(
            TcpFrame::read_from(&mut bad_magic),
            Err(ProtocolError::InvalidMagic([b'X', b'X']))
        ));
    }

    #[test]
    fn roundtrip_encrypted_frame() {
        let key = [7u8; 32];
        let (mut sender_cipher, mut recv_cipher) = SessionCipher::new(key, true).into_split();
        let (_, mut recv_peer) = SessionCipher::new(key, false).into_split();
        let _ = &mut recv_cipher;

        let frame = TcpFrame::new(TcpMessage::TextMsg {
            text: "Encrypted secret".into(),
        });
        let mut wire = Vec::new();
        frame.write_encrypted(&mut wire, &mut sender_cipher).unwrap();

        let mut cursor = Cursor::new(wire);
        let decoded = TcpFrame::read_decrypted(&mut cursor, Some(&mut recv_peer))
            .unwrap()
            .unwrap();
        assert_eq!(decoded.flags, FLAG_ENCRYPTED);
        assert_eq!(decoded.message, frame.message);
    }
}
