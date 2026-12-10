use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// Stateful AEAD session cipher (`ChaCha20-Poly1305`) with directional monotonic nonces.
pub struct SessionCipher {
    send: SendCipher,
    recv: RecvCipher,
}

pub struct SendCipher {
    cipher: ChaCha20Poly1305,
    prefix: [u8; 4],
    seq: u64,
}

pub struct RecvCipher {
    cipher: ChaCha20Poly1305,
    prefix: [u8; 4],
    next_expected_seq: u64,
}

impl SessionCipher {
    pub fn new(session_key: [u8; 32], is_initiator: bool) -> Self {
        let (send_prefix, recv_prefix) = if is_initiator {
            (*b"INIT", *b"RESP")
        } else {
            (*b"RESP", *b"INIT")
        };

        Self {
            send: SendCipher {
                cipher: ChaCha20Poly1305::new(Key::from_slice(&session_key)),
                prefix: send_prefix,
                seq: 0,
            },
            recv: RecvCipher {
                cipher: ChaCha20Poly1305::new(Key::from_slice(&session_key)),
                prefix: recv_prefix,
                next_expected_seq: 0,
            },
        }
    }

    /// Splits into independent send and receive halves so reader/writer threads never contend.
    pub fn into_split(self) -> (SendCipher, RecvCipher) {
        (self.send, self.recv)
    }

    #[allow(dead_code)]
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.send.encrypt(plaintext)
    }

    #[allow(dead_code)]
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, String> {
        self.recv.decrypt(packet)
    }
}

impl SendCipher {
    /// Encrypts `plaintext` into `[seq: 8B BE][ciphertext + 16B Poly1305 tag]`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| "Session nonce exhausted".to_string())?;

        let nonce_bytes = build_nonce(self.prefix, seq);
        let ciphertext = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| "AEAD encryption failed".to_string())?;

        let mut out = Vec::with_capacity(8 + ciphertext.len());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

impl RecvCipher {
    /// Decrypts and authenticates `[seq: 8B BE][ciphertext + tag]`, rejecting replayed sequences.
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, String> {
        if packet.len() < 8 + 16 {
            return Err("Encrypted frame too short".into());
        }
        let seq = u64::from_be_bytes(packet[0..8].try_into().unwrap());
        if seq < self.next_expected_seq {
            return Err("Replay attack detected (stale nonce sequence)".into());
        }

        let nonce_bytes = build_nonce(self.prefix, seq);
        let plaintext = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), &packet[8..])
            .map_err(|_| "AEAD authentication/decryption failed".to_string())?;

        self.next_expected_seq = seq + 1;
        Ok(plaintext)
    }
}

fn build_nonce(prefix: [u8; 4], seq: u64) -> [u8; 12] {
    let s = seq.to_be_bytes();
    [
        prefix[0], prefix[1], prefix[2], prefix[3], s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_decrypts_and_blocks_replay_or_tampering() {
        let key = [42u8; 32];
        let mut alice = SessionCipher::new(key, true);
        let mut bob = SessionCipher::new(key, false);

        let sealed = alice.encrypt(b"Secret LAN message").unwrap();
        let plain = bob.decrypt(&sealed).unwrap();
        assert_eq!(plain, b"Secret LAN message");

        // Replay must fail
        assert!(bob.decrypt(&sealed).is_err());

        // Tampered ciphertext must fail Poly1305 tag check
        let mut tampered = alice.encrypt(b"Another").unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(bob.decrypt(&tampered).is_err());
    }
}
