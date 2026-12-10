use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::crypto::cipher::SessionCipher;
use crate::crypto::identity::{verify_signature, NodeIdentity, TofuStatus, TofuStore};

const SIG_DOMAIN: &[u8] = b"LC-E2EE-v1";
const HKDF_INFO: &[u8] = b"lan-chat-session-chacha20poly1305";
pub const KEY_EXCHANGE_LEN: usize = 32 + 32 + 64;

/// Signed X25519 ephemeral key exchange payload (128 bytes).
#[derive(Debug, Clone)]
pub struct KeyExchangePayload {
    pub identity_pub: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl KeyExchangePayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEY_EXCHANGE_LEN);
        out.extend_from_slice(&self.identity_pub);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != KEY_EXCHANGE_LEN {
            return Err(format!(
                "Invalid KeyExchange length: expected {KEY_EXCHANGE_LEN}, got {}",
                bytes.len()
            ));
        }
        Ok(Self {
            identity_pub: bytes[0..32].try_into().unwrap(),
            ephemeral_pub: bytes[32..64].try_into().unwrap(),
            signature: bytes[64..128].try_into().unwrap(),
        })
    }
}

/// Builds our signed ephemeral key exchange message and holds the matching secret.
pub fn begin_key_exchange(identity: &NodeIdentity) -> (EphemeralSecret, KeyExchangePayload) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&secret).to_bytes();

    let mut signed_msg = Vec::with_capacity(SIG_DOMAIN.len() + 32);
    signed_msg.extend_from_slice(SIG_DOMAIN);
    signed_msg.extend_from_slice(&eph_pub);
    let signature = identity.sign(&signed_msg);

    let payload = KeyExchangePayload {
        identity_pub: identity.verifying_key_bytes(),
        ephemeral_pub: eph_pub,
        signature,
    };
    (secret, payload)
}

/// Verifies the remote `KeyExchangePayload`, checks TOFU identity, and derives `SessionCipher`.
pub fn finish_key_exchange(
    secret: EphemeralSecret,
    remote: &KeyExchangePayload,
    peer_tofu_key: &str,
    tofu: &mut TofuStore,
    is_initiator: bool,
) -> Result<(SessionCipher, TofuStatus), String> {
    let mut signed_msg = Vec::with_capacity(SIG_DOMAIN.len() + 32);
    signed_msg.extend_from_slice(SIG_DOMAIN);
    signed_msg.extend_from_slice(&remote.ephemeral_pub);

    if !verify_signature(&remote.identity_pub, &signed_msg, &remote.signature) {
        return Err("Invalid Ed25519 signature in KeyExchange".into());
    }

    let tofu_status = tofu.verify_or_trust(peer_tofu_key, &remote.identity_pub);
    if let TofuStatus::Mismatch {
        expected_fp,
        actual_fp,
    } = &tofu_status
    {
        return Err(format!(
            "Identity key mismatch for {peer_tofu_key}! Expected {expected_fp}, got {actual_fp}"
        ));
    }

    let shared = secret.diffie_hellman(&PublicKey::from(remote.ephemeral_pub));
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut session_key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut session_key)
        .map_err(|_| "HKDF key derivation failed".to_string())?;

    Ok((SessionCipher::new(session_key, is_initiator), tofu_status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_x25519_hkdf_handshake_establishes_matching_ciphers() {
        let id_a = NodeIdentity::generate_ephemeral();
        let id_b = NodeIdentity::generate_ephemeral();
        let mut tofu_a = TofuStore::in_memory();
        let mut tofu_b = TofuStore::in_memory();

        let (sec_a, msg_a) = begin_key_exchange(&id_a);
        let (sec_b, msg_b) = begin_key_exchange(&id_b);

        let dec_b = KeyExchangePayload::from_bytes(&msg_a.to_bytes()).unwrap();
        let dec_a = KeyExchangePayload::from_bytes(&msg_b.to_bytes()).unwrap();

        let (mut cipher_a, _) =
            finish_key_exchange(sec_a, &dec_a, "Minh@5001", &mut tofu_a, true).unwrap();
        let (mut cipher_b, _) =
            finish_key_exchange(sec_b, &dec_b, "Quan@5000", &mut tofu_b, false).unwrap();

        let ct = cipher_a.encrypt(b"Hello E2EE!").unwrap();
        assert_eq!(cipher_b.decrypt(&ct).unwrap(), b"Hello E2EE!");
    }
}
