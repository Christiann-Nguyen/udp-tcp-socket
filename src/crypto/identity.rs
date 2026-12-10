use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::history::sanitize_component;

/// Persistent Ed25519 identity keypair for a node.
#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: SigningKey,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    secret_hex: String,
}

impl NodeIdentity {
    /// Loads the node's Ed25519 keypair from disk or generates and saves a new one.
    pub fn load_or_create(data_dir: &Path, my_name: &str, my_tcp_port: u16) -> std::io::Result<Self> {
        let node_dir = data_dir.join(format!("{}_{}", sanitize_component(my_name), my_tcp_port));
        fs::create_dir_all(&node_dir)?;
        let path = node_dir.join("identity.json");

        if path.exists() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(stored) = serde_json::from_str::<StoredIdentity>(&raw) {
                    if let Ok(bytes) = hex::decode(&stored.secret_hex) {
                        if bytes.len() == 32 {
                            let arr: [u8; 32] = bytes.try_into().unwrap();
                            return Ok(Self {
                                signing_key: SigningKey::from_bytes(&arr),
                            });
                        }
                    }
                }
            }
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let stored = StoredIdentity {
            secret_hex: hex::encode(signing_key.to_bytes()),
        };
        let json = serde_json::to_string_pretty(&stored).map_err(std::io::Error::other)?;
        fs::write(&path, json)?;
        Ok(Self { signing_key })
    }

    #[cfg(test)]
    pub fn generate_ephemeral() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn fingerprint(&self) -> String {
        fingerprint_from_bytes(&self.verifying_key_bytes())
    }
}

/// Verifies an Ed25519 signature over `message` using a 32-byte public key.
pub fn verify_signature(pubkey: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(message, &sig).is_ok()
}

/// Formats a short human-verifiable fingerprint (`XXXX-XXXX-XXXX-XXXX`) from a 32-byte key.
pub fn fingerprint_from_bytes(pubkey: &[u8; 32]) -> String {
    let hash = Sha256::digest(pubkey);
    let hex_str = hex::encode_upper(&hash[..8]);
    format!(
        "{}-{}-{}-{}",
        &hex_str[0..4],
        &hex_str[4..8],
        &hex_str[8..12],
        &hex_str[12..16]
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TofuStatus {
    TrustedNew { fingerprint: String },
    Verified { fingerprint: String },
    Mismatch { expected_fp: String, actual_fp: String },
}

/// Trust-On-First-Use (TOFU) store mapping peer identifiers to their Ed25519 public key.
#[derive(Debug, Default)]
pub struct TofuStore {
    path: Option<PathBuf>,
    keys: HashMap<String, String>,
}

impl TofuStore {
    pub fn load_or_create(data_dir: &Path, my_name: &str, my_tcp_port: u16) -> std::io::Result<Self> {
        let node_dir = data_dir.join(format!("{}_{}", sanitize_component(my_name), my_tcp_port));
        fs::create_dir_all(&node_dir)?;
        let path = node_dir.join("known_peers.json");

        let keys = if path.exists() {
            fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        Ok(Self {
            path: Some(path),
            keys,
        })
    }

    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn verify_or_trust(&mut self, peer_key: &str, pubkey: &[u8; 32]) -> TofuStatus {
        let actual_hex = hex::encode(pubkey);
        let actual_fp = fingerprint_from_bytes(pubkey);

        if let Some(expected_hex) = self.keys.get(peer_key) {
            if expected_hex == &actual_hex {
                return TofuStatus::Verified {
                    fingerprint: actual_fp,
                };
            }
            let expected_fp = hex::decode(expected_hex)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .map(|arr| fingerprint_from_bytes(&arr))
                .unwrap_or_else(|| "UNKNOWN".to_string());
            return TofuStatus::Mismatch {
                expected_fp,
                actual_fp,
            };
        }

        self.keys.insert(peer_key.to_string(), actual_hex);
        self.save();
        TofuStatus::TrustedNew {
            fingerprint: actual_fp,
        }
    }

    fn save(&self) {
        if let Some(path) = &self.path {
            if let Ok(json) = serde_json::to_string_pretty(&self.keys) {
                let _ = fs::write(path, json);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_and_detects_tofu_mismatch() {
        let id_a = NodeIdentity::generate_ephemeral();
        let id_b = NodeIdentity::generate_ephemeral();

        let msg = b"ephemeral-key-payload";
        let sig = id_a.sign(msg);
        assert!(verify_signature(&id_a.verifying_key_bytes(), msg, &sig));
        assert!(!verify_signature(&id_a.verifying_key_bytes(), b"tampered", &sig));

        let mut tofu = TofuStore::in_memory();
        assert!(matches!(
            tofu.verify_or_trust("Minh@127.0.0.1:5001", &id_a.verifying_key_bytes()),
            TofuStatus::TrustedNew { .. }
        ));
        assert!(matches!(
            tofu.verify_or_trust("Minh@127.0.0.1:5001", &id_a.verifying_key_bytes()),
            TofuStatus::Verified { .. }
        ));
        assert!(matches!(
            tofu.verify_or_trust("Minh@127.0.0.1:5001", &id_b.verifying_key_bytes()),
            TofuStatus::Mismatch { .. }
        ));
    }
}
