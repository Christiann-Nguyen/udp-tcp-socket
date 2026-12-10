use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::storage::history::sanitize_component;

/// Manifest describing a file split into fixed-size chunks with BLAKE3 integrity hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    /// BLAKE3 hash (hex) of the entire file.
    pub file_id: String,
    pub filename: String,
    pub total_size: u64,
    pub chunk_size: u32,
    /// BLAKE3 hash (hex) of each chunk in order.
    pub chunk_hashes: Vec<String>,
}

/// Persistent resume bitmap saved alongside `.part` so interrupted transfers continue from where they stopped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeState {
    pub file_id: String,
    pub total_size: u64,
    pub chunk_size: u32,
    pub completed: Vec<bool>,
}

/// Computes `FileManifest` by streaming `path` in `chunk_size` slices (constant RAM).
pub fn build_manifest(path: &Path, filename: &str, chunk_size: usize) -> Result<FileManifest, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open file: {e}"))?;
    let total_size = file
        .metadata()
        .map_err(|e| format!("Failed to read metadata: {e}"))?
        .len();

    let mut full_hasher = blake3::Hasher::new();
    let mut chunk_hashes = Vec::new();
    let mut buf = vec![0u8; chunk_size];

    loop {
        let n = read_full_chunk(&mut file, &mut buf)
            .map_err(|e| format!("Failed reading file for manifest: {e}"))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        full_hasher.update(slice);
        chunk_hashes.push(blake3::hash(slice).to_hex().to_string());
    }

    Ok(FileManifest {
        file_id: full_hasher.finalize().to_hex().to_string(),
        filename: filename.to_string(),
        total_size,
        chunk_size: chunk_size as u32,
        chunk_hashes,
    })
}

fn read_full_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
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

pub fn verify_chunk_hash(data: &[u8], expected_hex: &str) -> bool {
    blake3::hash(data).to_hex().as_str() == expected_hex
}

pub fn verify_file_hash(path: &Path, expected_hex: &str) -> Result<bool, String> {
    let mut file = File::open(path).map_err(|e| format!("Cannot open file for verification: {e}"))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().as_str() == expected_hex)
}

/// Manages `.part` and `.state.json` on the receiver side for smart resume & chunked writes.
pub struct SmartReceiveSession {
    pub manifest: FileManifest,
    pub safe_name: String,
    pub part_path: PathBuf,
    pub state_path: PathBuf,
    pub state: ResumeState,
    file: File,
}

impl SmartReceiveSession {
    pub fn open_or_resume(downloads_dir: &Path, manifest: FileManifest) -> Result<Self, String> {
        fs::create_dir_all(downloads_dir)
            .map_err(|e| format!("Cannot create downloads directory: {e}"))?;

        let base = Path::new(&manifest.filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("received_file");
        let safe_name = sanitize_component(base);
        let short_id = &manifest.file_id[..manifest.file_id.len().min(12)];

        let part_path = downloads_dir.join(format!(".{safe_name}.{short_id}.part"));
        let state_path = downloads_dir.join(format!(".{safe_name}.{short_id}.state.json"));

        let num_chunks = manifest.chunk_hashes.len();
        let state = load_matching_state(&state_path, &part_path, &manifest).unwrap_or_else(|| {
            ResumeState {
                file_id: manifest.file_id.clone(),
                total_size: manifest.total_size,
                chunk_size: manifest.chunk_size,
                completed: vec![false; num_chunks],
            }
        });

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&part_path)
            .map_err(|e| format!("Cannot open partial file: {e}"))?;
        file.set_len(manifest.total_size)
            .map_err(|e| format!("Cannot preallocate file size: {e}"))?;

        let session = Self {
            manifest,
            safe_name,
            part_path,
            state_path,
            state,
            file,
        };
        session.save_state()?;
        Ok(session)
    }

    pub fn missing_indices(&self) -> Vec<u32> {
        self.state
            .completed
            .iter()
            .enumerate()
            .filter_map(|(idx, &done)| if !done { Some(idx as u32) } else { None })
            .collect()
    }

    pub fn completed_bytes(&self) -> u64 {
        let mut total = 0u64;
        let last_idx = self.state.completed.len().saturating_sub(1);
        for (idx, &done) in self.state.completed.iter().enumerate() {
            if !done {
                continue;
            }
            if idx == last_idx {
                let rem = self.manifest.total_size % self.manifest.chunk_size as u64;
                total += if rem == 0 && self.manifest.total_size > 0 {
                    self.manifest.chunk_size as u64
                } else {
                    rem
                };
            } else {
                total += self.manifest.chunk_size as u64;
            }
        }
        total.min(self.manifest.total_size)
    }

    pub fn write_verified_chunk(&mut self, index: u32, data: &[u8]) -> Result<(), String> {
        let idx = index as usize;
        let expected_hash = self
            .manifest
            .chunk_hashes
            .get(idx)
            .ok_or_else(|| format!("Chunk index {index} out of bounds"))?;

        if !verify_chunk_hash(data, expected_hash) {
            return Err(format!("Chunk {index} failed BLAKE3 integrity check"));
        }

        let offset = idx as u64 * self.manifest.chunk_size as u64;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("Seek error: {e}"))?;
        self.file
            .write_all(data)
            .map_err(|e| format!("Chunk write error: {e}"))?;

        self.state.completed[idx] = true;
        self.save_state()?;
        Ok(())
    }

    pub fn finalize(mut self, final_path: &Path) -> Result<(), String> {
        self.file.flush().map_err(|e| format!("Flush error: {e}"))?;
        drop(self.file);

        if !verify_file_hash(&self.part_path, &self.manifest.file_id)? {
            return Err("Final file failed full BLAKE3 integrity check".into());
        }

        fs::rename(&self.part_path, final_path)
            .map_err(|e| format!("Failed to save downloaded file: {e}"))?;
        let _ = fs::remove_file(&self.state_path);
        Ok(())
    }

    fn save_state(&self) -> Result<(), String> {
        let json = serde_json::to_string(&self.state)
            .map_err(|e| format!("Failed to serialize resume state: {e}"))?;
        fs::write(&self.state_path, json)
            .map_err(|e| format!("Failed to write resume state: {e}"))?;
        Ok(())
    }
}

fn load_matching_state(
    state_path: &Path,
    part_path: &Path,
    manifest: &FileManifest,
) -> Option<ResumeState> {
    if !state_path.exists() || !part_path.exists() {
        return None;
    }
    let raw = fs::read_to_string(state_path).ok()?;
    let state: ResumeState = serde_json::from_str(&raw).ok()?;
    if state.file_id == manifest.file_id
        && state.total_size == manifest.total_size
        && state.chunk_size == manifest.chunk_size
        && state.completed.len() == manifest.chunk_hashes.len()
    {
        Some(state)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("lanchat_chunk_{label}_{nanos}"))
    }

    #[test]
    fn builds_manifest_detects_corruption_and_resumes_missing_chunks() {
        let root = temp_dir("resume");
        let dl_dir = root.join("downloads");
        fs::create_dir_all(&root).unwrap();

        let data: Vec<u8> = (0..10_000).map(|i| (i % 199) as u8).collect();
        let src_path = root.join("sample.bin");
        fs::write(&src_path, &data).unwrap();

        let manifest = build_manifest(&src_path, "sample.bin", 4096).unwrap();
        assert_eq!(manifest.chunk_hashes.len(), 3); // 4096 + 4096 + 1808

        // First partial session: write chunk 0 only
        {
            let mut session = SmartReceiveSession::open_or_resume(&dl_dir, manifest.clone()).unwrap();
            assert_eq!(session.missing_indices(), vec![0, 1, 2]);
            session.write_verified_chunk(0, &data[0..4096]).unwrap();
            // Corrupted chunk 1 must be rejected
            let mut bad = data[4096..8192].to_vec();
            bad[10] ^= 0xFF;
            assert!(session.write_verified_chunk(1, &bad).is_err());
        }

        // Resumed session: chunk 0 is already marked done, only [1, 2] missing!
        let mut resumed = SmartReceiveSession::open_or_resume(&dl_dir, manifest).unwrap();
        assert_eq!(resumed.missing_indices(), vec![1, 2]);
        resumed.write_verified_chunk(1, &data[4096..8192]).unwrap();
        resumed.write_verified_chunk(2, &data[8192..]).unwrap();
        assert!(resumed.missing_indices().is_empty());

        let final_path = dl_dir.join("sample.bin");
        resumed.finalize(&final_path).unwrap();
        assert_eq!(fs::read(&final_path).unwrap(), data);

        let _ = fs::remove_dir_all(root);
    }
}
