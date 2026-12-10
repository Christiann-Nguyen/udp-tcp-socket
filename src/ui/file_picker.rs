use std::fs;
use std::path::{Path, PathBuf};

/// Single row inside the interactive TUI file browser popup.
#[derive(Debug, Clone)]
pub struct PickerEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_parent: bool,
    pub size: u64,
}

/// Modal file picker state allowing users to browse folders and select a file with arrow keys.
#[derive(Debug)]
pub struct FilePickerState {
    pub current_dir: PathBuf,
    pub entries: Vec<PickerEntry>,
    pub selected: usize,
}

impl FilePickerState {
    pub fn open_default() -> Result<Self, String> {
        let start = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::open_dir(start)
    }

    pub fn open_dir(dir: PathBuf) -> Result<Self, String> {
        let canonical = fs::canonicalize(&dir).unwrap_or(dir);
        let entries = read_sorted_entries(&canonical)?;
        Ok(Self {
            current_dir: canonical,
            entries,
            selected: 0,
        })
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn move_down(&mut self) {
        if !self.entries.is_empty() {
            self.selected = (self.selected + 1).min(self.entries.len() - 1);
        }
    }

    pub fn go_parent(&mut self) -> Result<(), String> {
        if let Some(parent) = self.current_dir.parent() {
            let target = parent.to_path_buf();
            self.entries = read_sorted_entries(&target)?;
            self.current_dir = target;
            self.selected = 0;
        }
        Ok(())
    }

    /// Enters a directory or returns `Ok(Some(file_path))` when a file is chosen.
    pub fn activate_selected(&mut self) -> Result<Option<PathBuf>, String> {
        let Some(entry) = self.entries.get(self.selected).cloned() else {
            return Ok(None);
        };
        if entry.is_dir {
            self.entries = read_sorted_entries(&entry.path)?;
            self.current_dir = entry.path;
            self.selected = 0;
            return Ok(None);
        }
        Ok(Some(entry.path))
    }
}

fn read_sorted_entries(dir: &Path) -> Result<Vec<PickerEntry>, String> {
    let read_dir = fs::read_dir(dir)
        .map_err(|e| format!("Cannot read directory '{}': {e}", dir.display()))?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();

    for entry in read_dir.filter_map(Result::ok) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            dirs.push(PickerEntry {
                name,
                path,
                is_dir: true,
                is_parent: false,
                size: 0,
            });
        } else if meta.is_file() {
            files.push(PickerEntry {
                name,
                path,
                is_dir: false,
                is_parent: false,
                size: meta.len(),
            });
        }
    }

    dirs.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let mut result = Vec::with_capacity(1 + dirs.len() + files.len());
    if let Some(parent) = dir.parent() {
        result.push(PickerEntry {
            name: "..".to_string(),
            path: parent.to_path_buf(),
            is_dir: true,
            is_parent: true,
            size: 0,
        });
    }
    result.extend(dirs);
    result.extend(files);
    Ok(result)
}

/// Autocompletes a partial file or directory path typed after `/send `.
pub fn complete_path_prefix(raw_prefix: &str) -> Option<String> {
    let trimmed = raw_prefix.trim_start_matches('"');
    let ends_with_sep = trimmed.ends_with('/') || trimmed.ends_with('\\');

    let (dir_path, file_prefix, display_dir) = if trimmed.is_empty() {
        (PathBuf::from("."), String::new(), String::new())
    } else if ends_with_sep {
        (PathBuf::from(trimmed), String::new(), trimmed.to_string())
    } else {
        let p = Path::new(trimmed);
        let parent = p
            .parent()
            .filter(|par| !par.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let prefix_dir = match trimmed.rfind(['/', '\\']) {
            Some(idx) => trimmed[..=idx].to_string(),
            None => String::new(),
        };
        (parent, fname, prefix_dir)
    };

    let Ok(entries) = fs::read_dir(&dir_path) else {
        return None;
    };

    let lower_prefix = file_prefix.to_lowercase();
    let mut matches: Vec<(String, bool)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.to_lowercase().starts_with(&lower_prefix) {
                let is_dir = e.metadata().map(|m| m.is_dir()).unwrap_or(false);
                Some((name, is_dir))
            } else {
                None
            }
        })
        .collect();

    matches.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    let (best, is_dir) = matches.into_iter().next()?;

    let mut completed = format!("{display_dir}{best}");
    if is_dir {
        completed.push(std::path::MAIN_SEPARATOR);
    }
    Some(completed)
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
        std::env::temp_dir().join(format!("lanchat_picker_{label}_{nanos}"))
    }

    #[test]
    fn lists_directories_before_files_and_activates_selection() {
        let root = temp_dir("nav");
        let sub = root.join("docs");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("alpha.txt"), b"hello").unwrap();
        fs::write(sub.join("notes.md"), b"world").unwrap();

        let mut picker = FilePickerState::open_dir(root.clone()).unwrap();
        // Order: "..", "docs" (dir), "alpha.txt" (file)
        assert!(picker.entries[0].is_parent);
        assert_eq!(picker.entries[1].name, "docs");
        assert!(picker.entries[1].is_dir);
        assert_eq!(picker.entries[2].name, "alpha.txt");
        assert!(!picker.entries[2].is_dir);

        // Select "docs" and open it
        picker.move_down();
        assert_eq!(picker.activate_selected().unwrap(), None);
        assert!(picker.entries.iter().any(|e| e.name == "notes.md"));

        // Go back to parent and pick "alpha.txt"
        picker.go_parent().unwrap();
        picker.move_down();
        picker.move_down();
        let chosen = picker.activate_selected().unwrap().unwrap();
        assert_eq!(chosen.file_name().unwrap(), "alpha.txt");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn completes_path_prefix_for_send_command() {
        let root = temp_dir("complete");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("report_final.pdf"), b"123").unwrap();

        let prefix = format!("{}{}rep", root.display(), std::path::MAIN_SEPARATOR);
        let completed = complete_path_prefix(&prefix).unwrap();
        assert!(completed.ends_with("report_final.pdf"));

        let _ = fs::remove_dir_all(root);
    }
}
