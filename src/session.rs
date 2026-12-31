use crate::error::{err, Result, MAX_SESSION_BYTES};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedBp {
    pub loc: String,
    pub kind: String,
    pub len: u64,
    pub enabled: bool,
    pub condition: Option<String>,
    pub log_only: bool,
    pub log_text: Option<String>,
    #[serde(default)]
    pub once: bool,
    #[serde(default)]
    pub log_args: bool,
    #[serde(default)]
    pub log_ret: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub version: u32,
    pub labels: Vec<(String, String)>,
    pub comments: Vec<(String, String)>,
    pub breakpoints: Vec<SavedBp>,
    pub watches: Vec<String>,
    #[serde(default)]
    pub bookmarks: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub prototypes: Vec<(String, String)>,
}

impl Session {
    pub fn load(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
        if meta.len() > MAX_SESSION_BYTES {
            return Err(err("session file is too large"));
        }
        let text = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
        serde_json::from_str(&text).map_err(|e| err(format!("session is not valid json: {e}")))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| err(format!("{}: {e}", parent.display())))?;
            }
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| err(e.to_string()))?;
        std::fs::write(path, text).map_err(|e| err(e.to_string()))
    }
}

/// Directory that holds one automatic session file per program.
/// `OLIVERDBG_SESSIONS=off` turns automatic sessions off. Any other value is that directory.
pub fn sessions_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("OLIVERDBG_SESSIONS") {
        if path.is_empty() || path == "off" {
            return None;
        }
        return Some(PathBuf::from(path));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    Some(home.join(".config").join("oliverdbg").join("sessions"))
}

/// Stable file for one program. The canonical path is preferred so a relative launch matches.
pub fn file_for(dir: &Path, program: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
    let key = canon.to_string_lossy();
    let mut safe = String::new();
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
            safe.push(ch);
        } else {
            safe.push('_');
        }
    }
    if safe.len() > 96 {
        safe.truncate(96);
    }
    dir.join(format!("{safe}-{:016x}.json", fnv1a(key.as_bytes())))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_without_a_note_loads_empty() {
        let path = std::env::temp_dir().join(format!("oliverdbg-old-session-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{"version":1,"labels":[],"comments":[],"breakpoints":[],"watches":[]}"#,
        )
        .unwrap();
        let session = Session::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(session.note, "");
        assert!(session.bookmarks.is_empty());
        assert!(session.prototypes.is_empty());
    }

    #[test]
    fn the_same_program_maps_to_one_session_file() {
        let dir = std::env::temp_dir().join(format!("oliverdbg-session-key-{}", std::process::id()));
        let a = file_for(&dir, Path::new("/tmp/oliverdbg-loop"));
        let b = file_for(&dir, Path::new("/tmp/oliverdbg-loop"));
        let other = file_for(&dir, Path::new("/tmp/oliverdbg-other"));
        assert_eq!(a, b);
        assert_ne!(a, other);
        assert!(a.starts_with(&dir));
        assert_eq!(a.extension().and_then(|ext| ext.to_str()), Some("json"));
    }
}
