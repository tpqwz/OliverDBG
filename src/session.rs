use crate::error::{err, Result, MAX_SESSION_BYTES};
use serde::{Deserialize, Serialize};
use std::path::Path;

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
        let text = serde_json::to_string_pretty(self).map_err(|e| err(e.to_string()))?;
        std::fs::write(path, text).map_err(|e| err(e.to_string()))
    }
}
