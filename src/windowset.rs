//! Font, color, step key, and dock list the window loads on startup.
use crate::error::{err, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowSet {
    pub font_size: f32,
    pub address_rgb: [u8; 3],
    pub step_key: String,
    #[serde(default = "default_run_key")]
    pub run_key: String,
    #[serde(default = "default_bp_key")]
    pub bp_key: String,
    pub dock: Vec<String>,
}

impl Default for WindowSet {
    fn default() -> Self {
        Self {
            font_size: 13.0,
            address_rgb: [22, 22, 22],
            step_key: "F7".into(),
            run_key: "F9".into(),
            bp_key: "F2".into(),
            dock: Vec::new(),
        }
    }
}

pub fn default_path() -> PathBuf {
    if let Some(path) = std::env::var_os("OLIVERDBG_WINDOW") {
        return PathBuf::from(path);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("oliverdbg").join("window.json")
}

pub fn read(path: &Path) -> WindowSet {
    let Ok(text) = std::fs::read_to_string(path) else {
        return WindowSet::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn store(path: &Path, prefs: &WindowSet) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| err(format!("window settings: {e}")))?;
        }
    }
    let text = serde_json::to_string_pretty(prefs).map_err(|e| err(format!("window settings: {e}")))?;
    std::fs::write(path, text).map_err(|e| err(format!("window settings: {e}")))?;
    Ok(())
}

/// `F7` is the step key the view asks for. A saved binding answers with that key instead.
fn default_run_key() -> String { "F9".into() }
fn default_bp_key() -> String { "F2".into() }

pub fn bound_key(asked: &str, prefs: &WindowSet) -> String {
    if asked == "F7" {
        prefs.step_key.clone()
    } else if asked == "F9" {
        prefs.run_key.clone()
    } else if asked == "F2" {
        prefs.bp_key.clone()
    } else {
        asked.to_string()
    }
}

pub fn apply(prefs: &mut WindowSet, line: &str) -> Result<String> {
    let mut parts = line.split_whitespace();
    let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
    match cmd.as_str() {
        "font" => {
            let text = parts.next().ok_or_else(|| err("font <size>"))?;
            let size: f32 = text.parse().map_err(|_| err("font size is a number from 8 to 32"))?;
            if !(8.0..=32.0).contains(&size) {
                return Err(err("font size is a number from 8 to 32"));
            }
            prefs.font_size = size;
            Ok(format!("font {size}"))
        }
        "color" => {
            let text = parts.next().ok_or_else(|| err("color <rrggbb>"))?;
            let hex = text.trim_start_matches("0x");
            if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err("color is six hex digits"));
            }
            let raw = u32::from_str_radix(hex, 16).map_err(|_| err("color is six hex digits"))?;
            prefs.address_rgb = [(raw >> 16) as u8, (raw >> 8) as u8, raw as u8];
            Ok(format!("color {hex}"))
        }
        "shortcut" => {
            let action = parts.next().unwrap_or("").to_ascii_lowercase();
            let key = parts.next().unwrap_or("").to_ascii_uppercase();
            if !matches!(action.as_str(), "step" | "run" | "bp") {
                return Err(err("shortcut step|run|bp <key>"));
            }
            if !matches!(key.as_str(), "F2" | "F4" | "F6" | "F7" | "F8" | "F9" | "F12") {
                return Err(err("key is F2, F4, F6, F7, F8, F9, or F12"));
            }
            match action.as_str() {
                "run" => prefs.run_key = key.clone(),
                "bp" => prefs.bp_key = key.clone(),
                _ => prefs.step_key = key.clone(),
            }
            Ok(format!("shortcut {action} {key}"))
        }
        "dock" => {
            let tabs: Vec<String> = parts.map(|s| s.to_ascii_lowercase()).collect();
            if tabs.is_empty() {
                return Err(err("dock <tab> [tab...]"));
            }
            prefs.dock = tabs;
            Ok(format!("dock {}", prefs.dock.join(" ")))
        }
        _ => Err(err("font, color, shortcut, or dock")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_settings_load_on_the_next_start() {
        let dir = std::env::temp_dir().join(format!("oliverdbg-window-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("window.json");
        let mut prefs = WindowSet::default();
        apply(&mut prefs, "font 18").unwrap();
        apply(&mut prefs, "color 0a141e").unwrap();
        apply(&mut prefs, "shortcut step F6").unwrap();
        apply(&mut prefs, "shortcut run F8").unwrap();
        apply(&mut prefs, "shortcut bp F4").unwrap();
        apply(&mut prefs, "dock hex disasm").unwrap();
        store(&path, &prefs).unwrap();
        let loaded = read(&path);
        assert_eq!(loaded.font_size, 18.0);
        assert_eq!(loaded.address_rgb, [0x0a, 0x14, 0x1e]);
        assert_eq!(loaded.step_key, "F6");
        assert_eq!(loaded.run_key, "F8");
        assert_eq!(loaded.bp_key, "F4");
        assert_eq!(bound_key("F9", &loaded), "F8");
        assert_eq!(bound_key("F2", &loaded), "F4");
        assert_eq!(loaded.dock, vec!["hex".to_string(), "disasm".to_string()]);
        assert_eq!(bound_key("F7", &loaded), "F6");
        assert_eq!(bound_key("F8", &loaded), "F8");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
