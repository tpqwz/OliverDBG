//! Ask the installed Ghidra decompiler for C of one function.
//! The Flatpak build points `launch.properties` at a missing file, so the
//! launcher used here is a copy with that file restored.

use crate::error::{err, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub struct Decompiled {
    pub name: String,
    pub entry: Option<u64>,
    pub lines: Vec<(Option<u64>, String)>,
}

pub fn ghidra_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("OLIVERDBG_GHIDRA") {
        let path = PathBuf::from(path);
        if path.join("support/launch.sh").is_file() {
            return Some(path);
        }
    }
    let home = std::env::var("HOME").ok()?;
    let stable = Path::new(&home).join(".local/share/flatpak/app/org.ghidra_sre.Ghidra/x86_64/stable");
    let mut found = None;
    for entry in fs::read_dir(stable).ok()?.flatten() {
        let root = entry.path().join("files/lib/ghidra");
        if root.join("support/launch.sh").is_file() {
            found = Some(root);
        }
    }
    found
}

pub fn decompile_file(elf: &Path, query: &str, facts: Option<&Path>) -> Result<Decompiled> {
    let ghidra = ghidra_root().ok_or_else(|| err("Ghidra is not installed"))?;
    let launcher = prepare_launcher(&ghidra)?;
    let script = script_dir();
    if !script.join("OliverDec.java").is_file() {
        return Err(err(format!(
            "decompiler script is missing at {}",
            script.display()
        )));
    }
    let project = std::env::temp_dir().join(format!("oliverdbg-dec-{}-{}", std::process::id(), query_slug(query)));
    let _ = fs::remove_dir_all(&project);
    fs::create_dir_all(&project).map_err(|e| err(format!("decompiler project: {e}")))?;
    let mut cmd = Command::new(&launcher);
    cmd.arg(&project)
        .arg("oliver")
        .arg("-import")
        .arg(elf)
        .arg("-noanalysis")
        .arg("-scriptPath")
        .arg(&script)
        .arg("-postScript")
        .arg("OliverDec.java")
        .arg(query);
    if let Some(facts) = facts {
        cmd.arg(facts);
    }
    cmd.arg("-deleteProject")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().map_err(|e| err(format!("could not start Ghidra: {e}")))?;
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    let pid = child.id() as i32;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(60));
        if !flag.load(Ordering::Relaxed) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    });
    let output = child.wait_with_output().map_err(|e| err(format!("ghidra: {e}")))?;
    done.store(true, Ordering::Relaxed);
    let _ = fs::remove_dir_all(&project);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() && !text.contains("OliverDec.java>") {
        return Err(err(format!(
            "Ghidra exited {}: {}",
            output.status,
            tail(&text)
        )));
    }
    parse_log(&text)
}

fn query_slug(query: &str) -> String {
    query
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(40)
        .collect()
}

fn tail(text: &str) -> String {
    text.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("no output").to_string()
}

fn script_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ghidra")
}

fn prepare_launcher(ghidra: &Path) -> Result<PathBuf> {
    let overlay = std::env::temp_dir().join("oliverdbg-ghidra");
    let support = overlay.join("support");
    fs::create_dir_all(&support).map_err(|e| err(format!("ghidra launcher: {e}")))?;
    let ghidra_link = overlay.join("Ghidra");
    if !ghidra_link.exists() {
        std::os::unix::fs::symlink(ghidra.join("Ghidra"), &ghidra_link)
            .map_err(|e| err(format!("ghidra launcher: {e}")))?;
    }
    copy_script(&ghidra.join("support/launch.sh"), &support.join("launch.sh"))?;
    copy_script(&ghidra.join("support/analyzeHeadless"), &support.join("analyzeHeadless"))?;
    let props = support.join("launch.properties");
    if !props.is_file() {
        fs::copy(ghidra.join("support/launch.properties.orig"), &props)
            .map_err(|e| err(format!("ghidra launcher: {e}")))?;
    }
    for name in ["LaunchSupport.jar", "debug.log4j.xml"] {
        let dest = support.join(name);
        if !dest.exists() {
            std::os::unix::fs::symlink(ghidra.join("support").join(name), &dest)
                .map_err(|e| err(format!("ghidra launcher: {e}")))?;
        }
    }
    Ok(support.join("analyzeHeadless"))
}

fn copy_script(from: &Path, to: &Path) -> Result<()> {
    if to.is_file() {
        return Ok(());
    }
    let body = fs::read(from).map_err(|e| err(format!("ghidra launcher: {e}")))?;
    let mut file = fs::File::create(to).map_err(|e| err(format!("ghidra launcher: {e}")))?;
    file.write_all(&body).map_err(|e| err(format!("ghidra launcher: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(to, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

pub fn parse_log(log: &str) -> Result<Decompiled> {
    let mut name = String::new();
    let mut entry = None;
    let mut lines = Vec::new();
    let mut error = None;
    for line in log.lines() {
        let Some((_, rest)) = line.split_once("OliverDec.java> ") else {
            continue;
        };
        let body = rest.trim_end_matches(" (GhidraScript)").trim_end();
        if let Some(msg) = body.strip_prefix("OLIVER_ERROR ") {
            error = Some(msg.to_string());
        } else if let Some(rest) = body.strip_prefix("OLIVER_FUNC ") {
            let mut parts = rest.split_whitespace();
            name = parts.next().unwrap_or("").to_string();
            entry = parts.next().and_then(parse_hex);
        } else if let Some((addr, text)) = body.split_once('\t') {
            lines.push((parse_hex(addr.trim()), text.to_string()));
        }
    }
    if let Some(msg) = error {
        return Err(err(format!("decompiler: {msg}")));
    }
    if lines.is_empty() {
        return Err(err(format!("decompiler returned no C: {}", tail(log))));
    }
    Ok(Decompiled { name, entry, lines })
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches("0x");
    if text.is_empty() {
        None
    } else {
        u64::from_str_radix(text, 16).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_log_keeps_the_address_on_the_return() {
        let log = "INFO  OliverDec.java> OLIVER_FUNC leaf 001011f4 (GhidraScript)\n\
INFO  OliverDec.java> \t{ (GhidraScript)\n\
INFO  OliverDec.java> 00101206\t  return x + box; (GhidraScript)\n";
        let dec = parse_log(log).expect("parse");
        assert_eq!(dec.name, "leaf");
        assert_eq!(dec.entry, Some(0x1011f4));
        assert_eq!(dec.lines[1].0, Some(0x101206));
        assert!(dec.lines[1].1.contains("return x + box"));
    }
}
