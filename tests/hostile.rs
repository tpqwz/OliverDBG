use oliverdbg::Debugger;
use std::path::Path;

fn fresh() -> Debugger {
    let dbg = Debugger::new();
    dbg.set_auto_session(false);
    dbg
}

#[test]
fn huge_read_is_refused_before_use() {
    let dbg = fresh();
    let err = dbg.read_mem(0, 100_000_000).unwrap_err();
    assert!(err.to_string().contains("refusing to read"), "{err}");
}

#[test]
fn session_rejects_junk_and_oversize() {
    let dbg = fresh();
    let dir = std::env::temp_dir();
    let junk = dir.join("oliverdbg-junk-session.json");
    std::fs::write(&junk, b"{not json").unwrap();
    let err = dbg.load_session(&junk).unwrap_err();
    assert!(err.to_string().contains("json"), "{err}");
    let _ = std::fs::remove_file(&junk);

    let big = dir.join("oliverdbg-big-session.json");
    std::fs::write(&big, vec![b'{'; 4 * 1024 * 1024 + 8]).unwrap();
    let err = dbg.load_session(&big).unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
    let _ = std::fs::remove_file(&big);
}

#[test]
fn launch_does_not_use_a_shell() {
    let marker = Path::new("/tmp/oliverdbg-pwned");
    let _ = std::fs::remove_file(marker);
    let dbg = fresh();
    dbg.set_blocking(true);
    dbg.command("launch /bin/echo hello && touch /tmp/oliverdbg-pwned")
        .expect("launch");
    for _ in 0..8 {
        if dbg.begin(oliverdbg::Resume::Continue).is_err() {
            break;
        }
        match dbg.wait() {
            Ok(stop) if matches!(stop.reason, oliverdbg::StopReason::Exit { .. }) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(!marker.exists(), "launch passed the command through a shell");
}

#[test]
fn wrong_plugin_abi_does_not_run_init() {
    let marker = Path::new("/tmp/oliverdbg-evil-plugin-ran");
    let _ = std::fs::remove_file(marker);
    let so = Path::new(env!("OUT_DIR")).join("evilplugin.so");
    let dbg = fresh();
    let err = dbg.load_plugin(&so).unwrap_err();
    assert!(err.to_string().contains("ABI"), "{err}");
    assert!(!marker.exists(), "init ran despite the ABI mismatch");
}

#[test]
fn loadlib_does_not_use_a_shell() {
    let marker = Path::new("/tmp/oliverdbg-loadlib-pwned");
    let _ = std::fs::remove_file(marker);
    let dbg = fresh();
    dbg.set_blocking(true);
    let err = dbg
        .command("loadlib /tmp/oliverdbg-no-such-library.so && touch /tmp/oliverdbg-loadlib-pwned")
        .unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");
    assert!(!marker.exists(), "loadlib passed the path through a shell");
}

#[test]
fn core_rejects_a_program_and_does_not_use_a_shell() {
    let marker = Path::new("/tmp/oliverdbg-core-pwned");
    let _ = std::fs::remove_file(marker);
    let dbg = fresh();
    let exe = Path::new(env!("OUT_DIR")).join("loop");
    let err = dbg
        .command(&format!("core {} && touch /tmp/oliverdbg-core-pwned", exe.display()))
        .unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");
    assert!(!marker.exists(), "core passed the path through a shell");
    assert!(dbg.pid().is_none());

    let junk = std::env::temp_dir().join("oliverdbg-truncated.core");
    std::fs::write(&junk, b"\x7fELF truncated").unwrap();
    let err = dbg.command(&format!("core {}", junk.display())).unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");
    let _ = std::fs::remove_file(&junk);
}

#[test]
fn missing_plugin_is_an_error() {
    let dbg = fresh();
    let err = dbg
        .load_plugin(Path::new("/tmp/oliverdbg-no-such-plugin.so"))
        .unwrap_err();
    assert!(!err.to_string().is_empty());
}

#[test]
fn deep_expression_is_rejected() {
    let (dbg, _bomb) = live_launch();
    let expr = "(".repeat(80) + "1" + &")".repeat(80);
    let err = dbg.eval(&expr).unwrap_err();
    assert!(err.to_string().contains("deeply"), "{err}");
}

fn live_launch() -> (Debugger, i32) {
    let path = Path::new(env!("OUT_DIR")).join("loop");
    let dbg = fresh();
    let stop = dbg.launch(&path, &[]).expect("launch");
    (dbg, stop.pid)
}
