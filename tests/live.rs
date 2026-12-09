use oliverdbg::{Debugger, Resume, StopInfo, StopReason};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn fixture() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("loop")
}

fn plugin(name: &str) -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join(name)
}

fn u32_at(dbg: &Debugger, addr: u64) -> u32 {
    let b = dbg.read_mem(addr, 4).expect("read");
    u32::from_le_bytes(b.try_into().unwrap())
}

/// Kills the child if the test is still inside a wait after 8 seconds.
struct Bomb {
    pid: i32,
    cancel: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Bomb {
    fn arm(pid: i32) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let join = std::thread::spawn(move || {
            for _ in 0..80 {
                if flag.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            unsafe { libc::kill(pid, libc::SIGKILL) };
        });
        Self { pid, cancel, join: Some(join) }
    }
}

impl Drop for Bomb {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        if self.pid > 0 {
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
        }
    }
}

fn launched() -> (Debugger, Bomb) {
    let dbg = Debugger::new();
    let stop = dbg.launch(&fixture(), &[]).expect("launch");
    let bomb = Bomb::arm(stop.pid);
    (dbg, bomb)
}

fn run_until(dbg: &Debugger, addr: u64) -> StopInfo {
    dbg.set_soft_bp(addr).expect("bp");
    dbg.begin(Resume::Continue).expect("begin");
    dbg.wait().expect("wait")
}

#[test]
fn entry_reads_box() {
    let (dbg, _bomb) = launched();
    let addr = dbg.symbol("box").expect("symbol box");
    assert_eq!(u32_at(&dbg, addr), 0x11223344);
    assert!(matches!(dbg.stop().unwrap().reason, StopReason::Entry));
}

#[test]
fn soft_breakpoint_rearms() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").unwrap();
    let stop = run_until(&dbg, hit);
    assert_eq!(stop.rip, hit, "{stop:?}");
    assert!(matches!(stop.reason, StopReason::Breakpoint { .. }));
    assert_eq!(u32_at(&dbg, box_addr), 0x11223344);
    dbg.begin(Resume::Continue).unwrap();
    let stop = dbg.wait().expect("second hit");
    assert_eq!(stop.rip, hit, "{stop:?}");
    assert_eq!(u32_at(&dbg, box_addr), 0x11223345);
}

#[test]
fn step_over_and_out_of_call() {
    let (dbg, _bomb) = launched();
    let parent = dbg.symbol("parent").expect("parent");
    let rows = dbg.disasm(parent, 16).expect("disasm");
    let call = rows
        .iter()
        .find(|r| r.text.starts_with("call"))
        .expect("call in parent");
    let nbytes = call.bytes.split_whitespace().count() as u64;
    let next = call.addr + nbytes;
    let stop = run_until(&dbg, call.addr);
    assert_eq!(stop.rip, call.addr, "{stop:?}");
    dbg.begin(Resume::StepOver).unwrap();
    let over = dbg.wait().expect("step over");
    assert_eq!(over.rip, next, "step over landed at {:#x} text {}", over.rip, call.text);
}

#[test]
fn step_into_and_out() {
    let (dbg, _bomb) = launched();
    let parent = dbg.symbol("parent").expect("parent");
    let leaf = dbg.symbol("leaf").expect("leaf");
    let rows = dbg.disasm(parent, 16).expect("disasm");
    let call = rows.iter().find(|r| r.text.starts_with("call")).expect("call");
    let next = call.addr + call.bytes.split_whitespace().count() as u64;
    let stop = run_until(&dbg, call.addr);
    assert_eq!(stop.rip, call.addr, "{stop:?}");
    dbg.begin(Resume::StepIn).unwrap();
    let into = dbg.wait().expect("step into");
    assert_eq!(into.rip, leaf, "{into:?} call {}", call.text);
    dbg.begin(Resume::StepOut).unwrap();
    let out = dbg.wait().expect("step out");
    assert_eq!(out.rip, next, "step out landed at {:#x}", out.rip);
}

#[test]
fn hardware_write_stops_in_hit() {
    let (dbg, _bomb) = launched();
    let box_addr = dbg.symbol("box").unwrap();
    let hit = dbg.symbol("hit").unwrap();
    dbg.set_hw_bp(box_addr, "w", 4).expect("hw bp");
    dbg.begin(Resume::Continue).unwrap();
    let stop = dbg.wait().expect("hw stop");
    assert!(
        matches!(stop.reason, StopReason::Breakpoint { .. }),
        "{stop:?}"
    );
    let rows = dbg.disasm(hit, 8).unwrap();
    let inside = stop.rip >= hit && stop.rip < hit + 32;
    assert!(inside, "rip {:#x} not in hit {:?}", stop.rip, rows);
}

#[test]
fn scan_finds_box_and_next_scan_sees_change() {
    let (dbg, _bomb) = launched();
    let box_addr = dbg.symbol("box").unwrap();
    let sample = 0x11223344u32.to_le_bytes().to_vec();
    let n = dbg
        .scan_first(oliverdbg::ValueType::U32, oliverdbg::ScanMode::Eq, Some(sample), None, None)
        .unwrap();
    assert!(n >= 1);
    assert!(dbg.scan_hits().iter().any(|h| h.addr == box_addr));
    dbg.write_mem(box_addr, &0x11223345u32.to_le_bytes(), false).unwrap();
    let n = dbg
        .scan_next(oliverdbg::ScanMode::Eq, Some(0x11223345u32.to_le_bytes().to_vec()), None)
        .unwrap();
    assert!(n >= 1);
    assert!(dbg.scan_hits().iter().any(|h| h.addr == box_addr));
}

#[test]
fn freeze_restores_value() {
    let (dbg, _bomb) = launched();
    let box_addr = dbg.symbol("box").unwrap();
    dbg.freeze_at(box_addr, 4).unwrap();
    dbg.write_mem(box_addr, &0u32.to_le_bytes(), false).unwrap();
    dbg.apply_freezes().unwrap();
    assert_eq!(u32_at(&dbg, box_addr), 0x11223344);
}

#[test]
fn pointer_and_string_and_xref() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").unwrap();
    let box_addr = dbg.symbol("box").unwrap();
    let slot = dbg.symbol("slot").unwrap();
    let stop = run_until(&dbg, hit);
    assert_eq!(stop.rip, hit);
    let ptrs = dbg.pointer_scan(box_addr, 1).unwrap();
    assert!(ptrs.iter().any(|(p, _)| *p == slot), "slot {slot:#x} missing in {ptrs:?}");
    let summary = dbg.analyze().unwrap();
    assert!(summary.contains("strings"), "{summary}");
    assert!(dbg.strings().iter().any(|(_, s)| s.contains("oliverdbg-unique-string")));
    let xs = dbg.xrefs(hit);
    assert!(!xs.is_empty(), "no xrefs to hit. disasm of main:\n{}", disasm_text(&dbg, "main"));
}

#[test]
fn plugin_logs_stop_and_handles_hello() {
    let dbg = Debugger::new();
    let name = dbg.load_plugin(&plugin("logplugin.so")).unwrap();
    assert_eq!(name, "logplugin");
    let stop = dbg.launch(&fixture(), &[]).unwrap();
    let _bomb = Bomb::arm(stop.pid);
    let log = dbg.log().join("\n");
    assert!(log.contains("logplugin stop"), "{log}");
    let reply = dbg.command("hello").unwrap();
    assert_eq!(reply, "hello from logplugin");
}

#[test]
fn detach_leaves_the_process() {
    let dbg = Debugger::new();
    let stop = dbg.launch(&fixture(), &[]).unwrap();
    let pid = stop.pid;
    dbg.detach().unwrap();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"));
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert!(status.is_ok(), "process was not alive after detach");
}

#[test]
fn two_threads_by_the_time_hit_runs() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").unwrap();
    let _ = run_until(&dbg, hit);
    assert!(dbg.threads().len() >= 2, "{:?}", dbg.threads());
}

#[test]
fn page_guard_or_hardware_on_box() {
    let (dbg, _bomb) = launched();
    let box_addr = dbg.symbol("box").unwrap();
    let placed = dbg.set_memory_bp(box_addr, "w", 16);
    let placed = match placed {
        Ok(text) => text,
        Err(e) => {
            dbg.set_hw_bp(box_addr, "w", 4).expect("hw fallback");
            format!("hw fallback after page error: {e}")
        }
    };
    dbg.begin(Resume::Continue).unwrap();
    let stop = dbg.wait().expect(&placed);
    assert!(matches!(stop.reason, StopReason::Breakpoint { .. }), "{placed} {stop:?}");
}

fn disasm_text(dbg: &Debugger, name: &str) -> String {
    let Ok(addr) = dbg.symbol(name) else {
        return format!("no symbol {name}");
    };
    dbg.disasm(addr, 12)
        .map(|rows| rows.iter().map(|r| format!("{:#x} {}", r.addr, r.text)).collect::<Vec<_>>().join("\n"))
        .unwrap_or_else(|e| e.to_string())
}

#[test]
fn attach_to_the_current_pid_does_not_call_ptrace_again() {
    let (dbg, _bomb) = launched();
    let pid = dbg.pid().expect("pid");
    let text = dbg.command(&format!("attach {pid}")).expect("attach");
    assert!(text.contains("already debugging"), "{text}");
    assert!(matches!(dbg.stop().unwrap().reason, StopReason::Entry));
}
