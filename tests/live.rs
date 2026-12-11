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
fn dwarf_line_on_hit_is_loop_c() {
    let (dbg, _bomb) = launched();
    let listing = dbg.command("u hit").expect("disasm hit");
    assert!(listing.contains("loop.c:11"), "{listing}");
    assert!(listing.contains("box += 1"), "{listing}");
    dbg.set_blocking(true);
    dbg.command("bp hit").expect("bp");
    let stop = dbg.command("g").expect("run to hit");
    assert!(stop.contains("loop.c:11"), "{stop}");
    assert!(stop.contains("box += 1"), "{stop}");
    assert!(stop.contains("breakpoint"), "{stop}");
    let stack = dbg.command("k").expect("call stack");
    assert!(stack.contains("loop.c:11"), "{stack}");
    assert!(stack.contains("box += 1"), "{stack}");
}

#[test]
fn breakpoint_on_a_source_line() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    assert_eq!(dbg.eval("loop.c:11").expect("line"), hit);
    dbg.set_blocking(true);
    dbg.command("bp loop.c:11").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains("loop.c:11"), "{stop}");
    assert!(stop.contains("box += 1"), "{stop}");
    let wide = dbg.command("u loop.c:13").expect("wide");
    assert!(wide.contains("loop.c:13"), "{wide}");
}

#[test]
fn one_shot_breakpoint_is_removed_after_it_fires() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command("bpo hit").expect("bpo");
    let armed = dbg.command("bl").expect("bl");
    assert!(armed.contains("once"), "{armed}");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    let list = dbg.command("bl").expect("bl after");
    assert!(!list.contains(&format!("{hit:#x}")), "{list}");
}

#[test]
fn explain_the_usleep_setup() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp loop.c:63").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("usleep(20000)"), "{stop}");
    let text = dbg.command("explain").expect("explain");
    assert!(text.contains("edi becomes 0x4e20"), "{text}");
}

#[test]
fn locals_show_the_argument_of_parent() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp parent").expect("bp");
    dbg.command("g").expect("run");
    let mut text = String::new();
    for _ in 0..12 {
        text = dbg.command("locals").expect("locals");
        if text.contains("x = 0x1") {
            break;
        }
        dbg.command("t").expect("step");
    }
    assert!(text.contains("x = 0x1"), "{text}");
    let stack = dbg.command("k").expect("stack");
    assert!(stack.contains("x = 0x1"), "{stack}");
}

#[test]
fn dwarf_unwind_finds_parent_of_nfp() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp nfp").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    let stack = dbg.command("k").expect("stack");
    assert!(stack.contains("nfp"), "{stack}");
    assert!(stack.contains("parent"), "{stack}");
    assert!(stack.contains("dwarf"), "{stack}");
}

#[test]
fn source_step_refuses_a_module_without_lines() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let err = dbg.command("ss").expect_err("ss at the loader");
    assert!(err.to_string().contains("no source lines"), "{err}");
    let err = dbg.command("sn").expect_err("sn at the loader");
    assert!(err.to_string().contains("no source lines"), "{err}");
    dbg.command("bp loop.c:11").expect("bp");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("loop.c:11"), "{list}");
    assert!(list.contains("box += 1"), "{list}");
}

#[test]
fn source_step_leaves_the_hit_line() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp loop.c:11").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("box += 1"), "{stop}");
    let next = dbg.command("ss").expect("source step");
    assert!(next.contains("step"), "{next}");
    assert!(next.contains("loop.c:"), "{next}");
    assert!(!next.contains("box += 1"), "{next}");
}

#[test]
fn source_next_steps_over_usleep() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp loop.c:63").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("usleep(20000)"), "{stop}");
    let next = dbg.command("sn").expect("source next");
    assert!(next.contains("step"), "{next}");
    assert!(next.contains("loop.c:"), "{next}");
    assert!(!next.contains("usleep(20000)"), "{next}");
    let stack = dbg.command("k").expect("stack");
    assert!(stack.contains("main"), "{stack}");
}

#[test]
fn source_pane_shows_the_loop_around_usleep() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp loop.c:63").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("usleep(20000)"), "{stop}");
    let pane = dbg.source_pane().expect("source pane");
    assert_eq!(pane.file, "loop.c");
    let body = pane
        .rows
        .iter()
        .map(|row| format!("{} {}", row.line, row.text))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(body.contains("hit();"), "{body}");
    assert!(body.contains("usleep(20000);"), "{body}");
    let current = pane.rows.iter().find(|row| row.current).expect("current line");
    assert_eq!(current.line, 63, "{body}");
    let landed = dbg.command("rt loop.c:62").expect("run to hit");
    assert!(landed.contains("loop.c:62"), "{landed}");
    assert!(landed.contains("hit();"), "{landed}");
}

#[test]
fn findinter_lists_usleep_and_pthread_create() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("findinter").expect("findinter");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("usleep"), "{text}");
    assert!(lower.contains("pthread_create"), "{text}");
    let only = dbg.command("findinter usleep").expect("filter");
    assert!(only.to_ascii_lowercase().contains("usleep"), "{only}");
    assert!(!only.to_ascii_lowercase().contains("pthread"), "{only}");
}

#[test]
fn findconst_4e20_is_the_usleep_argument() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("findconst 4e20").expect("findconst");
    assert!(text.to_ascii_lowercase().contains("mov"), "{text}");
    assert!(text.to_ascii_lowercase().contains("4e20"), "{text}");
    assert!(!text.starts_with("no instruction"), "{text}");
    let decimal = dbg.command("findconst 0n20000").expect("decimal");
    assert!(decimal.to_ascii_lowercase().contains("4e20"), "{decimal}");
}

#[test]
fn findseq_mov_edi_then_call_usleep() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("findseq mov edi ; call usleep").expect("findseq");
    assert!(text.to_ascii_lowercase().contains("mov"), "{text}");
    assert!(text.to_ascii_lowercase().contains("usleep"), "{text}");
    assert!(!text.starts_with("no sequence"), "{text}");
}

#[test]
fn findasm_call_usleep_hits_the_plt_call() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("findasm call usleep").expect("findasm");
    assert!(text.to_ascii_lowercase().contains("usleep"), "{text}");
    assert!(text.contains("call"), "{text}");
}

#[test]
fn threadbreak_stops_on_the_worker() {
    let (dbg, _bomb) = launched();
    dbg.command("threadbreak on").expect("on");
    dbg.begin(Resume::Continue).expect("run");
    let mut saw = false;
    for _ in 0..6 {
        let stop = dbg.wait().expect("wait");
        if matches!(stop.reason, StopReason::NewThread { .. }) {
            saw = true;
            assert!(dbg.threads().len() >= 2, "new thread was not listed");
            break;
        }
        dbg.begin(Resume::Continue).expect("continue");
    }
    assert!(saw, "no new-thread stop");
}

#[test]
fn trace_records_the_register_wide_writes() {
    let (dbg, _bomb) = launched();
    let wide = dbg.symbol("wide").expect("wide");
    let stop = run_until(&dbg, wide);
    assert_eq!(stop.rip, wide);
    dbg.begin(Resume::Trace(5)).expect("trace");
    dbg.wait().expect("trace stop");
    let lines = dbg.trace_lines();
    assert!(
        lines.iter().any(|line| line.contains("rax=0x1122334455667788")),
        "{lines:?}"
    );
}

#[test]
fn call_to_usleep_shows_its_argument() {
    let (dbg, _bomb) = launched();
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 80).expect("disasm");
    let hit = rows.iter().any(|row| row.comment.contains("usleep(usec)"));
    assert!(hit, "no usleep prototype in comments");
    let hit = rows.iter().any(|row| row.comment.contains("pthread_create(thread, attr, start, arg)"));
    assert!(hit, "no pthread_create prototype in comments");
}

#[test]
fn graph_of_parent_names_the_call_to_leaf() {
    let (dbg, _bomb) = launched();
    let parent = dbg.symbol("parent").expect("parent");
    let text = dbg.command(&format!("graph {parent:#x}")).expect("graph");
    assert!(text.contains("block "), "{text}");
    assert!(text.contains("leaf"), "{text}");
}

#[test]
fn executed_trick_clears_the_overlap() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let trick = dbg.symbol("trick").expect("trick");
    dbg.set_reg("rip", trick).expect("set rip");
    for _ in 0..8 {
        dbg.command("t").expect("step");
    }
    let listing = dbg.command("u trick 16").expect("listing");
    assert!(listing.contains("add"), "{listing}");
    assert!(!listing.to_ascii_lowercase().contains("call "), "{listing}");
    let after = match dbg.command("dec trick") {
        Ok(text) => text,
        Err(e) => {
            assert!(e.to_string().contains("not installed"), "{e}");
            return;
        }
    };
    assert!(after.contains("+ 1") || after.contains("+1"), "{after}");
    assert!(!after.contains("overlaps"), "{after}");
    assert!(!after.contains("unreachable"), "{after}");
}

#[test]
fn decompile_leaf_shows_the_addition() {
    let (dbg, _bomb) = launched();
    match dbg.command("dec leaf") {
        Ok(text) => {
            assert!(text.contains("return"), "{text}");
            assert!(text.contains("box"), "{text}");
        }
        Err(e) => assert!(e.to_string().contains("not installed"), "{e}"),
    }
}

#[test]
fn analyze_records_switch_cases() {
    let (dbg, _bomb) = launched();
    let sw = dbg.symbol("sw").expect("sw");
    let report = dbg.command("analyze").expect("analyze");
    assert!(report.contains("switch cases"), "{report}");
    let rows = dbg.disasm(sw, 48).expect("disasm");
    let case = rows
        .iter()
        .find(|row| row.text.to_ascii_lowercase().contains("0xa") || row.text.to_ascii_lowercase().contains("0ah"))
        .expect("case that returns 10");
    let from = dbg.xrefs(case.addr);
    assert!(!from.is_empty(), "no xref to {case:?}\n{report}");
}

#[test]
fn xmm0_is_visible_at_the_return_from_wide() {
    let (dbg, _bomb) = launched();
    let wide = dbg.symbol("wide").expect("wide");
    let rows = dbg.disasm(wide, 24).expect("disasm wide");
    let ret = rows
        .iter()
        .find(|row| row.text.to_ascii_lowercase().starts_with("ret"))
        .expect("ret in wide");
    let stop = run_until(&dbg, ret.addr);
    assert_eq!(stop.rip, ret.addr);
    let regs = dbg.registers().expect("regs");
    let xmm0 = regs.iter().find(|row| row.name == "xmm0").expect("xmm0 row");
    assert!(
        xmm0.text.contains("1122334455667788") && xmm0.text.contains("99AABBCCDDEEFF00"),
        "{}",
        xmm0.text
    );
    assert_eq!(dbg.command("eval xmm0").expect("eval"), "0x1122334455667788");
}

#[test]
fn hit_trace_marks_the_breakpoint_and_keeps_its_start() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    dbg.set_soft_bp(hit).expect("bp");
    dbg.begin(Resume::Continue).expect("run");
    let stop = dbg.wait().expect("wait");
    assert_eq!(stop.rip, hit);
    let text = dbg.command("hittrace").expect("hittrace");
    assert!(text.contains(&format!("{hit:#x}")), "{text}");
    let rows = dbg.disasm(hit, 4).expect("disasm");
    assert!(rows[0].proven && rows[0].hits >= 1, "{:?}", rows[0].text);
    let around = dbg.disasm(hit.wrapping_sub(1), 8).expect("around");
    assert!(
        around.iter().any(|row| row.addr == hit && row.proven),
        "hit start disappeared"
    );
    let bps = dbg.breakpoints();
    assert!(bps.iter().any(|bp| bp.addr == hit && bp.hits >= 1));
}

#[test]
fn flag_zf_toggles_in_the_live_process() {
    let (dbg, _bomb) = launched();
    let before = dbg.command("eval zf").expect("eval zf");
    assert!(before == "0x0" || before == "0x1", "{before}");
    let flipped = dbg.command("flag zf").expect("flag");
    let after = dbg.command("eval zf").expect("eval again");
    if before == "0x0" {
        assert_eq!(after, "0x1", "{flipped}");
        assert!(flipped.contains("ZF"), "{flipped}");
    } else {
        assert_eq!(after, "0x0", "{flipped}");
        assert!(!flipped.contains("ZF"), "{flipped}");
    }
    dbg.command("flag ZF").expect("flag back");
    assert_eq!(dbg.command("eval zf").expect("restored"), before);
    let err = dbg.command("flag nope").expect_err("unknown flag");
    assert!(err.to_string().contains("unknown flag"), "{err}");
}

#[test]
fn restart_keeps_the_breakpoint_on_a_new_process() {
    let dbg = Debugger::new();
    let err = dbg.command("restart").expect_err("no program");
    assert!(err.to_string().contains("no program"), "{err}");
    let stop = dbg.launch(&fixture(), &["argone".into()]).expect("launch");
    let _old_bomb = Bomb::arm(stop.pid);
    let old = stop.pid;
    let hit = dbg.symbol("hit").expect("hit");
    dbg.set_soft_bp_full(hit, Some("1".into()), false, None, false)
        .expect("bp");
    dbg.set_label(hit, "mark");
    let text = dbg.command("restart").expect("restart");
    assert!(text.contains("entry"), "{text}");
    let new = dbg.pid().expect("new pid");
    assert_ne!(new, old);
    let _new_bomb = Bomb::arm(new);
    let cmd = std::fs::read(format!("/proc/{new}/cmdline")).expect("cmdline");
    let args: Vec<&[u8]> = cmd.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
    assert!(args.iter().any(|a| *a == b"argone"), "{args:?}");
    let hit2 = dbg.symbol("hit").expect("hit after restart");
    let bps = dbg.breakpoints();
    assert!(
        bps.iter().any(|bp| bp.addr == hit2 && bp.enabled && bp.condition == "1"),
        "{bps:?}"
    );
    assert_eq!(dbg.eval("mark").expect("label"), hit2);
    dbg.begin(Resume::Continue).unwrap();
    let stop = dbg.wait().expect("hit after restart");
    assert_eq!(stop.rip, hit2, "{stop:?}");
}

#[test]
fn breakpoint_condition_stops_on_the_second_hit() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").expect("box");
    dbg.command("bp hit if hits == 2").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let bp = dbg.breakpoints().into_iter().find(|bp| bp.addr == hit).expect("bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
    assert_eq!(u32_at(&dbg, box_addr), 0x11223345);
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("hits 2"), "{list}");
}

#[test]
fn bookmark_survives_restart() {
    let dbg = Debugger::new();
    for i in 0..64u64 {
        dbg.toggle_bookmark(i).expect("mark");
    }
    let err = dbg.toggle_bookmark(64).expect_err("full");
    assert!(err.to_string().contains("full"), "{err}");
    let (dbg, _old_bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let set = dbg.command("bm hit").expect("bm");
    assert!(set.contains(&format!("{hit:#x}")), "{set}");
    let rows = dbg.disasm(hit, 4).expect("disasm");
    assert!(rows.iter().any(|row| row.addr == hit && row.bookmark), "{rows:?}");
    dbg.command("bm hit").expect("toggle off");
    let rows = dbg.disasm(hit, 4).expect("disasm off");
    assert!(rows.iter().any(|row| row.addr == hit && !row.bookmark));
    dbg.command("bm hit").expect("toggle on");
    let old = dbg.pid().expect("pid");
    let text = dbg.command("restart").expect("restart");
    assert!(text.contains("entry"), "{text}");
    let new = dbg.pid().expect("new pid");
    assert_ne!(new, old);
    let _new_bomb = Bomb::arm(new);
    let hit2 = dbg.symbol("hit").expect("hit after restart");
    let rows = dbg.disasm(hit2, 4).expect("disasm after");
    assert!(rows.iter().any(|row| row.addr == hit2 && row.bookmark), "{rows:?}");
    let list = dbg.command("bm").expect("list");
    assert!(list.contains(&format!("{hit2:#x}")), "{list}");
    dbg.command(&format!("bm- {hit2:x}")).expect("remove");
    assert_eq!(dbg.command("bm").expect("empty"), "no bookmarks");
}

#[test]
fn attach_to_the_current_pid_does_not_call_ptrace_again() {
    let (dbg, _bomb) = launched();
    let pid = dbg.pid().expect("pid");
    let text = dbg.command(&format!("attach {pid}")).expect("attach");
    assert!(text.contains("already debugging"), "{text}");
    assert!(matches!(dbg.stop().unwrap().reason, StopReason::Entry));
}
