use oliverdbg::{Debugger, Resume, StopInfo, StopReason};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

fn fixture() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("loop")
}

fn stripped() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("stripped")
}

fn xrefstr() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("xrefstr")
}

fn sigcopy() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("sigcopy")
}

fn wide() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("wide")
}

fn sighand() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("sighand")
}

fn plugin(name: &str) -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join(name)
}

fn crash_bin() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("crash")
}

fn cxx_bin() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("cxx")
}

fn buildid_bin() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("buildid")
}

fn largesym_bin() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("largesym")
}

fn gotcall() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("gotcall")
}

fn napreg() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("napreg")
}

fn heapblocks() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("heapblocks")
}

fn srcbrowse() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("srcbrowse")
}

fn libscan_bin() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("libscan")
}

fn libscan_obj() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("libscanfn.o")
}

fn ctor_so() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("ctor.so")
}

fn ctorhost() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("ctorhost")
}

fn libscan_archive() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("libscanfn.a")
}

/// Extend `path` so its size is past 64 MiB. Trailing bytes stay unread by the ELF parser.
fn pad_past_64_mib(path: &std::path::Path) {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|err| panic!("open {}: {err}", path.display()));
    let len = file.metadata().expect("metadata").len();
    let want = 64 * 1024 * 1024 + 1;
    if len < want {
        file.set_len(want).expect("pad");
    }
    let padded = std::fs::metadata(path).expect("padded metadata").len();
    assert!(
        padded > 64 * 1024 * 1024,
        "{} is {padded} bytes",
        path.display()
    );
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
        Self::arm_ticks(pid, 80)
    }

    fn arm_ticks(pid: i32, ticks: u32) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let join = std::thread::spawn(move || {
            for _ in 0..ticks {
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

fn fresh() -> Debugger {
    let dbg = Debugger::new();
    dbg.set_auto_session(false);
    dbg
}

fn launched() -> (Debugger, Bomb) {
    let dbg = fresh();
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
fn follow_target_and_prev_insn_walk_the_listing() {
    let (dbg, _bomb) = launched();
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 64).expect("disasm");
    assert!(rows.len() > 2, "{rows:?}");
    assert_eq!(dbg.prev_insn(rows[1].addr).expect("prev"), Some(rows[0].addr));
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.branch.is_some())
        .expect("call");
    assert_eq!(dbg.follow_target(call.addr).expect("follow call"), call.branch);
    let mem = rows
        .iter()
        .find(|row| row.mem.is_some() && row.branch.is_none() && !row.text.starts_with("call") && !row.text.starts_with("jmp"))
        .expect("memory operand");
    assert_eq!(dbg.follow_target(mem.addr).expect("follow mem"), mem.mem);
    let wide = dbg.disasm(main, 96).expect("wide listing");
    assert!(wide.len() > 48, "listing stopped at {} rows", wide.len());
}

#[test]
fn mark_clear_and_reanalyze_a_range() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let marked = dbg.command(&format!("mark {hit:x}")).expect("mark");
    assert!(marked.contains(&format!("{hit:#x}")), "{marked}");
    let listed = dbg.command("procs").expect("procs");
    assert!(listed.contains(&format!("{hit:#x}")), "{listed}");
    dbg.command(&format!("unmark {hit:x}")).expect("unmark");
    let gone = dbg.command("procs").expect("procs after");
    assert!(!gone.contains(&format!("{hit:#x}")), "{gone}");
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 40).expect("disasm");
    let call = rows.iter().find(|row| row.text.starts_with("call") && row.branch.is_some()).expect("call");
    let target = call.branch.expect("target");
    assert!(dbg.xrefs(target).is_empty(), "xref existed before reanalyze");
    let report = dbg.command(&format!("reanalyze {main:x} 0x200")).expect("reanalyze");
    assert!(report.contains("calls"), "{report}");
    assert!(!report.contains("calls 0"), "{report}");
    assert!(dbg.xrefs(target).contains(&call.addr), "reanalyze missed {call:?}");
}

#[test]
fn dumps_show_floats_utf16_disassembly_and_elf() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("mapalloc 1000").expect("alloc");
    let page = u64::from_str_radix(text.trim_start_matches("0x"), 16).expect(&text);
    dbg.write_mem(page, &1.5f32.to_le_bytes(), false).expect("f32");
    dbg.write_mem(page + 8, &1.25f64.to_le_bytes(), false).expect("f64");
    let mut utf = Vec::new();
    for unit in "Hi".encode_utf16() {
        utf.extend(unit.to_le_bytes());
    }
    utf.extend_from_slice(&[0, 0]);
    dbg.write_mem(page + 16, &utf, false).expect("utf16");
    let floats = dbg.command(&format!("dump f32 {page:x}")).expect("dump f32");
    assert!(floats.contains("1.5"), "{floats}");
    let doubles = dbg.command(&format!("dump f64 {:x}", page + 8)).expect("dump f64");
    assert!(doubles.contains("1.25"), "{doubles}");
    let wide = dbg.command(&format!("dump utf16 {:x}", page + 16)).expect("dump utf16");
    assert!(wide.contains("Hi"), "{wide}");
    let hit = dbg.symbol("hit").expect("hit");
    let dis = dbg.command(&format!("dump dis {hit:x}")).expect("dump dis");
    // The first instruction depends on the compiler's defaults (endbr64 or push rbp).
    let first = dbg.disasm(hit, 1).expect("disasm hit").remove(0);
    let row = dis.lines().find(|line| line.contains(&dbg.loc(hit))).expect(&dis);
    assert!(row.contains(&first.bytes) && row.contains(&first.text), "{dis}");
    assert!(dis.contains("push rbp"), "{dis}");
    let elf = dbg.command("elf").expect("elf");
    assert!(elf.contains("section .text"), "{elf}");
    assert!(elf.contains("section .rela.dyn"), "{elf}");
    assert!(elf.contains("reloc "), "{elf}");
    assert!(elf.contains("header type DYN machine X86_64"), "{elf}");
    assert!(elf.contains("segment LOAD"), "{elf}");
}

#[test]
fn dumps_show_integer_widths() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp");
    dbg.command("g").expect("run");
    let boxed = dbg.symbol("box").expect("box");
    let marker = dbg.symbol("marker").expect("marker");
    let page = dbg.map_alloc(0x1000).expect("alloc");
    dbg.write_mem(page, &0x11223344u32.to_le_bytes(), false).expect("u32");
    dbg.write_mem(page + 8, &0x1122334455667788u64.to_le_bytes(), false).expect("u64");
    dbg.write_mem(page + 16, &[0xff, 0xff, 0xff, 0xff], false).expect("neg");

    let live_u32 = dbg.command(&format!("dump u32 {boxed:x}")).expect("dump u32 box");
    assert!(live_u32.contains("287454020"), "{live_u32}");
    let live_u16 = dbg.command(&format!("dump u16 {boxed:x} 2")).expect("dump u16 box");
    assert!(live_u16.contains("13124"), "{live_u16}");
    assert!(live_u16.contains("4386"), "{live_u16}");
    let live_u8 = dbg.command(&format!("dump u8 {boxed:x} 4")).expect("dump u8 box");
    assert!(live_u8.lines().any(|line| line.ends_with("  68")), "{live_u8}");
    let live_u64 = dbg.command(&format!("dump u64 {marker:x}")).expect("dump u64 marker");
    assert!(live_u64.contains("1234605616436508552"), "{live_u64}");
    let live_x32 = dbg.command(&format!("dump x32 {boxed:x}")).expect("dump x32");
    assert!(live_x32.contains("11223344"), "{live_x32}");
    let live_i32 = dbg.command(&format!("dump i32 {boxed:x}")).expect("dump i32");
    assert!(live_i32.contains("287454020"), "{live_i32}");
    let bytes = dbg.command(&format!("db {boxed:x} 8")).expect("db");
    assert!(bytes.contains("44 33 22 11"), "{bytes}");

    let u32s = dbg.command(&format!("dump u32 {page:x}")).expect("dump u32");
    assert!(u32s.contains("287454020"), "{u32s}");
    let u16s = dbg.command(&format!("dump u16 {page:x} 2")).expect("dump u16");
    assert!(u16s.contains("13124") && u16s.contains("4386"), "{u16s}");
    let u8s = dbg.command(&format!("dump u8 {page:x} 4")).expect("dump u8");
    for value in ["68", "51", "34", "17"] {
        assert!(
            u8s.lines().any(|line| line.ends_with(&format!("  {value}"))),
            "{u8s}"
        );
    }
    let u64s = dbg.command(&format!("dump u64 {:x}", page + 8)).expect("dump u64");
    assert!(u64s.contains("1234605616436508552"), "{u64s}");
    let i8s = dbg.command(&format!("dump i8 {:x}", page + 16)).expect("dump i8");
    assert!(i8s.contains("-1"), "{i8s}");
    let i16s = dbg.command(&format!("dump i16 {:x}", page + 16)).expect("dump i16");
    assert!(i16s.contains("-1"), "{i16s}");
    let i32s = dbg.command(&format!("dump i32 {:x}", page + 16)).expect("dump i32");
    assert!(i32s.contains("-1"), "{i32s}");
    dbg.write_mem(page + 24, &u64::MAX.to_le_bytes(), false).expect("neg64");
    let i64s = dbg.command(&format!("dump i64 {:x}", page + 24)).expect("dump i64");
    assert!(i64s.contains("-1"), "{i64s}");
    let x8s = dbg.command(&format!("dump x8 {page:x}")).expect("dump x8");
    assert!(x8s.lines().any(|line| line.ends_with("  44")), "{x8s}");
    let x16s = dbg.command(&format!("dump x16 {page:x}")).expect("dump x16");
    assert!(x16s.contains("3344"), "{x16s}");
    let x32s = dbg.command(&format!("dump x32 {page:x}")).expect("dump x32");
    assert!(x32s.contains("11223344"), "{x32s}");
    let x64s = dbg.command(&format!("dump x64 {:x}", page + 8)).expect("dump x64");
    assert!(x64s.contains("1122334455667788"), "{x64s}");

    let missing = dbg.command("dump nope box").expect_err("unknown dump kind");
    assert!(missing.to_string().contains("u32"), "{missing}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("dump u8|u16|u32|u64"), "{help}");
    assert!(help.contains("ascii|addr"), "{help}");
}

#[test]
fn dumps_show_the_80_bit_float() {
    let (dbg, _bomb) = launched();
    let page = dbg.map_alloc(0x1000).expect("alloc");
    let one = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x3f];
    dbg.write_mem(page, &one, false).expect("f80");
    let dumped = dbg.command(&format!("dump f80 {page:x}")).expect("dump f80");
    assert!(
        dumped.lines().any(|line| line.ends_with("  1")),
        "{dumped}"
    );
    let as_ld = dbg.command(&format!("dump ld {page:x}")).expect("dump ld");
    assert!(as_ld.lines().any(|line| line.ends_with("  1")), "{as_ld}");
    let as_tbyte = dbg.command(&format!("dump tbyte {page:x}")).expect("dump tbyte");
    assert!(
        as_tbyte.lines().any(|line| line.ends_with("  1")),
        "{as_tbyte}"
    );
    let bytes = dbg.command(&format!("db {page:x} 10")).expect("db");
    assert!(bytes.contains("00 00 00 00 00 00 00 80 ff 3f"), "{bytes}");
    let short = dbg.command(&format!("dump f80 {:x}", page + 0xff8)).expect_err("short f80");
    assert!(!short.to_string().is_empty(), "{short}");
    let missing = dbg.command("dump nope box").expect_err("unknown dump kind");
    assert!(missing.to_string().contains("f80"), "{missing}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("f80"), "{help}");
    assert!(help.contains("dump f32"), "{help}");
    assert!(help.contains("dump f64") || help.contains("f32|f64"), "{help}");
}

#[test]
fn elf_lists_headers_named_modules_and_a_file_with_no_relocations() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp");
    dbg.command("g").expect("run");
    let elf = dbg.command("elf").expect("elf");
    assert!(elf.contains("header type DYN machine X86_64"), "{elf}");
    assert!(elf.contains("segment INTERP"), "{elf}");
    assert!(elf.contains("segment LOAD"), "{elf}");
    assert!(elf.contains("R_X86_64_JUMP_SLOT usleep"), "{elf}");
    assert!(elf.contains("R_X86_64_GLOB_DAT __libc_start_main"), "{elf}");
    assert!(!elf.contains("r_type"), "{elf}");
    let relocs = elf.lines().filter(|line| line.starts_with("reloc ")).count();
    assert!(relocs > 12, "{relocs} relocations:\n{elf}");
    let named = dbg.command("elf loop").expect("elf loop");
    assert_eq!(named, elf, "{named}");
    let libc = dbg.command("elf libc.so.6").expect("elf libc");
    assert_ne!(libc, "no module", "{libc}");
    assert_ne!(libc, elf, "{libc}");
    assert!(libc.contains("section .text"), "{libc}");
    assert!(
        libc.contains("R_X86_64_JUMP_SLOT calloc") || libc.contains("R_X86_64_GLOB_DAT stdout"),
        "{libc}"
    );
    assert!(
        !libc.lines().any(|line| line.starts_with("reloc ") && line.contains("usleep")),
        "{libc}"
    );
    let missing = dbg.command("elf no-such-module.so").expect("missing");
    assert_eq!(missing, "no module", "{missing}");

    let dbg = fresh();
    let stop = dbg.launch(&sigcopy(), &[]).expect("launch sigcopy");
    let _bomb = Bomb::arm(stop.pid);
    let bare = dbg.command("elf").expect("elf sigcopy");
    assert!(bare.contains("section .text"), "{bare}");
    assert!(bare.contains("header type"), "{bare}");
    assert!(bare.contains("segment LOAD"), "{bare}");
    assert!(bare.lines().any(|line| line == "no relocations"), "{bare}");
    assert!(!bare.lines().any(|line| line.starts_with("reloc ")), "{bare}");
}

#[test]
fn asm_command_writes_scaled_index_movsxd() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let wrote = dbg
        .command(&format!("asm {hit:x} movsxd rax, [rdx+rdi*4]"))
        .expect("asm");
    assert!(wrote.contains("assembled"), "{wrote}");
    assert_eq!(dbg.read_mem(hit, 4).expect("bytes"), vec![0x48, 0x63, 0x04, 0xba]);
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

fn rep_movsb(dbg: &Debugger) -> (u64, u64) {
    let start = dbg.symbol("rep_copy").expect("rep_copy");
    let rows = dbg.disasm(start, 24).expect("disasm rep_copy");
    let insn = rows
        .iter()
        .find(|row| {
            let text = row.text.to_ascii_lowercase();
            text.contains("rep") && text.contains("movs")
        })
        .unwrap_or_else(|| panic!("rep movsb in rep_copy: {rows:?}"));
    let next = insn.addr + insn.bytes.split_whitespace().count() as u64;
    (insn.addr, next)
}

#[test]
fn step_over_and_trace_over_finish_a_repeated_string() {
    let (dbg, _bomb) = launched();
    let copy = dbg.symbol("rep_copy").expect("rep_copy");
    dbg.command(&format!("set rip {copy:x}")).expect("rip");
    let (rep, next) = rep_movsb(&dbg);
    let stop = run_until(&dbg, rep);
    assert_eq!(stop.rip, rep, "{stop:?}");
    let rcx = dbg.eval("rcx").expect("rcx");
    assert_eq!(rcx, 8, "count before the copy");

    dbg.begin(Resume::StepIn).unwrap();
    let into = dbg.wait().expect("step into rep");
    assert_eq!(into.rip, rep, "one iteration stays on the repeated instruction: {into:?}");
    assert_eq!(dbg.eval("rcx").expect("rcx after one"), 7);

    dbg.begin(Resume::StepOver).unwrap();
    let over = dbg.wait().expect("step over rep");
    assert_eq!(over.rip, next, "step over landed at {:#x}", over.rip);
    assert_eq!(dbg.eval("rcx").expect("rcx after step over"), 0);
    let dst = dbg.symbol("rep_dst").expect("rep_dst");
    assert_eq!(dbg.read_mem(dst, 8).expect("dst"), b"ABCDEFG\0");

    let src = dbg.symbol("rep_src").expect("rep_src");
    dbg.command(&format!("set rip {rep:x}")).expect("rip");
    dbg.command("set rcx 8").expect("rcx");
    dbg.command(&format!("set rsi {src:x}")).expect("rsi");
    dbg.command(&format!("set rdi {dst:x}")).expect("rdi");
    dbg.begin(Resume::TraceOver(1)).unwrap();
    let traced = dbg.wait().expect("trace over");
    assert_eq!(traced.rip, next, "trace over stayed on the repeated instruction");
    assert_eq!(dbg.eval("rcx").expect("rcx after trace over"), 0);
    let rows = dbg.trace_lines();
    assert_eq!(rows.len(), 1, "one repeated instruction is one trace row: {rows:?}");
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
fn rtr_returns_to_the_caller_without_a_frame_pointer() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let parent = dbg.symbol("parent").expect("parent");
    let main = dbg.symbol("main").expect("main");
    let nfp_stack = dbg.symbol("nfp_stack").expect("nfp_stack");
    let rows = dbg.disasm(parent, 32).expect("parent");
    let call = rows
        .iter()
        .find(|row| row.branch == Some(nfp_stack))
        .expect("call nfp_stack");
    let next = call.next;
    dbg.command("bp nfp_stack").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    let code = dbg.disasm(dbg.symbol("nfp_stack").expect("nfp_stack"), 16).expect("nfp_stack");
    let entry_rsp = dbg.eval("rsp").expect("rsp");
    for row in &code {
        if row.text.starts_with("ret") {
            break;
        }
        if dbg.eval("rsp").expect("rsp") != entry_rsp {
            break;
        }
        dbg.command("t").expect("step");
    }
    let rsp = dbg.eval("rsp").expect("rsp");
    assert_ne!(rsp, entry_rsp, "nfp_stack should move rsp");
    let at_rsp = u64::from_le_bytes(dbg.read_mem(rsp, 8).expect("rsp").try_into().unwrap());
    assert_ne!(at_rsp, next, "[rsp] is {at_rsp:#x}, which is not the caller");
    let rbp = dbg.eval("rbp").expect("rbp");
    let at_frame = u64::from_le_bytes(dbg.read_mem(rbp + 8, 8).expect("rbp").try_into().unwrap());
    assert_ne!(at_frame, next, "[rbp+8] is {at_frame:#x}, not the return from nfp_stack");
    let out = dbg.command("rtr").expect("rtr");
    let rip = dbg.eval("rip").expect("rip");
    assert_eq!(rip, next, "rtr landed at {rip:#x}, not {next:#x}: {out}");
    assert!(rip >= parent && rip < parent + 0x80, "left parent: {rip:#x}");
    assert_ne!(rip, main, "rtr ran past the caller into main");
}

#[test]
fn rtu_returns_from_libc_and_sysmod_can_treat_it_as_user() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    dbg.command(&format!("bp {main:x}")).expect("bp main");
    let entered = dbg.command("g").expect("run to main");
    assert!(entered.contains("breakpoint") || entered.contains(&format!("{main:x}")), "{entered}");
    let already = dbg.command("rtu").unwrap_err();
    assert!(already.to_string().contains("already in user code"), "{already}");

    let roles = dbg.command("sysmod").expect("sysmod");
    assert!(
        roles.lines().any(|line| line.starts_with("user") && line.contains("loop")),
        "{roles}"
    );
    assert!(
        roles.lines().any(|line| line.starts_with("system") && line.contains("libc")),
        "{roles}"
    );
    assert!(
        roles.lines().any(|line| line.starts_with("system") && (line.contains("ld-linux") || line.contains("ld-"))),
        "{roles}"
    );

    let listed = dbg.command("findasm call usleep").expect("findasm");
    let call_addr = listed
        .lines()
        .find_map(|line| u64::from_str_radix(line.split_whitespace().next()?.trim_start_matches("0x"), 16).ok())
        .expect(&listed);
    let call = dbg
        .disasm(call_addr, 1)
        .expect("call")
        .into_iter()
        .next()
        .expect("call row");
    let next = call.next;
    dbg.command(&format!("bp {call_addr:x}")).expect("bp usleep");
    let stop = dbg.command("g").expect("run to usleep");
    assert!(stop.contains("breakpoint") || stop.contains(&format!("{call_addr:x}")), "{stop}");

    let mut stepped = 0;
    while rip_in_program(&dbg) && stepped < 32 {
        dbg.command("t").expect("step into libc");
        stepped += 1;
    }
    assert!(!rip_in_program(&dbg), "still in the program after {stepped} steps");
    let libc_rip = dbg.eval("rip").expect("rip");
    let roles = dbg.command("sysmod").expect("sysmod in libc");
    assert!(
        dbg.modules().iter().any(|module| module.contains(libc_rip) && module.short().contains("libc")),
        "rip {libc_rip:#x} is not in libc: {roles}"
    );

    let out = dbg.command("rtu").expect("rtu");
    let rip = dbg.eval("rip").expect("rip after rtu");
    assert!(rip_in_program(&dbg), "rtu stayed outside the program at {rip:#x}: {out}");
    assert_eq!(rip, next, "rtu landed at {rip:#x}, not {next:#x}: {out}");

    dbg.command("sysmod libc.so.6 user").expect("mark libc user");
    let marked = dbg.command("sysmod").expect("marked");
    assert!(
        marked.lines().any(|line| line.starts_with("user") && line.contains("libc")),
        "{marked}"
    );
    dbg.command(&format!("bp {call_addr:x}")).expect("bp again");
    dbg.command("g").expect("run to usleep again");
    stepped = 0;
    while rip_in_program(&dbg) && stepped < 32 {
        dbg.command("t").expect("step into marked libc");
        stepped += 1;
    }
    let marked_stop = dbg.command("rtu").unwrap_err();
    assert!(
        marked_stop.to_string().contains("already in user code"),
        "{marked_stop}"
    );
    dbg.command("sysmod libc.so.6 auto").expect("auto");
    let restored = dbg.command("sysmod").expect("restored");
    assert!(
        restored.lines().any(|line| line.starts_with("system") && line.contains("libc")),
        "{restored}"
    );
    let back = dbg.command("rtu").expect("rtu after auto");
    let rip = dbg.eval("rip").expect("rip after second rtu");
    assert_eq!(rip, next, "rtu after auto landed at {rip:#x}: {back}");
}

fn rip_in_program(dbg: &Debugger) -> bool {
    let rip = dbg.eval("rip").expect("rip");
    dbg.modules()
        .iter()
        .any(|module| module.contains(rip) && module.short().contains("loop"))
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
fn analyze_lists_referenced_strings_and_rip_relative_data() {
    let dbg = fresh();
    let stop = dbg.launch(&xrefstr(), &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    let report = dbg.command("analyze").expect("analyze");
    assert!(report.contains("referenced strings"), "{report}");
    assert!(report.contains("oliverdbg-xref-ascii"), "{report}");
    assert!(report.contains("oliverdbg-xref-utf8-caf\u{e9}"), "{report}");
    assert!(report.contains("utf16 oliverdbg-xref-utf16-caf\u{e9}"), "{report}");
    assert!(
        dbg.strings().iter().any(|(_, text)| text.contains("oliverdbg-xref-utf8-caf\u{e9}")),
        "collector missed the UTF-8 string"
    );
    assert!(
        dbg.strings().iter().any(|(_, text)| text.contains("oliverdbg-xref-utf16-caf\u{e9}")),
        "collector missed the UTF-16 string"
    );
    let word = dbg.symbol("xref_word").expect("xref_word");
    let listed = dbg.command(&format!("xref {word:x}")).expect("xref");
    assert!(!listed.starts_with("no xrefs"), "{listed}");
    let load = dbg.symbol("load_word").expect("load_word");
    let froms = dbg.xrefs(word);
    assert!(
        froms.iter().any(|from| *from >= load && *from < load.saturating_add(64)),
        "RIP-relative load of xref_word was not recorded: {froms:?} load {load:#x}\n{listed}\n{}",
        disasm_text(&dbg, "load_word")
    );
    let ascii = dbg.symbol("xref_ascii").expect("xref_ascii");
    let ascii_from = dbg.xrefs(ascii);
    assert!(
        !ascii_from.is_empty(),
        "no RIP-relative xref to the ASCII string at {ascii:#x}\n{}",
        disasm_text(&dbg, "load_ascii")
    );
    let utf16 = dbg.symbol("xref_utf16").expect("xref_utf16");
    let utf16_from = dbg.xrefs(utf16);
    assert!(
        !utf16_from.is_empty(),
        "no RIP-relative xref to the UTF-16 string at {utf16:#x}\n{}",
        disasm_text(&dbg, "load_utf16")
    );
}

#[test]
fn plugin_logs_stop_and_handles_hello() {
    let dbg = fresh();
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
    let dbg = fresh();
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
    let rows = dbg.threads();
    assert!(rows.len() >= 2, "{rows:?}");
    let current = rows.iter().find(|thread| thread.current).expect("current");
    let other = rows.iter().find(|thread| !thread.current).expect("other");
    let mut raw: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, other.tid, 0, &mut raw) };
    assert_eq!(rc, 0, "getregs {}: {}", other.tid, std::io::Error::last_os_error());
    assert_ne!(raw.fs_base, 0, "worker fs_base");
    assert_ne!(raw.fs_base, current.fs_base, "worker fs matches the current thread");
    assert_eq!(other.fs_base, raw.fs_base, "threads() did not read the worker fs");
    let text = dbg.command("threads").expect("threads");
    assert!(text.contains(&format!("{:#x}", raw.fs_base)), "{text}");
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
    dbg.command("bp loop.c:66").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("usleep(20000)"), "{stop}");
    let text = dbg.command("explain").expect("explain");
    assert!(text.contains("edi becomes 0x4e20"), "{text}");
}

#[test]
fn selected_instruction_shows_memory_and_jump() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").expect("box");
    let stop = run_until(&dbg, hit);
    assert_eq!(stop.rip, hit);
    let rows = dbg.disasm(hit, 16).expect("hit");
    let load = rows
        .iter()
        .find(|row| row.mem == Some(box_addr))
        .unwrap_or_else(|| panic!("no memory operand for box in {rows:?}"));
    let mem = dbg.command(&format!("explain {:x}", load.addr)).expect("explain mem");
    assert!(mem.contains("0x11223344"), "{mem}");
    assert!(mem.contains(&format!("[{box_addr:#x}]")), "{mem}");

    let trick = dbg.symbol("trick").expect("trick");
    let branch = dbg
        .disasm(trick, 8)
        .expect("trick")
        .into_iter()
        .find(|row| {
            let word = row.text.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            word == "jz" || word == "je"
        })
        .expect("conditional jump in trick");
    dbg.command("set zf 1").expect("zf");
    let taken = dbg.command(&format!("explain {:x}", branch.addr)).expect("taken");
    assert!(taken.contains("jump is taken"), "{taken}");
    dbg.command("set zf 0").expect("zf clear");
    let skipped = dbg.command(&format!("explain {:x}", branch.addr)).expect("not taken");
    assert!(skipped.contains("jump is not taken"), "{skipped}");

    dbg.command("analyze").expect("analyze");
    let info = dbg.command(&format!("explain {hit:x}")).expect("incoming");
    assert!(info.contains("incoming"), "{info}");
    let froms = dbg.xrefs(hit);
    assert!(
        froms.iter().any(|from| info.contains(&format!("{from:#x}"))),
        "{info} from {froms:?}"
    );
}

#[test]
fn call_shows_register_and_stack_arguments() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let pass = dbg.symbol("pass7").expect("pass7");
    let call = dbg
        .disasm(pass, 40)
        .expect("disasm")
        .into_iter()
        .find(|row| row.text.starts_with("call"))
        .expect("call")
        .addr;
    dbg.command(&format!("bp {call:x}")).expect("bp");
    dbg.command(&format!("set rip {pass:x}")).expect("rip");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains(&format!("{call:#x}")), "{stop}");
    let text = dbg.command("explain").expect("explain");
    for (reg, value) in [("rdi", 1), ("rsi", 2), ("rdx", 3), ("rcx", 4), ("r8", 5), ("r9", 6)] {
        assert!(text.contains(&format!("{reg}={value:#x}")), "{text}");
        let live = dbg.registers().expect("regs").into_iter().find(|row| row.name == reg).expect(reg).value;
        assert_eq!(live, value, "{reg}");
    }
    let rsp = dbg.registers().expect("regs").into_iter().find(|row| row.name == "rsp").expect("rsp").value;
    let stacked = u64::from_le_bytes(dbg.read_mem(rsp, 8).expect("stack").try_into().unwrap());
    assert_eq!(stacked, 7);
    assert!(text.contains("[rsp]=0x7"), "{text}");
}

#[test]
fn location_list_local_uses_the_piece_at_this_pc() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    assert!(
        dbg.has_location_list("loclist", "n").expect("dwarf"),
        "compiler emitted no location list for n"
    );
    let start = dbg.symbol("loclist").expect("loclist");
    dbg.command(&format!("set rip {start:x}")).expect("rip");
    dbg.command("set rdi 4").expect("rdi");
    let text = dbg.command("locals").expect("locals");
    assert!(text.contains("n = 0x4"), "{text}");
}

#[test]
fn heap_lists_the_allocation_and_covers_the_request() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    call_until_ret(&dbg, "hold_alloc");
    let kept = dbg.symbol("kept").expect("kept");
    let user = u64::from_le_bytes(dbg.read_mem(kept, 8).expect("kept").try_into().unwrap());
    assert_ne!(user, 0);
    let text = dbg.command("heap").expect("heap");
    let line = text
        .lines()
        .find(|line| line.contains(&format!("{user:#x}")))
        .unwrap_or_else(|| panic!("no chunk for {user:#x}\n{text}"));
    let size_hex = line
        .split("size ")
        .nth(1)
        .unwrap_or_else(|| panic!("{line}"))
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("{line}"));
    let size = u64::from_str_radix(size_hex.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("{line}"));
    assert!(size >= 1000, "{line}");
    assert!(line.contains(" used"), "{line}");
}

fn heap_user(dbg: &Debugger, name: &str) -> u64 {
    let slot = dbg.symbol(name).unwrap_or_else(|_| panic!("{name}"));
    u64::from_le_bytes(dbg.read_mem(slot, 8).expect(name).try_into().unwrap())
}

fn heap_line<'a>(text: &'a str, user: u64) -> &'a str {
    text.lines()
        .find(|line| line.starts_with(&format!("chunk {user:#x} ")))
        .unwrap_or_else(|| panic!("no chunk for {user:#x}\n{text}"))
}

#[test]
fn heap_lists_free_mmap_arena_and_more_than_400_chunks() {
    let dbg = fresh();
    let stop = dbg.launch(&heapblocks(), &[]).expect("launch heapblocks");
    let _bomb = Bomb::arm(stop.pid);
    dbg.set_blocking(true);
    let after = dbg.symbol("after_blocks").expect("after_blocks");
    dbg.command(&format!("bp {after:x}")).expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    let kept = heap_user(&dbg, "kept");
    let freed = heap_user(&dbg, "freed");
    let large = heap_user(&dbg, "large");
    let thread_block = heap_user(&dbg, "thread_block");
    assert_ne!(kept, 0);
    assert_ne!(freed, 0);
    assert_ne!(large, 0);
    assert_ne!(thread_block, 0);
    let text = dbg.command("heap").expect("heap");
    let kept_line = heap_line(&text, kept);
    assert!(kept_line.contains(" used"), "{kept_line}");
    assert!(!kept_line.contains(" mmap"), "{kept_line}");
    let freed_line = heap_line(&text, freed);
    assert!(freed_line.contains(" free"), "{freed_line}\n{text}");
    let large_line = heap_line(&text, large);
    assert!(large_line.contains(" mmap"), "{large_line}");
    assert!(large_line.contains(" used"), "{large_line}");
    let thread_line = heap_line(&text, thread_block);
    assert!(thread_line.contains(" arena"), "{thread_line}\n{text}");
    let chunks = text.lines().filter(|line| line.starts_with("chunk ")).count();
    assert!(chunks > 400, "{chunks} chunks\n{text}");
    assert!(text.lines().any(|line| line.ends_with(" top") || line.contains(" top")), "{text}");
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
    assert_eq!(dbg.source_note(), "this module has no source lines");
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
    dbg.command("bp loop.c:66").expect("bp");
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
    dbg.command("bp loop.c:66").expect("bp");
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
    assert_eq!(current.line, 66, "{body}");
    let landed = dbg.command("rt loop.c:65").expect("run to hit");
    assert!(landed.contains("loop.c:65"), "{landed}");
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
fn pick_graph_splits_the_two_forward_successors() {
    let (dbg, _bomb) = launched();
    let pick = dbg.symbol("pick").expect("pick");
    let graph = dbg.command(&format!("graph {pick:x}")).expect("graph");
    let mut blocks: Vec<(u64, i32, i32)> = Vec::new();
    let mut edges: Vec<(u64, u64)> = Vec::new();
    for line in graph.lines() {
        if let Some(rest) = line.strip_prefix("block ") {
            let mut parts = rest.split_whitespace();
            let leader = u64::from_str_radix(parts.next().unwrap_or("0").trim_start_matches("0x"), 16).expect(line);
            let pos = line.split("pos ").nth(1).expect(line);
            let (x, y) = pos.split_once(',').expect(line);
            blocks.push((leader, x.parse().expect(line), y.trim().parse().expect(line)));
        } else if let Some(rest) = line.trim().strip_prefix("edge ") {
            let (from, to) = rest.split_once(" -> ").expect(line);
            let from = u64::from_str_radix(from.trim_start_matches("0x"), 16).expect(line);
            let to = u64::from_str_radix(to.trim_start_matches("0x"), 16).expect(line);
            edges.push((from, to));
        }
    }
    let leaders: std::collections::HashSet<u64> = blocks.iter().map(|(addr, _, _)| *addr).collect();
    for (_, to) in &edges {
        assert!(leaders.contains(to), "edge to {to:#x} is not a block\n{graph}");
    }
    let mut positions = std::collections::HashSet::new();
    for (_, x, y) in &blocks {
        assert!(positions.insert((*x, *y)), "two blocks share {x},{y}\n{graph}");
    }
    let split = edges.iter().find(|(from, _)| {
        let dest: Vec<u64> = edges.iter().filter(|(src, _)| src == from).map(|(_, to)| *to).collect();
        dest.len() >= 2 && dest.iter().all(|to| *to > *from)
    });
    let (from, _) = split.unwrap_or_else(|| panic!("no forward conditional\n{graph}"));
    let dest: Vec<u64> = edges.iter().filter(|(src, _)| src == from).map(|(_, to)| *to).collect();
    let x_of = |addr: u64| blocks.iter().find(|(leader, _, _)| *leader == addr).map(|(_, x, _)| *x).unwrap();
    assert_ne!(x_of(dest[0]), x_of(dest[1]), "successors share a column\n{graph}");
    let caps = dbg.command("caps").expect("caps");
    assert!(caps.contains("core") && caps.lines().any(|line| line.contains("graph.layout") && line.contains("core")), "{caps}");
}

#[test]
fn complete_names_one_command_and_does_not_run_it() {
    let (dbg, _bomb) = launched();
    let before = dbg.stop().expect("stop");
    let one = dbg.command("complete profi").expect("complete");
    assert_eq!(one.trim(), "profile");
    let after = dbg.stop().expect("stop");
    assert_eq!(after.rip, before.rip);
    assert_eq!(format!("{:?}", after.reason), format!("{:?}", before.reason));
    let many = dbg.command("complete b").expect("many");
    assert!(many.split_whitespace().count() > 1, "{many}");
    assert!(many.split_whitespace().any(|name| name == "bp"), "{many}");
    let none = dbg.command("complete zzzz").expect("none");
    assert!(none.starts_with("no command"), "{none}");
    assert!(!none.contains("profile"), "{none}");
    let ran = dbg.command("profi").expect("prefix still runs");
    assert!(ran.contains("no profile") || ran.contains("profile"), "{ran}");
}

#[test]
fn listing_classes_dump_struct_fpu_and_asm() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let spin = dbg.symbol("spin_back").expect("spin");
    let listing = dbg.command(&format!("u {spin:x} 8")).expect("u");
    assert!(listing.contains("[jump") || listing.contains("[loop") || listing.contains("L") || listing.contains("<"), "{listing}");
    assert!(listing.contains("arrow back") || listing.contains("loop "), "{listing}");
    let call = dbg.disasm(dbg.symbol("main").unwrap(), 40).unwrap().into_iter().find(|row| row.class == "call").expect("call class");
    assert_eq!(call.class, "call");
    let jump = dbg.disasm(spin, 8).unwrap().into_iter().find(|row| row.class == "jump").expect("jump");
    assert!(jump.gutter == "loop" || jump.gutter == "back" || jump.gutter == "forward", "{}", jump.gutter);
    let page = dbg.map_alloc(0x1000).unwrap();
    dbg.command(&format!("asm {page:x} mov eax, 1 ; ret")).unwrap();
    let bytes = dbg.read_mem(page, 4).unwrap();
    assert_eq!(&bytes[..3], &[0xb8, 0x01, 0x00]);
    dbg.command(&format!("asm nops {page:x} 4")).unwrap();
    assert_eq!(dbg.read_mem(page, 4).unwrap(), vec![0x90, 0x90, 0x90, 0x90]);
    dbg.write_mem(page, &[0x11, 0x22, 0x33, 0x44], false).unwrap();
    dbg.command(&format!("asm copy {page:x} 4")).unwrap();
    dbg.command(&format!("asm paste {:x}", page + 8)).unwrap();
    assert_eq!(dbg.read_mem(page + 8, 4).unwrap(), vec![0x11, 0x22, 0x33, 0x44]);
    dbg.command(&format!("asm fill {:x} 2 7", page + 16)).unwrap();
    assert_eq!(&dbg.read_mem(page + 16, 2).unwrap(), &[7, 7]);
    dbg.command(&format!("eb {page:x} cc")).unwrap();
    let patched = dbg.disasm(page, 1).unwrap();
    assert_eq!(patched[0].class, "patched", "{:?}", patched[0].class);
    dbg.command(&format!("bp {page:x}")).unwrap();
    let bp = dbg.disasm(page, 1).unwrap();
    assert_eq!(bp[0].class, "breakpoint");
    dbg.write_mem(page + 32, &1.5f32.to_le_bytes(), false).unwrap();
    let dumped = dbg.command(&format!("dump f32 {:x}", page + 32)).unwrap();
    assert!(dumped.contains("1.5"), "{dumped}");
    dbg.write_mem(page + 48, &0x1122334455667788u64.to_le_bytes(), false).unwrap();
    let words = dbg.command(&format!("dump addr {:x} 1", page + 48)).unwrap();
    assert!(words.contains("1122334455667788"), "{words}");
    dbg.write_mem(page + 64, b"Hi\0", false).unwrap();
    let ascii = dbg.command(&format!("dump ascii {:x} 2", page + 64)).unwrap();
    assert!(ascii.contains("Hi"), "{ascii}");
    let decoded = dbg.command(&format!("decode {:x} ptr", page + 48)).unwrap();
    assert!(decoded.contains("1122334455667788"), "{decoded}");
    let text = dbg.command(&format!("decode {:x} str", page + 64)).unwrap();
    assert!(text.contains("Hi"), "{text}");
    dbg.command("struct define pair lo 0 4 hi 4 4").unwrap();
    dbg.command("struct define wrap body 0 @pair tail 8 1*2").unwrap();
    dbg.write_mem(page + 80, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01, 0x02], false).unwrap();
    let nested = dbg.command(&format!("decode {:x} struct wrap", page + 80)).unwrap();
    assert!(nested.contains("body.lo 0x44332211"), "{nested}");
    assert!(nested.contains("tail[0] 0x1") && nested.contains("tail[1] 0x2"), "{nested}");
    dbg.command(&format!("asm {page:x} call rax")).unwrap();
    let indirect = dbg.disasm(page, 1).unwrap();
    assert!(indirect[0].comment.contains("Arg1"), "{:?}", indirect[0].comment);
    dbg.command(&format!("asm {:x} ret 8", page + 16)).unwrap();
    let retn = dbg.disasm(page + 16, 1).unwrap();
    assert!(retn[0].comment.contains("RETN"), "{:?}", retn[0].comment);
    let fpu = dbg.command("fpu").unwrap();
    assert!(fpu.contains("80bit") && fpu.contains("fcw ") && fpu.contains("fsw ") && fpu.contains("ftw "), "{fpu}");
    dbg.command("set fcw 37f").unwrap();
    let fpu = dbg.command("fpu").unwrap();
    assert!(fpu.contains("fcw 0x37f"), "{fpu}");
    // Compare the text after each row's class column. The address column can
    // hold the same digits as an instruction byte.
    let rows = dbg.disasm(spin, 2).unwrap();
    let after_class = |listing: &str, addr: u64| -> String {
        let row = listing.lines().find(|line| line.contains(&dbg.loc(addr)) && line.contains('[')).expect(listing);
        row.split_once("] ").expect(row).1.to_string()
    };
    let shown = dbg.command(&format!("u {spin:x} 2")).unwrap();
    dbg.command("column bytes off").unwrap();
    let hidden = dbg.command(&format!("u {spin:x} 2")).unwrap();
    dbg.command("column bytes on").unwrap();
    for row in &rows {
        let column = format!("{:<22} ", row.bytes);
        let with = after_class(&shown, row.addr);
        let without = after_class(&hidden, row.addr);
        assert!(with.starts_with(&column), "{shown}");
        assert!(without.starts_with(&row.text), "{hidden}");
        assert_eq!(with.strip_prefix(&column), Some(without.as_str()), "{hidden}");
    }
    assert_eq!(dbg.command(&format!("u {spin:x} 2")).unwrap(), shown);
}

#[test]
fn structure_prints_the_live_fields() {
    let (dbg, _bomb) = launched();
    let page = dbg.map_alloc(0x1000).expect("map");
    dbg.write_mem(page, &0x44332211u32.to_le_bytes(), false).expect("lo");
    dbg.write_mem(page + 4, &0x88776655u32.to_le_bytes(), false).expect("hi");
    dbg.command("struct define pair lo 0 4 hi 4 4").expect("define");
    let text = dbg.command(&format!("struct pair {page:x}")).expect("show");
    assert!(text.contains("lo 0x44332211"), "{text}");
    assert!(text.contains("hi 0x88776655"), "{text}");
    let lo = u32::from_le_bytes(dbg.read_mem(page, 4).unwrap().try_into().unwrap());
    let hi = u32::from_le_bytes(dbg.read_mem(page + 4, 4).unwrap().try_into().unwrap());
    assert_eq!(lo, 0x44332211);
    assert_eq!(hi, 0x88776655);
}

#[test]
fn hitdec_names_only_the_arm_that_ran() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let pick = dbg.symbol("pick").expect("pick");
    let quiet = dbg.command(&format!("hitdec {pick:x}")).expect("before");
    assert!(!quiet.contains("executed"), "{quiet}");
    let rows = dbg.disasm(pick, 40).expect("disasm");
    let branch = rows.iter().find(|row| row.branch.is_some() && row.text.contains('j')).expect("branch");
    let target = branch.branch.expect("branch target");
    let fall = rows.iter().find(|row| row.addr > branch.addr).map(|row| row.addr).expect("fallthrough");
    dbg.command(&format!("set rip {pick:x}")).expect("rip");
    dbg.command("set rdi 1").expect("rdi");
    let ret = rows.iter().find(|row| row.text.starts_with("ret")).map(|row| row.addr).unwrap_or(pick + 0x80);
    for _ in 0..40 {
        dbg.command("t").expect("step");
        let rip = dbg.stop().expect("stop").rip;
        if rip > ret || rip < pick {
            break;
        }
    }
    let text = dbg.command(&format!("hitdec {pick:x}")).expect("hitdec");
    let hits = dbg.hittrace();
    let hot = [fall, target].into_iter().find(|arm| hits.contains(&format!("{arm:#x}"))).unwrap_or_else(|| panic!("neither arm is in the hit trace\n{hits}\n{text}"));
    let cold = if hot == fall { target } else { fall };
    assert!(text.contains(&format!("executed {hot:#x}")), "{text}");
    assert!(!text.contains(&format!("executed {cold:#x}")), "{text}");
}

#[test]
fn findseq_skips_the_byte_between_jz_and_add() {
    let (dbg, _bomb) = launched();
    let trick = dbg.symbol("trick").expect("trick");
    let rows = dbg.disasm(trick, 8).expect("disasm");
    let branch = rows
        .iter()
        .find(|row| {
            let word = row.text.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            word == "jz" || word == "je" || word == "jmp"
        })
        .expect("branch in trick");
    let mnem = branch.text.split_whitespace().next().unwrap().to_ascii_lowercase();
    let text = dbg
        .command(&format!("findseq xor eax ; {mnem} ; add"))
        .expect("findseq");
    assert!(!text.starts_with("no sequence"), "{text}");
    let line = text
        .lines()
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("xor") && lower.contains("add") && lower.contains(&mnem)
        })
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.to_ascii_lowercase().contains("skip "), "{line}");
    assert!(!line.to_ascii_lowercase().contains("call"), "{line}");
    let addr = u64::from_str_radix(
        line.split_whitespace().next().unwrap().trim_start_matches("0x"),
        16,
    )
    .expect(line);
    assert!(addr >= trick && addr < trick + 0x30, "{line} trick {trick:#x}");
}

#[test]
fn findseq_mask_up_and_last() {
    let (dbg, _bomb) = launched();
    let masked = dbg.command("findseq mov ?, ? ; call usleep").expect("mask");
    assert!(masked.to_ascii_lowercase().contains("usleep"), "{masked}");
    assert!(!masked.starts_with("no sequence"), "{masked}");
    let wrong = dbg.command("findseq add ?, ? ; call usleep").expect("wrong");
    assert!(wrong.starts_with("no sequence"), "{wrong}");
    reach_hit(&dbg);
    let libc = libc_prologues(dbg.pid().expect("pid"), &dbg);
    assert!(libc.len() >= 2, "libc prologues {}", libc.len());
    let highest = *libc.last().unwrap();
    let previous = libc[libc.len() - 2];
    let at_libc = dbg
        .command(&format!("findseq up {highest:x} push rbp ; mov rbp"))
        .expect("up at libc");
    let at_addr = row_addr_live(at_libc.lines().next().unwrap()).unwrap();
    assert_eq!(at_addr, highest, "{at_libc}");
    let below_libc = dbg
        .command(&format!("findseq up {:x} push rbp ; mov rbp", highest - 1))
        .expect("up below libc");
    let below_addr = row_addr_live(below_libc.lines().next().unwrap()).unwrap();
    assert_eq!(below_addr, previous, "{below_libc}");
    assert!(libc.contains(&below_addr), "up left libc for {below_addr:#x}");
    let listed = dbg.command("findseq push rbp ; mov rbp").expect("listed");
    let listed_addrs: Vec<u64> = listed.lines().filter_map(row_addr_live).collect();
    assert!(listed_addrs.len() > 40, "search still stops at {} hits\n{listed}", listed_addrs.len());
    let last = dbg.command("findseq last push rbp ; mov rbp").expect("last");
    assert_eq!(last.lines().count(), 1, "{last}");
    let last_addr = row_addr_live(last.lines().next().unwrap()).unwrap();
    assert_eq!(last_addr, *listed_addrs.iter().max().unwrap(), "last {last_addr:#x} is missing from the listing\n{last}");
    let up = dbg.command(&format!("findseq up {last_addr:x} push rbp ; mov rbp")).expect("up at last");
    let up_addr = row_addr_live(up.lines().next().unwrap()).unwrap();
    assert_eq!(up_addr, last_addr, "{up}");
    let prev = dbg.command(&format!("findseq up {:x} push rbp ; mov rbp", last_addr - 1)).expect("up below last");
    let prev_addr = row_addr_live(prev.lines().next().unwrap()).unwrap();
    assert!(prev_addr <= last_addr - 1, "{prev}");
    assert!(listed_addrs.contains(&prev_addr), "up returned {prev_addr:#x}, which the listing missed\n{prev}");
}

/// `push rbp; mov rbp` sites in libc, from /proc maps and a direct memory read.
/// This does not call the maps command or findseq.
fn libc_prologues(pid: i32, dbg: &Debugger) -> Vec<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("proc maps");
    let mut hits = Vec::new();
    for line in text.lines() {
        if !line.contains("libc") {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(range) = fields.next() else { continue };
        let Some(perms) = fields.next() else { continue };
        if !perms.contains('x') {
            continue;
        }
        let Some((start_s, end_s)) = range.split_once('-') else { continue };
        let Ok(start) = u64::from_str_radix(start_s, 16) else { continue };
        let Ok(end) = u64::from_str_radix(end_s, 16) else { continue };
        let mut addr = start;
        while addr < end {
            let n = ((end - addr) as usize).min(64 * 1024);
            let Ok(bytes) = dbg.read_mem(addr, n) else { break };
            let decoded = oliverdbg::disasm::disassemble(&bytes, addr, n.max(1), 64);
            for pair in decoded.windows(2) {
                let first = pair[0].text.to_ascii_lowercase();
                let second = pair[1].text.to_ascii_lowercase();
                if first.starts_with("push rbp") && second.starts_with("mov rbp") {
                    hits.push(pair[0].addr);
                }
            }
            if n <= 32 {
                break;
            }
            addr += (n - 32) as u64;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    hits
}

fn row_addr_live(line: &str) -> Option<u64> {
    let token = line.split_whitespace().next()?;
    u64::from_str_radix(token.trim_start_matches("0x"), 16).ok()
}

#[test]
fn findasm_call_usleep_hits_the_plt_call() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("findasm call usleep").expect("findasm");
    assert!(text.to_ascii_lowercase().contains("usleep"), "{text}");
    assert!(text.contains("call"), "{text}");
}

#[test]
fn analyze_and_search_cover_a_module_past_the_old_caps() {
    let dbg = fresh();
    let stop = dbg.launch(&wide(), &[]).expect("launch");
    // Analyze of this mapping walks more than two million nops.
    let _bomb = Bomb::arm_ticks(stop.pid, 300);
    let text = dbg.symbol("wide_text").expect("wide_text");
    let tail = dbg.symbol("wide_tail").expect("wide_tail");
    assert!(tail >= text + 2 * 1024 * 1024, "tail {tail:#x} is not past 2 MiB from {text:#x}");
    let found = dbg.command("findconst 1badf00d").expect("findconst");
    assert!(
        found.contains(&format!("{tail:#x}")) || found.to_ascii_lowercase().contains("1badf00d"),
        "search missed the tail at {tail:#x}\n{found}"
    );
    let bswap = dbg.command("findasm bswap").expect("findasm");
    assert!(bswap.contains(&format!("{tail:#x}")), "findasm missed the tail\n{bswap}");
    let nops = dbg.command("findasm nop").expect("nop");
    assert!(nops.lines().count() > 40, "findasm still stops at {} hits", nops.lines().count());
    let report = dbg.command("analyze").expect("analyze");
    let insns = report
        .split(" instructions")
        .next()
        .and_then(|head| head.rsplit(',').next())
        .and_then(|n| n.trim().parse::<usize>().ok())
        .unwrap_or(0);
    assert!(insns > 200_000, "analyze stopped at {insns} instructions\n{report}");
    assert!(insns > 2_000_000, "analyze did not walk the wide mapping ({insns})\n{report}");
}

#[test]
fn loading_libm_stops_when_modbreak_is_on() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    // Entry is still inside the loader: a call there jumps through an
    // unrelocated PLT. Reach main first, then load a library that is not mapped.
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    let at_hit = dbg.command("g").expect("reach hit");
    assert!(at_hit.contains(&format!("{hit:x}")) || at_hit.contains("breakpoint"), "{at_hit}");
    dbg.command("bc *").expect("clear");
    dbg.command("modbreak on").expect("modbreak");
    let hook = dbg.symbol("_dl_debug_state").expect("loader hook");
    let load = dbg.symbol("load_extra").expect("load_extra");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let stop = dbg.command("g").expect("run");
    assert!(dbg.breakpoints().is_empty(), "a user breakpoint planted the stop");
    assert!(stop.contains(&format!("rip {hook:#x}")), "{stop}");
    assert!(stop.contains("new module"), "{stop}");
    assert!(stop.to_ascii_lowercase().contains("libm"), "{stop}");
    assert!(!stop.contains("breakpoint"), "{stop}");
}

#[test]
fn unloading_libm_stops_on_the_loader_hook() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("modbreak on").expect("modbreak");
    let hook = dbg.symbol("_dl_debug_state").expect("loader hook");
    let cycle = dbg.symbol("cycle_extra").expect("cycle_extra");
    dbg.command(&format!("set rip {cycle:x}")).expect("rip");
    let loaded = dbg.command("g").expect("load");
    assert!(dbg.breakpoints().is_empty(), "user breakpoint");
    assert!(loaded.contains(&format!("rip {hook:#x}")), "{loaded}");
    assert!(loaded.contains("new module"), "{loaded}");
    assert!(loaded.to_ascii_lowercase().contains("libm"), "{loaded}");
    // libm's constructor runs before dlclose. Those stops are the init slots,
    // then the loader hook reports the unmap.
    let mut gone = String::new();
    for _ in 0..8 {
        let stop = dbg.command("g").expect("continue");
        assert!(dbg.breakpoints().is_empty(), "user breakpoint on the way to unmap: {stop}");
        assert!(!stop.contains("breakpoint"), "{stop}");
        if stop.contains("unmapped") {
            gone = stop;
            break;
        }
        assert!(stop.contains("init_array"), "{stop}");
        let rip = dbg.stop().expect("stop").rip;
        assert!(stop.contains(&format!("rip {rip:#x}")), "{stop}");
        assert!(stop.contains(&format!("init_array {rip:#x}")), "{stop}");
    }
    assert!(gone.contains(&format!("rip {hook:#x}")), "{gone}");
    assert!(gone.contains("unmapped"), "{gone}");
    assert!(gone.to_ascii_lowercase().contains("libm"), "{gone}");
}

#[test]
fn init_array_stops_on_the_constructor() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("modbreak on").expect("modbreak");
    assert!(dbg.breakpoints().is_empty(), "user breakpoint before load");
    let load = dbg.symbol("load_ctor").expect("load_ctor");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let loaded = dbg.command("g").expect("load");
    assert!(dbg.breakpoints().is_empty(), "user breakpoint planted the module stop");
    assert!(loaded.contains("new module"), "{loaded}");
    assert!(loaded.contains("ctor.so"), "{loaded}");
    assert!(!loaded.contains("breakpoint"), "{loaded}");
    let stop = dbg.command("g").expect("constructor");
    let ctor = dbg.symbol("oliver_ctor").expect("oliver_ctor");
    assert!(dbg.breakpoints().is_empty(), "constructor stop is a user breakpoint");
    assert!(stop.contains(&format!("rip {ctor:#x}")), "{stop}");
    assert!(stop.contains(&format!("init_array {ctor:#x}")), "{stop}");
    assert!(!stop.contains("breakpoint"), "{stop}");
    assert_eq!(dbg.stop().expect("stop").rip, ctor);
}

#[test]
fn modbreak_only_stops_on_the_chosen_module() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    assert_eq!(dbg.command("modbreak").expect("query"), "modbreak off");
    let chosen = dbg.command("modbreak only libm.so.6").expect("only libm");
    assert_eq!(chosen, "modbreak only libm.so.6");
    assert_eq!(dbg.command("modbreak").expect("query only"), "modbreak only libm.so.6");

    dbg.command("restart").expect("restart");
    let _bomb2 = Bomb::arm(dbg.pid().expect("pid after restart"));
    dbg.set_blocking(true);
    assert_eq!(
        dbg.command("modbreak").expect("query after restart"),
        "modbreak only libm.so.6"
    );
    reach_hit(&dbg);

    // ctor.so is a new ELF, and it has a constructor. Neither stop is for libm.
    let ctor_handle = call_until_ret(&dbg, "load_ctor");
    assert_ne!(ctor_handle, 0, "dlopen ctor.so");
    assert!(
        dbg.modules().iter().any(|module| module.short() == "ctor.so"),
        "ctor.so did not load"
    );
    assert!(
        !dbg.modules().iter().any(|module| module.short().contains("libm")),
        "libm was already mapped"
    );

    let hook = dbg.symbol("_dl_debug_state").expect("loader hook");
    let load = dbg.symbol("load_extra").expect("load_extra");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let stop = dbg.command("g").expect("load libm");
    assert!(dbg.breakpoints().is_empty(), "a user breakpoint planted the stop");
    assert!(stop.contains(&format!("rip {hook:#x}")), "{stop}");
    assert!(stop.contains("new module"), "{stop}");
    assert!(stop.to_ascii_lowercase().contains("libm"), "{stop}");
    assert!(!stop.contains("ctor"), "{stop}");
    assert!(!stop.contains("breakpoint"), "{stop}");
}

#[test]
fn modbreak_only_runs_past_an_unnamed_module_and_its_constructor() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("modbreak only ctor.so").expect("only ctor");
    // libm maps and runs its constructors. The chosen list does not include it.
    let loaded = call_until_ret(&dbg, "load_extra");
    assert_ne!(loaded, 0, "dlopen libm");
    assert!(
        dbg.modules().iter().any(|module| module.short().contains("libm")),
        "libm did not load"
    );

    let hook = dbg.symbol("_dl_debug_state").expect("loader hook");
    let load = dbg.symbol("load_ctor").expect("load_ctor");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let mapped = dbg.command("g").expect("load ctor");
    assert!(mapped.contains("new module"), "{mapped}");
    assert!(mapped.contains("ctor.so"), "{mapped}");
    assert!(mapped.contains(&format!("rip {hook:#x}")), "{mapped}");
    let ctor = dbg.symbol("oliver_ctor").expect("oliver_ctor");
    let init = dbg.command("g").expect("constructor");
    assert!(init.contains(&format!("init_array {ctor:#x}")), "{init}");
    assert_eq!(dbg.stop().expect("stop").rip, ctor);
}

#[test]
fn modbreak_only_reports_unmap_of_the_chosen_module() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("modbreak only libm.so.6").expect("only libm");
    let hook = dbg.symbol("_dl_debug_state").expect("loader hook");
    let cycle = dbg.symbol("cycle_extra").expect("cycle_extra");
    dbg.command(&format!("set rip {cycle:x}")).expect("rip");
    let loaded = dbg.command("g").expect("load");
    assert!(loaded.contains("new module"), "{loaded}");
    assert!(loaded.to_ascii_lowercase().contains("libm"), "{loaded}");
    let mut gone = String::new();
    for _ in 0..8 {
        let stop = dbg.command("g").expect("continue");
        if stop.contains("unmapped") {
            gone = stop;
            break;
        }
        assert!(stop.contains("init_array"), "{stop}");
    }
    assert!(gone.contains(&format!("rip {hook:#x}")), "{gone}");
    assert!(gone.contains("unmapped"), "{gone}");
    assert!(gone.to_ascii_lowercase().contains("libm"), "{gone}");
}

#[test]
fn modbreak_on_still_stops_on_every_module() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("modbreak only ctor.so").expect("only");
    dbg.command("modbreak on").expect("all modules");
    assert_eq!(dbg.command("modbreak").expect("query"), "modbreak on");
    let load = dbg.symbol("load_extra").expect("load_extra");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let stop = dbg.command("g").expect("load");
    assert!(stop.contains("new module"), "{stop}");
    assert!(stop.to_ascii_lowercase().contains("libm"), "{stop}");
}

#[test]
fn fork_follow_applies_registers_and_memory_to_the_child() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let parent = dbg.pid().expect("parent");
    dbg.command("forkfollow on").expect("forkfollow");
    let start = dbg.symbol("do_fork").expect("do_fork");
    let box_addr = dbg.symbol("box").expect("box");
    let before = u32_at(&dbg, box_addr);
    dbg.command(&format!("set rip {start:x}")).expect("rip");
    let stop = dbg.command("g").expect("fork");
    let child = dbg.pid().expect("child");
    assert_ne!(child, parent, "{stop}");
    assert!(dbg.breakpoints().is_empty(), "user breakpoint planted the fork stop");
    assert!(stop.contains("fork child"), "{stop}");
    assert!(stop.contains(&format!("pid {child}")), "{stop}");
    assert!(!stop.contains("breakpoint"), "{stop}");
    let rip = dbg.stop().expect("stop").rip;
    assert!(stop.contains(&format!("rip {rip:#x}")), "{stop}");
    assert!(rip > start && rip < start + 32, "rip {rip:#x} is not inside do_fork {start:#x}: {stop}");
    let rax = dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value;
    assert_eq!(rax, 0, "child rax at the fork stop");
    dbg.command("set rax 42").expect("set rax");
    let rax = dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value;
    assert_eq!(rax, 0x42);
    let mut parent_regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, parent, 0, &mut parent_regs) };
    assert_eq!(rc, 0, "parent getregs: {}", std::io::Error::last_os_error());
    assert_ne!(parent_regs.rax, 0x42, "set rax wrote the parent");
    dbg.write_mem(box_addr, &0xAABB_CCDDu32.to_le_bytes(), false).expect("write child");
    assert_eq!(u32_at(&dbg, box_addr), 0xAABB_CCDD);
    assert_eq!(proc_u32(parent, box_addr), before, "write_mem changed the parent");
}

#[test]
fn vfork_follow_stops_in_the_child_and_does_not_list_it_as_a_thread() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let parent = dbg.pid().expect("parent");
    dbg.command("forkfollow on").expect("forkfollow");
    let start = dbg.symbol("do_vfork").expect("do_vfork");
    dbg.command(&format!("set rip {start:x}")).expect("rip");
    let stop = dbg.command("g").expect("vfork");
    let child = dbg.pid().expect("child");
    assert_ne!(child, parent, "{stop}");
    assert!(stop.contains("fork child"), "{stop}");
    assert!(!stop.contains("new thread"), "{stop}");
    let rax = dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value;
    assert_eq!(rax, 0, "child rax at the vfork stop");
    let threads = dbg.command("threads").expect("threads");
    assert!(threads.contains(&child.to_string()), "{threads}");
    assert!(!threads.contains(&parent.to_string()), "parent listed as a thread of the child: {threads}");
    dbg.command("set rax 42").expect("set rax");
    let mut parent_regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, parent, 0, &mut parent_regs) };
    assert_eq!(rc, 0, "parent getregs: {}", std::io::Error::last_os_error());
    assert_ne!(parent_regs.rax, 0x42, "set rax wrote the parent");
}

#[test]
fn vfork_child_is_collected_and_is_not_a_new_thread() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let parent = dbg.pid().expect("parent");
    dbg.command("children on").expect("children");
    let start = dbg.symbol("do_vfork").expect("do_vfork");
    dbg.command(&format!("set rip {start:x}")).expect("rip");
    let stop = dbg.command("g").expect("vfork");
    assert_eq!(dbg.pid(), Some(parent), "children on switched away from the parent: {stop}");
    let list = dbg.command("children").expect("list");
    assert!(list.contains("child 1"), "{list}");
    let threads = dbg.command("threads").expect("threads");
    let child: i32 = list
        .lines()
        .find_map(|line| line.split_whitespace().nth(2)?.parse().ok())
        .expect("child pid");
    assert!(!threads.lines().any(|line| line.contains(&child.to_string())), "vfork child listed as a thread: {threads}");

    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    dbg.command("threadbreak on").expect("threadbreak");
    let start = dbg.symbol("vfork_exit").expect("vfork_exit");
    let pause = dbg
        .disasm(start, 16)
        .expect("disasm")
        .into_iter()
        .find(|row| row.text.starts_with("pause"))
        .expect("parent pause")
        .addr;
    dbg.command(&format!("bp {pause:x}")).expect("bp pause");
    dbg.command(&format!("set rip {start:x}")).expect("rip");
    let stop = dbg.command("g").expect("vfork exit");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(!stop.contains("new thread"), "{stop}");
    let log = dbg.log().join("\n");
    assert!(log.contains("vfork child"), "{log}");
    assert!(
        !log.lines().any(|line| line.contains("vfork") && line.contains("created")),
        "{log}"
    );
}

#[test]
fn exec_rebases_breakpoints_onto_the_new_image() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    let exec = dbg.symbol("do_exec_self").expect("do_exec_self");
    dbg.command(&format!("set rip {exec:x}")).expect("rip");
    let stop = dbg.command("g").expect("exec");
    assert!(stop.contains("exec"), "{stop}");
    let again = dbg.symbol("hit").expect("hit after exec");
    let listed = dbg.command("bl").expect("bl");
    assert!(listed.contains(&dbg.loc(again)), "breakpoint was not moved to the new load: {listed}");
    if again != hit {
        assert!(
            !dbg.breakpoints().iter().any(|bp| bp.addr == hit),
            "old breakpoint address stayed: {listed}"
        );
    }
    let stop = dbg.command("g").expect("run to hit");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert_eq!(dbg.stop().expect("stop").rip, again);

    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    let exec = dbg.symbol("do_exec_after").expect("do_exec_after");
    dbg.command(&format!("set rip {exec:x}")).expect("rip");
    let stop = dbg.command("g").expect("exec after");
    assert!(stop.contains("exec"), "{stop}");
    let listed = dbg.command("bl").expect("bl");
    assert!(
        !dbg.breakpoints().iter().any(|bp| bp.addr == hit),
        "old image breakpoint stayed: {listed}"
    );
    let maps = dbg.command("maps").expect("maps");
    assert!(maps.contains("/after"), "{maps}");
    let after = dbg.symbol("after_hit").expect("after_hit");
    dbg.command(&format!("bp {after:x}")).expect("bp after");
    let stop = dbg.command("g").expect("after");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert_eq!(dbg.stop().expect("stop").rip, after);
}

fn proc_u32(pid: i32, addr: u64) -> u32 {
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::open(format!("/proc/{pid}/mem")).expect("parent mem");
    let mut buf = [0u8; 4];
    file.read_at(&mut buf, addr).expect("parent read");
    u32::from_le_bytes(buf)
}

#[test]
fn one_thread_runs_while_the_other_stays_stopped() {
    let (dbg, _bomb) = launched();
    dbg.command("threadbreak on").expect("on");
    dbg.begin(Resume::Continue).expect("run");
    let mut saw = false;
    for _ in 0..6 {
        let stop = dbg.wait().expect("wait");
        if matches!(stop.reason, StopReason::NewThread { .. }) {
            saw = true;
            break;
        }
        dbg.begin(Resume::Continue).expect("continue");
    }
    assert!(saw, "no new-thread stop");
    let threads = dbg.threads();
    let current = threads.iter().find(|t| t.current).expect("current").tid;
    let other = threads.iter().find(|t| !t.current).expect("other").tid;
    dbg.command(&format!("only {other}")).expect("only");
    std::thread::sleep(std::time::Duration::from_millis(50));
    let state = |tid| {
        let text = std::fs::read_to_string(format!("/proc/{}/task/{tid}/stat", dbg.pid().unwrap())).unwrap();
        text.rsplit(')').next().unwrap().trim().chars().next().unwrap()
    };
    assert!(matches!(state(current), 't' | 'T'), "stopped thread is {}", state(current));
    assert!(matches!(state(other), 'R' | 'S' | 'D'), "running thread is {}", state(other));
}

fn thread_state(pid: i32, tid: i32) -> char {
    let text = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).unwrap();
    text.rsplit(')').next().unwrap().trim().chars().next().unwrap()
}

#[test]
fn suspend_priority_name_and_kill_a_worker_thread() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    reach_hit(&dbg);
    let pid = dbg.pid().expect("pid");
    let threads = dbg.threads();
    assert!(threads.len() >= 2, "{threads:?}");
    let main_tid = threads.iter().find(|thread| thread.tid == pid).expect("main").tid;
    let worker = threads.iter().find(|thread| thread.tid != pid).expect("worker").tid;
    let listed = dbg.command("threads").expect("threads");
    assert!(listed.contains("suspended"), "{listed}");
    assert!(listed.contains(&format!("nice {}", threads.iter().find(|t| t.tid == worker).unwrap().nice)), "{listed}");

    let named = dbg.command(&format!("threadname {worker} ollie")).expect("name");
    assert_eq!(named.trim(), "ollie", "{named}");
    let comm = std::fs::read_to_string(format!("/proc/{pid}/task/{worker}/comm")).unwrap();
    assert_eq!(comm.trim(), "ollie", "{comm}");
    let listed = dbg.command("threads").expect("threads after name");
    assert!(listed.contains("ollie"), "{listed}");

    let before = dbg.threads().into_iter().find(|thread| thread.tid == worker).unwrap().priority;
    let set = dbg.command(&format!("priority {worker} 5")).expect("priority");
    assert!(set.contains("nice 5"), "{set}");
    let after = dbg.threads().into_iter().find(|thread| thread.tid == worker).unwrap();
    assert_eq!(after.nice, 5, "{after:?}");
    assert_ne!(after.priority, before, "priority stayed {before}");

    let held = dbg.command(&format!("suspend {worker}")).expect("suspend");
    assert_eq!(held, format!("suspended {worker}"));
    let listed = dbg.command("threads").expect("held list");
    assert!(listed.lines().any(|line| line.contains(&worker.to_string()) && line.contains("held")), "{listed}");
    let only = dbg.command(&format!("only {worker}")).unwrap_err();
    assert!(only.to_string().contains("suspended"), "{only}");

    dbg.command(&format!("thread {main_tid}")).expect("select main");
    dbg.begin(Resume::Continue).expect("run");
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert!(
        matches!(thread_state(pid, worker), 't' | 'T'),
        "held worker is {}",
        thread_state(pid, worker)
    );
    assert!(
        matches!(thread_state(pid, main_tid), 'R' | 'S' | 'D'),
        "main is {}",
        thread_state(pid, main_tid)
    );
    dbg.command("pause").expect("pause");
    let stop = dbg.wait().expect("paused");
    assert!(matches!(stop.reason, StopReason::Interrupt | StopReason::Breakpoint { .. } | StopReason::Signal { .. }), "{stop:?}");

    dbg.command(&format!("resume {worker}")).expect("resume");
    let listed = dbg.command("threads").expect("resumed list");
    assert!(
        listed.lines().any(|line| line.contains(&worker.to_string()) && !line.contains("held")),
        "{listed}"
    );

    let ended = dbg.command(&format!("killthread {worker}")).expect("kill worker");
    assert_eq!(ended, format!("ended thread {worker}"));
    assert!(
        dbg.threads().iter().all(|thread| thread.tid != worker),
        "{:?}",
        dbg.threads()
    );
    assert!(std::fs::read_to_string(format!("/proc/{pid}/task/{worker}/stat")).is_err());
    let leader = dbg.command(&format!("killthread {main_tid}")).unwrap_err();
    assert!(leader.to_string().contains("last thread") || leader.to_string().contains("thread-group leader"), "{leader}");
    // Pause stops with SIGSTOP. Swallow it so the next continue is not that signal again.
    dbg.command("signal swallow").expect("swallow");
    dbg.begin(Resume::Continue).expect("main still runs");
    assert!(dbg.is_running(), "main stopped after the worker ended");
    std::thread::sleep(std::time::Duration::from_millis(40));
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok(),
        "process died when the worker ended"
    );
    dbg.command("pause").expect("pause again");
    let _ = dbg.wait().expect("still alive");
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
fn threadexit_stops_when_a_worker_exits() {
    let dbg = fresh();
    let launched = dbg.launch(&plugin("threads"), &[]).expect("launch");
    let _bomb = Bomb::arm(launched.pid);
    let main_tid = launched.tid;
    dbg.set_blocking(true);
    assert_eq!(dbg.command("threadexit").expect("query"), "threadexit off");
    dbg.command("threadexit on").expect("on");
    let text = dbg.command("g").expect("run");
    let stop = dbg.stop().expect("stop");
    let StopReason::ThreadExit { tid, code } = stop.reason else {
        panic!("expected a thread-exit stop, got {:?} ({text})", stop.reason);
    };
    assert_ne!(tid, main_tid, "{text}");
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("thread exit"), "{text}");
    assert!(text.contains(&format!("{tid}")), "{text}");
    assert!(
        dbg.threads().iter().any(|thread| thread.tid == tid),
        "exiting thread {tid} left the list before it finished"
    );
    let done = dbg.symbol("done").expect("done");
    dbg.command(&format!("bp {done:x}")).expect("bp");
    let mut exits = 1;
    let mut reached = false;
    for _ in 0..40 {
        let text = dbg.command("g").expect("continue");
        let stop = dbg.stop().expect("stop");
        if matches!(stop.reason, StopReason::ThreadExit { .. }) {
            exits += 1;
            continue;
        }
        assert_eq!(stop.rip, done, "{text} {:?}", stop.reason);
        reached = true;
        break;
    }
    assert!(reached, "did not reach done after {exits} thread-exit stops");
    assert!(exits >= 2, "only {exits} thread-exit stops");
    assert_eq!(u32_at(&dbg, dbg.symbol("counter").expect("counter")), 20);
    dbg.command("bc *").expect("clear");
    let text = dbg.command("g").expect("process exit");
    let stop = dbg.stop().expect("exit stop");
    assert!(
        matches!(stop.reason, StopReason::Exit { code: 0 }),
        "last thread became a thread-exit stop: {text} {:?}",
        stop.reason
    );
}

#[test]
fn threadexit_off_runs_past_a_worker_exit() {
    let dbg = fresh();
    let launched = dbg.launch(&plugin("threads"), &[]).expect("launch");
    let _bomb = Bomb::arm(launched.pid);
    dbg.set_blocking(true);
    let done = dbg.symbol("done").expect("done");
    dbg.command(&format!("bp {done:x}")).expect("bp");
    let text = dbg.command("g").expect("run");
    let stop = dbg.stop().expect("stop");
    assert_eq!(stop.rip, done, "{text} {:?}", stop.reason);
    assert!(!matches!(stop.reason, StopReason::ThreadExit { .. }), "{text}");
    assert_eq!(u32_at(&dbg, dbg.symbol("counter").expect("counter")), 20);
}

#[test]
fn animate_into_records_each_step() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let before = dbg.trace_lines().len();
    let stop = dbg.command("ai 3").expect("ai");
    assert!(stop.contains("step"), "{stop}");
    assert_eq!(dbg.trace_lines().len() - before, 3);
    assert!(!dbg.animating());

    // The first step has finished before the wait starts.
    dbg.begin(Resume::AnimateIn(3)).expect("animate");
    std::thread::sleep(Duration::from_millis(50));
    let stop = dbg.wait().expect("wait");
    assert!(matches!(stop.reason, StopReason::Step), "{:?}", stop.reason);
    assert_eq!(dbg.trace_lines().len() - before, 6);
    assert!(!dbg.animating());
}

#[test]
fn step_leaves_a_one_byte_breakpoint() {
    let (dbg, _bomb) = launched();
    let page = dbg.map_alloc(0x1000).expect("alloc");
    // nop; nop; nop; nop; jmp $
    dbg.write_mem(page, &[0x90, 0x90, 0x90, 0x90, 0xeb, 0xfe], false).expect("code");
    dbg.map_prot(page, "rwx").expect("prot");
    dbg.set_soft_bp(page).expect("bp");
    dbg.set_soft_bp(page + 4).expect("bp at the end");
    dbg.set_reg("rip", page).expect("rip");
    for (how, want) in [(Resume::StepIn, 1), (Resume::StepOver, 2)] {
        dbg.set_soft_bp(page + want - 1).expect("bp");
        dbg.begin(how).expect("step");
        let stop = dbg.wait().expect("step stop");
        assert!(matches!(stop.reason, StopReason::Step), "{:?}", stop.reason);
        assert_eq!(stop.rip, page + want);
    }
    dbg.set_soft_bp(page + 2).expect("bp");
    dbg.begin(Resume::Trace(1)).expect("trace");
    let stop = dbg.wait().expect("trace stop");
    assert!(matches!(stop.reason, StopReason::Step), "{:?}", stop.reason);
    assert_eq!(stop.rip, page + 3);
    assert!(dbg.breakpoints().iter().all(|bp| bp.hits == 0), "{:?}", dbg.breakpoints());

    // The breakpoint that was stepped off is armed again.
    dbg.set_reg("rip", page).expect("back");
    dbg.begin(Resume::Continue).expect("run");
    let stop = dbg.wait().expect("next breakpoint");
    assert!(matches!(stop.reason, StopReason::Breakpoint { .. }), "{:?}", stop.reason);
    assert_eq!(stop.rip, page + 1);
}

#[test]
fn animate_over_usleep_lands_on_the_next_instruction() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 160).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call");
    let next = rows
        .iter()
        .find(|row| row.addr > call.addr)
        .expect("instruction after the call")
        .addr;
    let stop = run_until(&dbg, call.addr);
    assert_eq!(stop.rip, call.addr);
    dbg.command("ao 1").expect("ao");
    assert_eq!(dbg.stop().expect("stop").rip, next);
    assert!(!dbg.animating());
}

#[test]
fn a_stop_policy_reports_sigusr1() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("signal 10 stop").expect("policy");
    let status = std::process::Command::new("kill")
        .args(["-USR1", &dbg.pid().expect("pid").to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("signal (10)"), "{stop}");
}

#[test]
fn an_ignored_signal_does_not_stop_the_thread() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let here = dbg.stop().expect("entry").rip;
    let next = dbg.disasm(here, 2).expect("disasm")[1].addr;
    dbg.command(&format!("bp {next:x}")).expect("bp");
    dbg.command("signal 10 ignore").expect("policy");
    let status = std::process::Command::new("kill")
        .args(["-USR1", &dbg.pid().expect("pid").to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains(&format!("{next:#x}")), "{stop}");
    assert!(!stop.contains("SIGUSR1"), "{stop}");
}

#[test]
fn a_passed_signal_is_delivered() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let here = dbg.stop().expect("entry").rip;
    let next = dbg.disasm(here, 2).expect("disasm")[1].addr;
    dbg.command(&format!("bp {next:x}")).expect("bp");
    dbg.command("signal 10 pass").expect("policy");
    let status = std::process::Command::new("kill")
        .args(["-USR1", &dbg.pid().expect("pid").to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let stop = dbg.command("g").expect("run");
    // Default disposition kills the process, so the stop is the death, not the breakpoint.
    assert!(stop.contains("signal (10)"), "{stop}");
    assert!(stop.contains("rip 0x0"), "{stop}");
    assert!(!stop.contains(&format!("{next:#x}")), "{stop}");
}

fn stopped_on_usr1() -> (oliverdbg::Debugger, Bomb, u64) {
    let dbg = fresh();
    let launched = dbg.launch(&sighand(), &[]).expect("launch");
    let bomb = Bomb::arm(launched.pid);
    dbg.set_blocking(true);
    let park = dbg.symbol("park").expect("park");
    let stop = run_until(&dbg, park);
    assert_eq!(stop.rip, park);
    dbg.command(&format!("bc {park:x}")).expect("clear park");
    dbg.command("signal 10 stop").expect("policy");
    let status = std::process::Command::new("kill")
        .args(["-USR1", &dbg.pid().expect("pid").to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("signal (10)"), "{stop}");
    let handler = dbg.symbol("on_usr1").expect("handler");
    (dbg, bomb, handler)
}

#[test]
fn step_into_a_pending_signal_enters_the_handler() {
    let (dbg, _bomb, handler) = stopped_on_usr1();
    let interrupted = dbg.stop().expect("signal").rip;
    assert_ne!(interrupted, handler, "already in the handler");
    let stop = dbg.command("step").expect("step");
    assert!(stop.contains(&format!("{handler:#x}")), "{stop}");
    assert_eq!(dbg.stop().expect("handler").rip, handler);
}

#[test]
fn step_over_a_pending_signal_enters_the_handler() {
    let (dbg, _bomb, handler) = stopped_on_usr1();
    let stop = dbg.command("stepover").expect("stepover");
    assert!(stop.contains(&format!("{handler:#x}")), "{stop}");
    assert_eq!(dbg.stop().expect("handler").rip, handler);
}

#[test]
fn a_swallowed_signal_is_not_entered_by_step() {
    let (dbg, _bomb, handler) = stopped_on_usr1();
    let swallowed = dbg.command("signal swallow").expect("swallow");
    assert!(swallowed.contains("signal"), "{swallowed}");
    assert!(!swallowed.contains("no pending"), "{swallowed}");
    dbg.command("step").expect("step");
    let rip = dbg.stop().expect("step").rip;
    assert_ne!(rip, handler, "step entered the handler after swallow");
    let hits = dbg.symbol("hits").expect("hits");
    assert_eq!(u32_at(&dbg, hits), 0, "handler ran after swallow");
}

#[test]
fn a_code_patch_is_listed_written_and_kept_across_restart() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let orig = dbg.read_mem(hit, 1).expect("orig")[0];
    let patched = orig ^ 0x90;
    dbg.command(&format!("eb {hit:x} {patched:02x}")).expect("eb");
    let diff = dbg.command("filediff").expect("diff");
    assert!(diff.contains(&format!("{hit:#x}")), "{diff}");
    let out = std::env::temp_dir().join(format!("oliverdbg-patch-{}.elf", dbg.pid().expect("pid")));
    dbg.command(&format!("patchfile {}", out.display())).expect("patchfile");
    let file = std::fs::read(&out).expect("elf");
    let _ = std::fs::remove_file(&out);
    let off = diff
        .lines()
        .find(|line| line.contains(&format!("{hit:#x}")))
        .and_then(|line| line.split("off ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .expect(&diff);
    let off = u64::from_str_radix(off.trim_start_matches("0x"), 16).expect(off);
    assert_eq!(file[off as usize], patched);
    let old = dbg.pid().expect("pid");
    dbg.command("restart").expect("restart");
    assert_ne!(dbg.pid().expect("new"), old);
    let _bomb2 = Bomb::arm(dbg.pid().expect("new"));
    let hit2 = dbg.symbol("hit").expect("hit after");
    assert_eq!(dbg.read_mem(hit2, 1).expect("patched")[0], patched);
}

#[test]
fn undoing_one_patch_restores_its_bytes_and_keeps_a_later_patch() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let later = hit + 1;
    let orig_hit = dbg.read_mem(hit, 1).expect("hit")[0];
    let orig_later = dbg.read_mem(later, 1).expect("later")[0];
    let patch_hit = orig_hit ^ 0x5a;
    let patch_later = orig_later ^ 0xa5;
    dbg.command(&format!("eb {hit:x} {patch_hit:02x}")).expect("first");
    dbg.command(&format!("eb {later:x} {patch_later:02x}")).expect("second");
    let listed = dbg.command("patches").expect("patches");
    assert!(listed.contains(&format!("{orig_hit:02x} -> {patch_hit:02x}")), "{listed}");
    assert!(listed.contains(&format!("{orig_later:02x} -> {patch_later:02x}")), "{listed}");
    let undone = dbg.command(&format!("restore {hit:x}")).expect("restore one");
    assert!(undone.contains(&format!("{hit:#x}")), "{undone}");
    assert_eq!(dbg.read_mem(hit, 1).expect("restored")[0], orig_hit);
    assert_eq!(dbg.read_mem(later, 1).expect("kept")[0], patch_later);
    let left = dbg.command("patches").expect("left");
    assert!(!left.contains(&format!("{hit:#x}")), "{left}");
    assert!(left.contains(&format!("{later:#x}")), "{left}");
    assert!(left.contains(&format!("{orig_later:02x} -> {patch_later:02x}")), "{left}");
}

#[test]
fn trace_row_can_be_found_and_its_registers_restored() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let box_addr = dbg.symbol("box").expect("box");
    let before = dbg.read_mem(box_addr, 4).expect("box");
    dbg.command("set rax 0x1111").expect("set");
    dbg.command("trace 1").expect("trace");
    dbg.command("set rax 0x2222").expect("change");
    let rows = dbg.trace_lines();
    let index = rows.len() - 1;
    let addr = rows[index].split_whitespace().next().expect("addr");
    let found = dbg.command(&format!("tracefind {addr}")).expect("find");
    assert!(found.contains(addr), "{found}");
    dbg.command(&format!("traceload {index}")).expect("load");
    assert_eq!(dbg.eval("rax").expect("rax"), 0x1111);
    assert_eq!(dbg.read_mem(box_addr, 4).expect("box after"), before);
}

#[test]
fn spin_back_graph_has_arrows_and_the_listing_saves() {
    let (dbg, _bomb) = launched();
    let listing = dbg.command("u spin_back 8").expect("u");
    assert!(listing.contains("arrow back"), "{listing}");
    assert!(listing.contains("loop "), "{listing}");
    let graph = dbg.command("graph spin_back").expect("graph");
    assert!(graph.contains("pos "), "{graph}");
    assert!(graph.contains("edge "), "{graph}");
    assert!(graph.contains("->"), "{graph}");
    let mut blocks: Vec<(u64, Vec<u64>)> = Vec::new();
    for line in graph.lines() {
        if let Some(rest) = line.strip_prefix("block ") {
            let leader = u64::from_str_radix(
                rest.split_whitespace().next().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .expect(line);
            blocks.push((leader, Vec::new()));
        } else if let Some((addr, _)) = line.split_once("  ") {
            if let Some(current) = blocks.last_mut() {
                if let Ok(ip) = u64::from_str_radix(addr.trim().trim_start_matches("0x"), 16) {
                    current.1.push(ip);
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    for (leader, insns) in &blocks {
        assert_eq!(insns.first().copied(), Some(*leader), "block does not start at its leader\n{graph}");
        for ip in insns {
            assert!(seen.insert(*ip), "instruction {ip:#x} is in more than one block\n{graph}");
        }
    }
    let target_text = listing
        .split("arrow back ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect(&listing);
    let target = u64::from_str_radix(target_text.trim_start_matches("0x"), 16).expect(target_text);
    assert!(
        blocks.iter().any(|(leader, _)| *leader == target),
        "jump target {target:#x} is not a block leader\n{graph}"
    );
    assert!(
        !blocks[0].1.contains(&target) || blocks[0].0 == target,
        "entry block contains the interior target {target:#x}\n{graph}"
    );
    assert_eq!(graph.lines().filter(|line| line.contains("jne") || line.contains("jnz")).count(), 1, "{graph}");
    let backward = graph.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix("edge ") else { return false };
        let Some((from, to)) = rest.split_once(" -> ") else { return false };
        let Ok(from) = u64::from_str_radix(from.trim_start_matches("0x"), 16) else { return false };
        let Ok(to) = u64::from_str_radix(to.trim_start_matches("0x"), 16) else { return false };
        to <= from
    });
    assert!(backward, "spin_back lost its backward edge\n{graph}");
    let path = std::env::temp_dir().join(format!("oliverdbg-listing-{}.txt", dbg.pid().expect("pid")));
    dbg.command(&format!("listing save {} spin_back", path.display())).expect("save");
    let saved = std::fs::read_to_string(&path).expect("file");
    let _ = std::fs::remove_file(&path);
    assert!(saved.contains("arrow back"), "{saved}");
    assert!(saved.contains("loop "), "{saved}");
}

#[test]
fn spin_back_lists_its_loop_span() {
    let (dbg, _bomb) = launched();
    let text = dbg.command("u spin_back 8").expect("disasm");
    let line = text.lines().find(|line| line.contains("loop 0x")).expect(&text);
    let start = line.split("loop ").nth(1).and_then(|s| s.split('-').next()).expect(line);
    let end = line.split('-').nth(1).and_then(|s| s.split_whitespace().next()).expect(line);
    let start = u64::from_str_radix(start.trim_start_matches("0x"), 16).expect(start);
    let end = u64::from_str_radix(end.trim_start_matches("0x"), 16).expect(end);
    assert!(start < end, "{line}");
    assert!(line.contains("jne") || line.contains("jnz"), "{line}");
}

#[test]
fn command_prefix_runs_a_unique_name_and_lists_an_ambiguous_one() {
    let dbg = fresh();
    let text = dbg.command("profi").expect("profile");
    assert!(text.contains("no profile"), "{text}");
    let err = dbg.command("b").expect_err("ambiguous");
    let err = err.to_string();
    assert!(err.contains("ambiguous") && err.contains("bp") && err.contains("bl"), "{err}");
    assert!(dbg.breakpoints().is_empty());
}

#[test]
fn main_instructions_reassemble_to_the_same_bytes() {
    let (dbg, _bomb) = launched();
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 64).expect("disasm");
    let mut saw = 0;
    for row in &rows {
        if row.addr != main && !row.label.is_empty() {
            break;
        }
        if row.text.starts_with("db ") {
            continue;
        }
        let got = oliverdbg::asmtext::assemble_line(&row.text, row.addr)
            .unwrap_or_else(|e| panic!("{} at {:#x}: {e}", row.text, row.addr));
        let expect: Vec<u8> = row
            .bytes
            .split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).expect(b))
            .collect();
        assert_eq!(got, expect, "{} at {:#x}", row.text, row.addr);
        saw += 1;
    }
    assert!(saw > 8, "{saw}");
}

#[test]
fn fpu_prints_the_decoded_80_bit_float() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    dbg.command(&format!("bp {main:x}")).expect("bp main");
    dbg.command("g").expect("run to main");
    let page = dbg.map_alloc(0x1000).expect("alloc");
    let one = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x3f];
    dbg.write_mem(page, &one, false).expect("f80");
    // fld tbyte ptr [rax]
    dbg.write_mem(page + 16, &[0xdb, 0x28], false).expect("fld");
    dbg.map_prot(page, "rwx").expect("prot");
    dbg.set_reg("rax", page).expect("rax");
    dbg.set_reg("rip", page + 16).expect("rip");
    dbg.command("step").expect("step");
    let fpu = dbg.command("fpu").expect("fpu");
    let line = fpu
        .lines()
        .find(|line| line.contains("80bit 0000000000000080ff3f"))
        .unwrap_or_else(|| panic!("no ST slot held the 80-bit 1.0:\n{fpu}"));
    assert!(
        line.contains("80bit 0000000000000080ff3f  1  mm"),
        "fpu did not print the float beside the bytes: {line}\n{fpu}"
    );
    assert!(fpu.contains("fcw ") && fpu.contains("fsw ") && fpu.contains("ftw "), "{fpu}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("decoded float"), "{help}");
}

#[test]
fn st0_and_mm0_read_back_the_same_low_bytes() {
    let (dbg, _bomb) = launched();
    dbg.command("set st0 0x1122334455667788").expect("set");
    assert_eq!(dbg.eval("st0").expect("st0"), 0x1122334455667788);
    assert_eq!(dbg.eval("mm0").expect("mm0"), 0x1122334455667788);
    assert_eq!(dbg.eval("st7").expect("st7"), 0);
    let text = dbg.command("fpu").expect("fpu");
    assert!(text.contains("st0") && text.contains("mm0") && text.contains("st7"), "{text}");
}

#[test]
fn log_save_writes_the_log_file() {
    let (dbg, _bomb) = launched();
    let path = std::env::temp_dir().join(format!("oliverdbg-log-{}.txt", dbg.pid().expect("pid")));
    let wrote = dbg.command(&format!("log save {}", path.display())).expect("save");
    let text = std::fs::read_to_string(&path).expect("read");
    let _ = std::fs::remove_file(&path);
    assert!(wrote.contains("wrote"), "{wrote}");
    assert_eq!(text, dbg.log().join("\n"));
    assert!(!text.is_empty(), "{text}");
}

#[test]
fn trace_stops_when_execution_enters_a_range_or_matches_an_instruction() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let nfp = dbg.symbol("nfp").expect("nfp");
    let code = dbg.disasm(nfp, 12).expect("nfp");
    let ret_at = code.iter().position(|row| row.text.starts_with("ret")).expect("ret");
    assert!(ret_at >= 3, "{:?}", code.iter().map(|row| &row.text).collect::<Vec<_>>());
    let steps = ret_at as u32;

    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("rip");
    let stop = dbg
        .command(&format!("trace {steps} range 0x{:x} 0x{:x}", code[2].addr, code[ret_at].addr))
        .expect("range");
    assert!(stop.contains("step"), "{stop}");
    let rip = dbg.eval("rip").expect("rip");
    assert!(rip >= code[2].addr && rip < code[ret_at].addr, "range stop {rip:#x}");
    assert!(dbg.trace_lines().len() < steps as usize, "{:?}", dbg.trace_lines());
    assert!(
        dbg.trace_lines().iter().any(|row| trace_addr(row) < code[2].addr),
        "{:?}",
        dbg.trace_lines()
    );

    let needle = code[1..ret_at]
        .iter()
        .map(|row| row.text.split_whitespace().next().unwrap_or("").to_string())
        .find(|word| !word.is_empty() && word != code[1].text.split_whitespace().next().unwrap_or(""))
        .unwrap_or_else(|| "ret".into());
    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("rip");
    let stop = dbg.command(&format!("trace {steps} text {needle}")).expect("text");
    assert!(stop.contains("step"), "{stop}");
    let landed = dbg.disasm(dbg.eval("rip").expect("rip"), 1).expect("insn");
    assert!(
        landed[0].text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()),
        "{}",
        landed[0].text
    );
    assert!(
        dbg.trace_lines().iter().any(|row| !trace_insn(row).to_ascii_lowercase().contains(&needle.to_ascii_lowercase())),
        "{:?}",
        dbg.trace_lines()
    );
}

#[test]
fn browsing_a_trace_row_shows_its_registers_and_leaves_the_process() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("set rax 0x1111").expect("set");
    dbg.command("trace 2").expect("trace");
    let rows = dbg.trace_lines();
    assert!(rows.len() >= 2, "{rows:?}");
    let shown = dbg.command("traceview 0").expect("view");
    assert!(shown.contains("trace row 0"), "{shown}");
    let browsed = dbg
        .registers()
        .expect("regs")
        .into_iter()
        .find(|row| row.name == "rax")
        .expect("rax")
        .value;
    let browsed_rip = dbg
        .registers()
        .expect("regs")
        .into_iter()
        .find(|row| row.name == "rip")
        .expect("rip")
        .value;
    assert_eq!(browsed_rip, trace_addr(&rows[0]), "{shown}");
    let listed = dbg.command("regs").expect("regs");
    assert!(listed.contains("trace row 0"), "{listed}");
    assert!(listed.contains(&format!("{browsed:x}")), "{listed}");
    dbg.command("set rax 0x2222").expect("change");
    let again = dbg.command("traceview 0").expect("view again");
    assert!(again.contains(&format!("rax {browsed:#x}")) || again.contains("trace row 0"), "{again}");
    assert_eq!(
        dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value,
        browsed
    );
    assert_eq!(dbg.eval("rax").expect("live rax"), 0x2222);
    dbg.command("traceview off").expect("off");
    assert_eq!(
        dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value,
        0x2222
    );
}

#[test]
fn trace_stops_when_rax_holds_the_wide_constant() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let wide = dbg.symbol("wide").expect("wide");
    let stop = run_until(&dbg, wide);
    assert_eq!(stop.rip, wide);
    let stop = dbg
        .command("trace 40 if rax==0x1122334455667788")
        .expect("trace");
    assert!(stop.contains("step"), "{stop}");
    assert_eq!(dbg.eval("rax").expect("rax"), 0x1122334455667788);
    assert!(dbg.trace_lines().len() < 40, "{}", dbg.trace_lines().len());
}

#[test]
fn profile_lists_stepped_instructions_by_hits() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("ai 3").expect("ai");
    let text = dbg.command("profile").expect("profile");
    assert!(
        text.lines().any(|line| line.split_whitespace().nth(1) == Some("1")),
        "{text}"
    );
}

#[test]
fn names_hit_is_found_from_the_loader() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let text = dbg.command("names hit").expect("names");
    assert!(text.contains(&format!("{hit:#x}")), "{text}");
    assert!(text.contains("hit"), "{text}");
    let missing = dbg.command("names not-a-real-symbol").expect("empty");
    assert_eq!(missing, "no names");
}

#[test]
fn log_breakpoint_records_the_box_value() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let box_addr = dbg.symbol("box").expect("box");
    dbg.command("bplog hit box={box} mem={[box]} hits={hits}").expect("bplog");
    dbg.command("bp loop.c:66").expect("stop at usleep");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    let log = dbg.log().join("\n");
    assert!(log.contains(&format!("box={box_addr:#x}")), "{log}");
    assert!(log.contains("mem=0x") && log.contains("11223344"), "{log}");
    assert!(log.contains("hits=0x1"), "{log}");
}

#[test]
fn log_breakpoint_records_decoded_arguments_and_the_return() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let hit = dbg.symbol("hit").expect("hit");
    let rows = dbg.disasm(main, 160).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call");
    dbg.command(&format!("bplog {:x} args ret", call.addr)).expect("bplog");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("args"), "{list}");
    assert!(list.contains("ret"), "{list}");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    dbg.command("g").expect("stop at hit before usleep");
    let stop = dbg.command("g").expect("run through usleep");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let log = dbg.log().join("\n");
    assert!(log.contains("usleep(usec=0x4e20)"), "{log}");
    assert!(log.contains("usleep returned 0x0"), "{log}");
}

#[test]
fn argument_log_waits_for_the_condition() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let hit = dbg.symbol("hit").expect("hit");
    let rows = dbg.disasm(main, 160).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call")
        .addr;
    dbg.command(&format!("bplog {call:x} args ret if hits == 2")).expect("bplog");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    dbg.command("g").expect("hit before the first usleep");
    dbg.command("g").expect("first usleep, condition false");
    let first = dbg.log().join("\n");
    assert!(!first.contains("usleep(usec=0x4e20)"), "{first}");
    assert!(!first.contains("usleep returned"), "{first}");
    dbg.command("g").expect("second usleep");
    let log = dbg.log().join("\n");
    assert!(log.contains("usleep(usec=0x4e20)"), "{log}");
    assert!(log.contains("usleep returned 0x0"), "{log}");
}

#[test]
fn call_log_flags_survive_restart() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 160).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call")
        .addr;
    dbg.command(&format!("bplog {call:x} args ret")).expect("bplog");
    dbg.command("restart").expect("restart");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("args"), "{list}");
    assert!(list.contains("ret"), "{list}");
}

#[test]
fn trace_over_usleep_lands_on_the_next_instruction() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let rows = dbg.disasm(main, 160).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call");
    let next = rows
        .iter()
        .find(|row| row.addr > call.addr)
        .expect("instruction after the call")
        .addr;
    let stop = run_until(&dbg, call.addr);
    assert_eq!(stop.rip, call.addr);
    dbg.command("trace over 1").expect("trace over");
    assert_eq!(dbg.stop().expect("stop").rip, next);
}

#[test]
fn trace_records_the_register_wide_writes() {
    let (dbg, _bomb) = launched();
    let wide = dbg.symbol("wide").expect("wide");
    // Step past the compiler's prologue and the load of the constant.
    let load = dbg
        .disasm(wide, 24)
        .expect("disasm wide")
        .iter()
        .position(|row| row.text.to_ascii_lowercase().contains("1122334455667788"))
        .expect("load of the constant");
    let stop = run_until(&dbg, wide);
    assert_eq!(stop.rip, wide);
    dbg.begin(Resume::Trace(load as u32 + 2)).expect("trace");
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
    let hit = rows.iter().any(|row| row.comment.contains("usleep(usec"));
    assert!(hit, "no usleep prototype in comments");
    let hit = rows.iter().any(|row| row.comment.contains("pthread_create("));
    assert!(hit, "no pthread_create prototype in comments");
}

#[test]
fn stopped_call_shows_decoded_argument_values() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let call = dbg
        .disasm(main, 160)
        .expect("disasm")
        .into_iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("usleep call");
    assert!(call.comment.contains("usleep(usec"), "{:?}", call.comment);
    let stop = run_until(&dbg, call.addr);
    assert_eq!(stop.rip, call.addr);
    let row = dbg.disasm(call.addr, 1).expect("at call").remove(0);
    assert!(row.comment.contains("usleep(usec=0x4e20)"), "{:?}", row.comment);
    let text = dbg.command("explain").expect("explain");
    assert!(text.contains("usleep(usec=0x4e20)"), "{text}");

    // An indirect call at this stop uses the resolved target. Away from the
    // instruction the register is not that call's target, so the comment stays
    // the name-only fallback.
    let target = call.branch.expect("usleep target");
    let page = dbg.map_alloc(0x1000).expect("page");
    dbg.command(&format!("asm {page:x} call rax")).expect("asm");
    let away = dbg.disasm(page, 1).expect("away");
    assert!(away[0].comment.contains("Arg1"), "{:?}", away[0].comment);
    dbg.set_reg("rax", target).expect("rax");
    dbg.set_reg("rdi", 0x4e20).expect("rdi");
    dbg.set_reg("rip", page).expect("rip");
    let indirect = dbg.disasm(page, 1).expect("indirect");
    assert!(
        indirect[0].comment.contains("usleep(usec=0x4e20)"),
        "{:?}",
        indirect[0].comment
    );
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
fn decompile_nfp_shows_a_patched_immediate() {
    let (dbg, _bomb) = launched();
    let nfp = dbg.symbol("nfp").expect("nfp");
    let rows = dbg.disasm(nfp, 8).expect("disasm");
    let add = rows.iter().find(|row| row.text.starts_with("add ") && row.text.ends_with(",7")).expect("add 7");
    let len = add.bytes.split_whitespace().count();
    let raw = dbg.read_mem(add.addr, len).expect("bytes");
    let off = raw.iter().position(|byte| *byte == 7).expect("immediate 7");
    let at = add.addr + off as u64;
    dbg.command(&format!("eb {at:x} 09")).expect("patch");
    let diff = dbg.command("filediff").expect("diff");
    let file_off = diff
        .lines()
        .find(|line| line.contains(&format!("{at:#x}")))
        .and_then(|line| line.split("off ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .expect(&diff);
    let file_off = usize::from_str_radix(file_off.trim_start_matches("0x"), 16).expect(file_off);

    // Ghidra reads a file, so the file prepared for it must hold the patch.
    // This holds whether or not Ghidra is installed.
    let req = dbg.decompile_request("nfp").expect("decompile request");
    assert_eq!(req.ghidra_query, "nfp");
    assert_eq!(std::fs::read(fixture()).expect("fixture")[file_off], 7);
    assert_eq!(std::fs::read(&req.path).expect("image for Ghidra")[file_off], 9);

    let text = match dbg.command("dec nfp") {
        Ok(text) => text,
        Err(e) => {
            assert!(oliverdbg::decomp::ghidra_root().is_none(), "dec of the patched bytes: {e}");
            assert!(e.to_string().contains("not installed"), "{e}");
            return;
        }
    };
    let imms = addition_immediates(&text);
    assert!(imms.contains(&9), "decompiled add is not the patched 9: {imms:?}\n{text}");
    assert!(!imms.contains(&7), "decompiled add is still the file immediate 7: {imms:?}\n{text}");
}

/// Immediates of additions in the decompiled C, ignoring the address column.
fn addition_immediates(text: &str) -> Vec<u64> {
    let mut found = Vec::new();
    for line in text.lines() {
        let code = match line.split_once(' ') {
            Some((addr, rest)) if addr.starts_with("0x") => rest,
            _ => line,
        };
        let mut rest = code;
        while let Some(index) = rest.find('+') {
            let after = rest[index + 1..].trim_start();
            let (digits, radix) = if let Some(hex) = after.strip_prefix("0x").or_else(|| after.strip_prefix("0X")) {
                (hex, 16)
            } else {
                (after, 10)
            };
            let token: String = digits
                .chars()
                .take_while(|c| c.is_ascii_hexdigit() && (radix == 16 || c.is_ascii_digit()))
                .collect();
            if !token.is_empty() {
                if let Ok(value) = u64::from_str_radix(&token, radix) {
                    found.push(value);
                }
            }
            rest = &rest[index + 1..];
        }
    }
    found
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
fn analysis_covers_switches_limits_refs_and_a_signature() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let limits = dbg.command(&format!("limits {hit:x}")).expect("limits");
    let mut parts = limits.split_whitespace();
    let start = u64::from_str_radix(parts.next().unwrap().trim_start_matches("0x"), 16).unwrap();
    let end = u64::from_str_radix(parts.next().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_eq!(start, hit, "{limits}");
    let ret = dbg.disasm(hit, 16).unwrap().into_iter().find(|row| row.text.starts_with("ret")).expect("ret");
    assert!(ret.addr >= start && ret.addr < end, "{limits} ret {:#x}", ret.addr);
    let report = dbg.command("analyze").expect("analyze");
    assert!(report.contains("recursive") && report.contains("recur"), "{report}");
    let swb = dbg.symbol("swbyte").expect("swbyte");
    let jmp = dbg.disasm(swb, 40).unwrap().into_iter().find(|row| row.text.starts_with("jmp")).expect("jmp");
    let cases = dbg.names("case_");
    let from_jmp = cases.iter().filter(|name| dbg.xrefs(name.addr).contains(&jmp.addr)).count();
    assert!(from_jmp >= 3, "byte table cases {from_jmp}\n{report}");
    let use_hit = dbg.symbol("use_hit").unwrap();
    let listing = dbg.command(&format!("u {use_hit:x} 12")).unwrap();
    assert!(listing.contains("offset hit"), "{listing}");
    let tree = dbg.command("calltree main").unwrap();
    assert!(tree.contains("parent") && tree.contains("leaf"), "{tree}");
    dbg.command(&format!("refs keep {hit:x}")).unwrap();
    let refs = dbg.command("refs").unwrap();
    assert!(refs.contains("code ") && refs.contains("const "), "{refs}");
    let close = dbg.disasm(dbg.symbol("cycle_extra").unwrap(), 24).unwrap();
    assert!(close.iter().any(|row| row.comment.contains("dlclose(handle)")), "{close:?}");
    let sig = dbg.command("sig").unwrap();
    assert!(!sig.contains("dec_ecx"), "{sig}");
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
    let dbg = fresh();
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
fn typed_condition_stops_on_a_negative_byte() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").expect("box");
    dbg.command(&format!("eb {box_addr:x} ff")).expect("write");
    assert_eq!(dbg.command("eval sbyte [box]").expect("eval"), "-0x1");
    assert_eq!(dbg.command("eval sbyte [box] < 0").expect("cmp"), "0x1");
    assert_eq!(dbg.command("eval byte [box] < 0").expect("unsigned"), "0x0");
    dbg.command("bp hit if sbyte [box] < 0").expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("sbyte [box] < 0"), "{list}");
}

#[test]
fn breakpoint_logs_and_stops_on_the_same_hit() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command("bp hit log seen={hits} box={[box]} if hits == 2").expect("bp");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains("hits == 2"), "{list}");
    assert!(list.contains("log seen={hits}"), "{list}");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let bp = dbg.breakpoints().into_iter().find(|bp| bp.addr == hit).expect("bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
    assert_eq!(bp.condition, "hits == 2");
    assert!(bp.log.contains("seen={hits}"), "{bp:?}");
    let log = dbg.log().join("\n");
    assert!(log.contains("seen=0x2"), "{log}");
    assert!(log.contains("box=0x"), "{log}");
    assert!(!log.contains("seen=0x1"), "{log}");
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
    let dbg = fresh();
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
fn every_breakpoint_can_be_disabled_and_cleared() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let leaf = dbg.symbol("leaf").expect("leaf");
    dbg.set_soft_bp(hit).expect("bp hit");
    dbg.set_soft_bp(leaf).expect("bp leaf");
    let disabled = dbg.command("bd *").expect("bd");
    assert!(disabled.contains("disabled 2"), "{disabled}");
    assert!(dbg.breakpoints().iter().all(|bp| !bp.enabled));
    let enabled = dbg.command("be *").expect("be");
    assert!(enabled.contains("enabled 2"), "{enabled}");
    assert!(dbg.breakpoints().iter().all(|bp| bp.enabled));
    let cleared = dbg.command("bc *").expect("bc");
    assert!(cleared.contains("cleared 2"), "{cleared}");
    assert!(dbg.breakpoints().is_empty());
}

#[test]
fn attach_to_the_current_pid_does_not_call_ptrace_again() {
    let (dbg, _bomb) = launched();
    let pid = dbg.pid().expect("pid");
    let text = dbg.command(&format!("attach {pid}")).expect("attach");
    assert!(text.contains("already debugging"), "{text}");
    assert!(matches!(dbg.stop().unwrap().reason, StopReason::Entry));
}

#[test]
fn session_note_survives_save_and_load() {
    let (dbg, _bomb) = launched();
    dbg.command("note kept across save").expect("set");
    let path = std::env::temp_dir().join(format!("oliverdbg-note-{}.json", dbg.pid().expect("pid")));
    dbg.command(&format!("session save {}", path.display())).expect("save");
    dbg.command("note replaced").expect("replace");
    dbg.command(&format!("session load {}", path.display())).expect("load");
    let _ = std::fs::remove_file(&path);
    assert_eq!(dbg.command("note").expect("note"), "kept across save");
}

#[test]
fn a_second_session_restores_the_saved_breakpoint_and_comment() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("oliverdbg-auto-session-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("session dir");
    {
        let dbg = Debugger::new();
        dbg.set_session_dir(&dir);
        let stop = dbg
            .command(&format!("launch {}", fixture().display()))
            .expect("launch");
        let _bomb = Bomb::arm(dbg.pid().expect("pid"));
        assert!(stop.contains("rip"), "{stop}");
        let hit = dbg.symbol("hit").expect("hit");
        dbg.command(&format!("bp {hit:x}")).expect("bp");
        dbg.command(&format!("comment {hit:x} kept across sessions")).expect("comment");
        dbg.command(&format!("label {hit:x} sessionmark")).expect("label");
        dbg.command("note second open").expect("note");
        dbg.command("kill").expect("kill");
    }
    let dbg = Debugger::new();
    dbg.set_session_dir(&dir);
    let stop = dbg
        .command(&format!("launch {}", fixture().display()))
        .expect("relaunch");
    let _bomb = Bomb::arm(dbg.pid().expect("pid"));
    assert!(stop.contains("rip"), "{stop}");
    let restored = dbg.symbol("hit").expect("hit");
    assert!(
        dbg.breakpoints().iter().any(|bp| bp.addr == restored),
        "breakpoint was not restored: {:?}",
        dbg.breakpoints()
    );
    let row = dbg.disasm(restored, 1).expect("disasm").remove(0);
    assert!(row.comment.contains("kept across sessions"), "{:?}", row.comment);
    assert_eq!(row.label, "sessionmark", "{row:?}");
    assert_eq!(dbg.command("note").expect("note"), "second open");
    let list = dbg.command("bl").expect("bl");
    assert!(list.contains(&dbg.loc(restored)), "{list}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn findwrite_logs_the_store_and_continues_until_the_cap() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let box_addr = dbg.symbol("box").expect("box");
    dbg.command(&format!("findwrite {box_addr:x} 3")).expect("findwrite");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert_eq!(u32_at(&dbg, box_addr), 0x11223344 + 3, "{stop}");
    let logs: Vec<_> = dbg
        .log()
        .into_iter()
        .filter(|line| line.starts_with("write ") && line.contains(&format!("{box_addr:#x}")))
        .collect();
    assert_eq!(logs.len(), 3, "{logs:?}");
    assert!(logs.iter().all(|line| line.contains(" by ")), "{logs:?}");
}

#[test]
fn findaccess_logs_and_continues_until_the_cap() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let box_addr = dbg.symbol("box").expect("box");
    dbg.command(&format!("findaccess {box_addr:x} 4")).expect("findaccess");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(u32_at(&dbg, box_addr) > 0x11223344, "{stop}");
    let logs: Vec<_> = dbg
        .log()
        .into_iter()
        .filter(|line| line.starts_with("access ") && line.contains(&format!("{box_addr:#x}")))
        .collect();
    assert_eq!(logs.len(), 4, "{logs:?}");
}

#[test]
fn allocated_page_can_be_written_protected_and_run_as_a_thread() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp");
    dbg.command("g").expect("hit");
    dbg.command("bc *").expect("clear");
    let text = dbg.command("mapalloc 1000").expect("alloc");
    let page = u64::from_str_radix(text.trim_start_matches("0x"), 16).expect(&text);
    dbg.write_mem(page, &[0x11, 0x22, 0x33, 0x44], false).expect("write");
    assert_eq!(dbg.read_mem(page, 4).expect("read"), vec![0x11, 0x22, 0x33, 0x44]);
    dbg.write_mem(page, &[0xeb, 0xfe], false).expect("stub");
    dbg.command(&format!("mapprot {page:x} rwx")).expect("prot");
    let maps = dbg.command("maps").expect("maps");
    assert!(
        maps.lines().any(|line| line.contains(&format!("{page:016x}")) && line.contains("rwx")),
        "{maps}"
    );
    let started = dbg.command(&format!("threadstart {page:x}")).expect("thread");
    let tid: i32 = started.split_whitespace().nth(1).expect(&started).parse().expect(&started);
    dbg.command(&format!("thread {tid}")).expect("select");
    let rip = dbg
        .registers()
        .expect("regs")
        .into_iter()
        .find(|row| row.name == "rip")
        .expect("rip")
        .value;
    assert!((page..page + 0x1000).contains(&rip), "rip {rip:#x} page {page:#x} {started}");
    assert!(dbg.threads().iter().any(|thread| thread.tid == tid));
}

#[test]
fn debuglink_resolves_a_symbol_the_stripped_file_omits() {
    let path = PathBuf::from(env!("OUT_DIR")).join("note");
    let nm = std::process::Command::new("nm").arg(&path).output().expect("nm");
    let listed = String::from_utf8_lossy(&nm.stdout);
    assert!(
        !listed.split_whitespace().any(|word| word == "debug_note"),
        "{listed}"
    );
    let dbg = fresh();
    let stop = dbg.launch(&path, &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    let addr = dbg.symbol("debug_note").expect("symbol");
    let line = dbg.source_line(addr).unwrap_or_default();
    assert!(line.contains("note.c"), "{line} at {addr:#x}");
}

static DEBUGINFOD_ENV: Mutex<()> = Mutex::new(());

fn debuginfod_lock() -> MutexGuard<'static, ()> {
    DEBUGINFOD_ENV.lock().unwrap_or_else(|poison| poison.into_inner())
}

struct DebuginfodEnv {
    _guard: MutexGuard<'static, ()>,
    urls: Option<std::ffi::OsString>,
    cache: Option<std::ffi::OsString>,
}

impl DebuginfodEnv {
    fn hold() -> Self {
        Self {
            _guard: debuginfod_lock(),
            urls: std::env::var_os("DEBUGINFOD_URLS"),
            cache: std::env::var_os("DEBUGINFOD_CACHE_PATH"),
        }
    }

    fn set_urls(&self, urls: Option<&str>) {
        unsafe {
            match urls {
                Some(value) => std::env::set_var("DEBUGINFOD_URLS", value),
                None => std::env::remove_var("DEBUGINFOD_URLS"),
            }
        }
    }

    fn set_cache(&self, path: &std::path::Path) {
        unsafe {
            std::env::set_var("DEBUGINFOD_CACHE_PATH", path);
        }
    }
}

impl Drop for DebuginfodEnv {
    fn drop(&mut self) {
        unsafe {
            match &self.urls {
                Some(value) => std::env::set_var("DEBUGINFOD_URLS", value),
                None => std::env::remove_var("DEBUGINFOD_URLS"),
            }
            match &self.cache {
                Some(value) => std::env::set_var("DEBUGINFOD_CACHE_PATH", value),
                None => std::env::remove_var("DEBUGINFOD_CACHE_PATH"),
            }
        }
    }
}

struct LoopbackDebuginfod {
    url: String,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LoopbackDebuginfod {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn serve_debuginfod(expect_id: &str, body: Vec<u8>) -> LoopbackDebuginfod {
    let listener = TcpListener::bind("127.0.0.1:0").expect("debuginfod bind");
    listener.set_nonblocking(true).expect("debuginfod nonblock");
    let addr = listener.local_addr().expect("debuginfod addr");
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let want = format!("/buildid/{expect_id}/debuginfo");
    let join = std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        match stream.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                                if buf.len() > 8192 {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&buf);
                    let path = text.split_whitespace().nth(1).unwrap_or("");
                    let response = if path == want {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&body);
                        out
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    };
                    let _ = stream.write_all(&response);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    LoopbackDebuginfod {
        url: format!("http://{addr}"),
        stop,
        join: Some(join),
    }
}

fn gnu_build_id_hex(path: &std::path::Path) -> String {
    let output = std::process::Command::new("readelf")
        .args(["-n"])
        .arg(path)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let line = line.trim();
        if let Some(id) = line.strip_prefix("Build ID:") {
            return id.trim().to_ascii_lowercase();
        }
    }
    panic!("no GNU build-id in {}", path.display());
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect(&text[i..i + 2]))
        .collect()
}

#[test]
fn buildid_resolves_a_symbol_the_stripped_file_omits() {
    let env = DebuginfodEnv::hold();
    env.set_urls(None);
    let path = buildid_bin();
    let nm = std::process::Command::new("nm").arg(&path).output().expect("nm");
    let listed = String::from_utf8_lossy(&nm.stdout);
    assert!(
        !listed.split_whitespace().any(|word| word == "buildid_note"),
        "{listed}"
    );
    let sections = std::process::Command::new("readelf")
        .args(["-S"])
        .arg(&path)
        .output()
        .expect("readelf");
    let section_text = String::from_utf8_lossy(&sections.stdout);
    assert!(
        !section_text.contains(".gnu_debuglink"),
        "stripped fixture should not carry a debuglink:\n{section_text}"
    );
    let id = gnu_build_id_hex(&path);
    let planted = PathBuf::from(env!("OUT_DIR"))
        .join(".build-id")
        .join(&id[..2])
        .join(format!("{}.debug", &id[2..]));
    assert!(planted.is_file(), "debug file missing at {}", planted.display());
    assert!(
        !PathBuf::from(env!("OUT_DIR")).join("buildid.debug").exists(),
        "debug file must not sit beside the stripped binary"
    );

    let dbg = fresh();
    let stop = dbg.launch(&path, &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    let addr = dbg.eval("buildid_note").expect("eval buildid_note");
    assert_eq!(dbg.symbol("buildid_note").expect("symbol"), addr);
    let names = dbg.command("names buildid_note").expect("names");
    assert!(
        names.split_whitespace().any(|word| word == "buildid_note"),
        "names should list the static symbol from the build-id file:\n{names}"
    );
    let line = dbg.source_line(addr).unwrap_or_default();
    assert!(line.contains("buildid.c"), "{line} at {addr:#x}");

    let absent_dir = std::env::temp_dir().join(format!("oliverdbg-buildid-absent-{}", stop.pid));
    let _ = std::fs::remove_dir_all(&absent_dir);
    std::fs::create_dir_all(&absent_dir).expect("absent dir");
    let absent = absent_dir.join("buildid");
    std::fs::copy(&path, &absent).expect("copy absent");
    let missing = fresh();
    let missing_stop = missing.launch(&absent, &[]).expect("launch absent");
    let _missing_bomb = Bomb::arm(missing_stop.pid);
    assert!(
        missing.eval("buildid_note").is_err(),
        "a stripped copy with no .build-id file should not resolve buildid_note"
    );

    let mismatch_dir = std::env::temp_dir().join(format!("oliverdbg-buildid-mismatch-{}", stop.pid));
    let _ = std::fs::remove_dir_all(&mismatch_dir);
    std::fs::create_dir_all(&mismatch_dir).expect("mismatch dir");
    let mismatch = mismatch_dir.join("buildid");
    std::fs::copy(&path, &mismatch).expect("copy mismatch");
    let mismatch_id = gnu_build_id_hex(&mismatch);
    let mismatch_debug = mismatch_dir
        .join(".build-id")
        .join(&mismatch_id[..2])
        .join(format!("{}.debug", &mismatch_id[2..]));
    std::fs::create_dir_all(mismatch_debug.parent().unwrap()).expect("mismatch build-id dir");
    std::fs::copy(&planted, &mismatch_debug).expect("copy debug");
    let mut debug_bytes = std::fs::read(&mismatch_debug).expect("read planted");
    let needle = hex_bytes(&mismatch_id);
    let at = debug_bytes
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .expect("build-id bytes in the debug file");
    debug_bytes[at] ^= 0xff;
    std::fs::write(&mismatch_debug, debug_bytes).expect("write mismatched debug");
    let wrong = fresh();
    let wrong_stop = wrong.launch(&mismatch, &[]).expect("launch mismatch");
    let _wrong_bomb = Bomb::arm(wrong_stop.pid);
    assert!(
        wrong.eval("buildid_note").is_err(),
        "a .build-id file whose build-id does not match should be ignored"
    );
    let _ = std::fs::remove_dir_all(&absent_dir);
    let _ = std::fs::remove_dir_all(&mismatch_dir);
}

#[test]
fn debuginfod_resolves_a_symbol_the_stripped_file_omits() {
    let env = DebuginfodEnv::hold();
    env.set_urls(None);
    let path = buildid_bin();
    let nm = std::process::Command::new("nm").arg(&path).output().expect("nm");
    let listed = String::from_utf8_lossy(&nm.stdout);
    assert!(
        !listed.split_whitespace().any(|word| word == "buildid_note"),
        "{listed}"
    );
    let id = gnu_build_id_hex(&path);
    let planted = PathBuf::from(env!("OUT_DIR"))
        .join(".build-id")
        .join(&id[..2])
        .join(format!("{}.debug", &id[2..]));
    let debug_bytes = std::fs::read(&planted).expect("saved debug file");

    let isolated = std::env::temp_dir().join(format!(
        "oliverdbg-debuginfod-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&isolated);
    std::fs::create_dir_all(&isolated).expect("isolated dir");
    let stripped = isolated.join("buildid");
    std::fs::copy(&path, &stripped).expect("copy stripped");
    assert!(
        !isolated.join(".build-id").exists(),
        "the debuginfod copy must omit every local .build-id file"
    );
    assert!(
        !isolated.join("buildid.debug").exists(),
        "the debuginfod copy must omit a beside-binary debug file"
    );

    let cache = isolated.join("cache");
    std::fs::create_dir_all(&cache).expect("cache dir");
    env.set_cache(&cache);

    let missing = fresh();
    let missing_stop = missing.launch(&stripped, &[]).expect("launch without urls");
    let _missing_bomb = Bomb::arm(missing_stop.pid);
    assert!(
        missing.eval("buildid_note").is_err(),
        "with DEBUGINFOD_URLS unset a stripped copy should not resolve buildid_note"
    );

    let server = serve_debuginfod(&id, debug_bytes.clone());
    env.set_urls(Some(&server.url));
    let dbg = fresh();
    let stop = dbg.launch(&stripped, &[]).expect("launch debuginfod");
    let _bomb = Bomb::arm(stop.pid);
    let addr = dbg.eval("buildid_note").expect("eval buildid_note");
    assert_eq!(dbg.symbol("buildid_note").expect("symbol"), addr);
    let names = dbg.command("names buildid_note").expect("names");
    assert!(
        names.split_whitespace().any(|word| word == "buildid_note"),
        "names should list the static symbol from the debuginfod file:\n{names}"
    );
    let line = dbg.source_line(addr).unwrap_or_default();
    assert!(line.contains("buildid.c"), "{line} at {addr:#x}");
    drop(server);

    let cached = fresh();
    let cached_stop = cached.launch(&stripped, &[]).expect("launch cached");
    let _cached_bomb = Bomb::arm(cached_stop.pid);
    assert!(
        cached.eval("buildid_note").is_ok(),
        "a cached debuginfod file should still resolve buildid_note after the server stops"
    );

    let _ = std::fs::remove_dir_all(&cache);
    std::fs::create_dir_all(&cache).expect("fresh cache");
    let mut mismatch_bytes = debug_bytes.clone();
    let needle = hex_bytes(&id);
    let at = mismatch_bytes
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .expect("build-id bytes in the debug file");
    mismatch_bytes[at] ^= 0xff;
    let bad = serve_debuginfod(&id, mismatch_bytes);
    env.set_urls(Some(&bad.url));
    let wrong = fresh();
    let wrong_stop = wrong.launch(&stripped, &[]).expect("launch mismatch");
    let _wrong_bomb = Bomb::arm(wrong_stop.pid);
    assert!(
        wrong.eval("buildid_note").is_err(),
        "a debuginfod file whose build-id does not match should be ignored"
    );
    drop(bad);

    let _ = std::fs::remove_dir_all(&cache);
    std::fs::create_dir_all(&cache).expect("down cache");
    env.set_urls(Some("http://127.0.0.1:1"));
    let down = fresh();
    let down_stop = down.launch(&stripped, &[]).expect("launch down server");
    let _down_bomb = Bomb::arm(down_stop.pid);
    assert!(
        down.eval("buildid_note").is_err(),
        "a down debuginfod server should leave buildid_note unresolved"
    );

    env.set_urls(None);
    let _ = std::fs::remove_dir_all(&isolated);
}

fn reach_hit(dbg: &Debugger) {
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp");
    let stop = dbg.command("g").expect("run");
    assert!(stop.contains("breakpoint"), "{stop}");
    dbg.command(&format!("bc {hit:x}")).expect("clear");
}

fn call_until_ret(dbg: &Debugger, name: &str) -> u64 {
    let addr = dbg.symbol(name).expect(name);
    let ret = dbg
        .disasm(addr, 32)
        .expect("disasm")
        .into_iter()
        .find(|row| row.text.starts_with("ret"))
        .unwrap_or_else(|| panic!("no ret in {name}"))
        .addr;
    dbg.command(&format!("bp {ret:x}")).expect("bp");
    dbg.command(&format!("set rip {addr:x}")).expect("rip");
    let stop = dbg.command("g").expect(name);
    assert!(stop.contains(&format!("{ret:#x}")) || stop.contains("breakpoint"), "{name}: {stop}");
    let rax = dbg
        .registers()
        .expect("regs")
        .into_iter()
        .find(|row| row.name == "rax")
        .expect("rax")
        .value;
    dbg.command(&format!("bc {ret:x}")).expect("clear ret");
    rax
}

fn chain_reads_value(dbg: &Debugger, chain: &[u64], value: u32) -> bool {
    if chain.len() < 2 {
        return false;
    }
    let mut cur = chain[0];
    for next in &chain[1..] {
        let Ok(bytes) = dbg.read_mem(cur, 8) else { return false };
        let Ok(buf) = bytes.try_into() else { return false };
        if u64::from_le_bytes(buf) != *next {
            return false;
        }
        cur = *next;
    }
    u32_at(dbg, cur) == value
}

#[test]
fn speed_factor_scales_the_process_clock_and_one_does_not() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    // Each read of the process clock happens somewhere inside its call. The
    // host clock around both calls bounds the real time between the reads.
    let measure = |factor: f64| {
        dbg.command(&format!("speed {factor}")).expect("speed");
        let a = std::time::Instant::now();
        let t0 = call_until_ret(&dbg, "take_clock") as i128;
        let b = std::time::Instant::now();
        let _ = call_until_ret(&dbg, "nap");
        // Wait long enough that factor 1 and factor 2 cannot both fit the bounds.
        let wait = ((b - a) * 4).clamp(Duration::from_millis(100), Duration::from_millis(1500));
        std::thread::sleep(wait);
        let c = std::time::Instant::now();
        let t1 = call_until_ret(&dbg, "take_clock") as i128;
        let d = std::time::Instant::now();
        let least = (c - b).as_nanos() as f64;
        let most = (d - a).as_nanos() as f64;
        let delta = (t1 - t0) as f64;
        // 1% covers rounding in the scaled clock.
        assert!(
            delta >= least * factor * 0.99 && delta <= most * factor * 1.01,
            "factor {factor}: process clock moved {delta} ns in {least}..{most} ns"
        );
        most < least * 1.9
    };
    for factor in [1.0, 2.0] {
        assert!((0..2).any(|_| measure(factor)), "factor {factor}: the clock reads took too long to measure");
    }
}

#[test]
fn pointer_chain_deeper_than_two_reads_the_value_after_restart() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let _ = call_until_ret(&dbg, "link_box");
    let box_addr = dbg.symbol("box").expect("box");
    let value = u32_at(&dbg, box_addr);
    let chains = dbg.pointer_chains(box_addr, 3).expect("scan");
    assert!(
        chains.iter().any(|chain| chain.len() == 4 && chain_reads_value(&dbg, chain, value)),
        "no depth-3 chain reads {value:#x}: {chains:?}"
    );
    dbg.command("restart").expect("restart");
    let _bomb2 = Bomb::arm(dbg.pid().expect("new"));
    reach_hit(&dbg);
    let _ = call_until_ret(&dbg, "link_box");
    let box2 = dbg.symbol("box").expect("box after");
    let value2 = u32_at(&dbg, box2);
    let again = dbg.pointer_chains(box2, 3).expect("rescan");
    assert!(
        again.iter().any(|chain| chain.len() == 4 && chain_reads_value(&dbg, chain, value2)),
        "rescan missed the value {value2:#x}: {again:?}"
    );
}

#[test]
fn cheat_table_reloads_onto_the_new_base_and_writes_the_value() {
    let (dbg, _bomb) = launched();
    let box_addr = dbg.symbol("box").expect("box");
    let added = dbg.command(&format!("table add score {box_addr:x} u32 55")).expect("add");
    assert!(added.contains("u32"), "{added}");
    assert!(added.contains("+0x") || added.contains("+0X"), "{added}");
    let path = std::env::temp_dir().join(format!("oliverdbg-table-{}.txt", dbg.pid().expect("pid")));
    dbg.command(&format!("table save {}", path.display())).expect("save");
    let saved = std::fs::read_to_string(&path).expect("file");
    assert!(saved.contains("score"), "{saved}");
    assert!(saved.contains("u32"), "{saved}");
    assert!(saved.contains("0x55"), "{saved}");
    dbg.command("restart").expect("restart");
    let _bomb2 = Bomb::arm(dbg.pid().expect("new"));
    dbg.command(&format!("table load {}", path.display())).expect("load");
    let _ = std::fs::remove_file(&path);
    let applied = dbg.command("table apply score").expect("apply");
    let box2 = dbg.symbol("box").expect("box after");
    assert!(applied.contains(&format!("{box2:#x}")), "{applied} box {box2:#x}");
    assert_eq!(u32_at(&dbg, box2), 0x55);
}

#[test]
fn trace_limits_marks_unhit_profile_and_range_breakpoints() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let nfp = dbg.symbol("nfp").expect("nfp");
    let code = dbg.disasm(nfp, 12).expect("nfp");
    let ret_at = code.iter().position(|row| row.text.starts_with("ret")).expect("ret");
    assert!(ret_at >= 4, "{:?}", code.iter().map(|row| &row.text).collect::<Vec<_>>());
    let steps = ret_at as u32;

    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("rip");
    let mut seen = Vec::new();
    for _ in 0..3 {
        dbg.command("t").expect("step");
        seen.push(dbg.eval("rip").expect("rip"));
    }
    assert_eq!(seen.len(), 3);
    dbg.command(&format!("set rip 0x{:x}", seen[0])).expect("back");
    let stop = dbg.command("unhit").expect("unhit");
    let landed = dbg.eval("rip").expect("unhit rip");
    let follow = dbg.disasm(seen[2], 2).expect("next");
    let next = follow.get(1).map(|row| row.addr).expect("fallthrough");
    assert_eq!(landed, next, "unhit stopped at {landed:#x}\n{stop}");
    assert!(!seen.contains(&landed), "stopped on a recorded instruction {landed:#x}");

    let listing = dbg.command(&format!("u 0x{:x} 4", seen[0])).expect("u");
    let marked = listing
        .lines()
        .find(|line| line.contains(&dbg.loc(seen[0])))
        .unwrap_or_else(|| panic!("{listing}"));
    assert!(marked.contains("hits "), "{marked}");

    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("count rip");
    dbg.command("trace 3").expect("count");
    assert_eq!(dbg.trace_lines().len(), 3, "{:?}", dbg.trace_lines());

    let window = &code[1..=ret_at];
    let word_of = |text: &str| text.split_whitespace().next().unwrap_or("").to_string();
    let first = word_of(&code[1].text);
    let needle = window
        .iter()
        .map(|row| word_of(&row.text))
        .find(|word| !word.is_empty() && *word != first)
        .expect("mnemonic");
    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("text rip");
    let stop = dbg.command(&format!("trace {steps} text {needle}")).expect("text trace");
    assert!(stop.contains("step"), "{stop}");
    let landed = dbg.disasm(dbg.eval("rip").expect("rip"), 1).expect("landed");
    assert_eq!(word_of(&landed[0].text), needle, "{}", landed[0].text);
    let text_rows = dbg.trace_lines();
    assert!(!text_rows.is_empty(), "text trace recorded nothing for {needle}");
    assert!(text_rows.len() <= steps as usize, "{text_rows:?}");
    assert!(
        text_rows.iter().any(|row| word_of(trace_insn(row)) != needle),
        "text trace kept only the matching instruction\n{text_rows:?}"
    );

    let pid = dbg.pid().expect("pid");
    let path_a = std::env::temp_dir().join(format!("oliverdbg-trace-a-{pid}.txt"));
    let path_b = std::env::temp_dir().join(format!("oliverdbg-trace-b-{pid}.txt"));
    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("wide rip");
    dbg.command(&format!("trace {steps}")).expect("wide");
    let wide = dbg.trace_lines();
    dbg.command(&format!("trace save {}", path_a.display())).expect("save a");
    dbg.command(&format!("set rip 0x{:x}", code[2].addr)).expect("narrow rip");
    dbg.command("trace 2").expect("narrow");
    let narrow = dbg.trace_lines();
    dbg.command(&format!("trace save {}", path_b.display())).expect("save b");
    let diff = dbg
        .command(&format!("trace diff {} {}", path_a.display(), path_b.display()))
        .expect("diff");
    let _ = std::fs::remove_file(&path_a);
    let _ = std::fs::remove_file(&path_b);
    let narrow_at: std::collections::HashSet<u64> = narrow.iter().map(|row| trace_addr(row)).collect();
    let unique = wide.iter().map(|row| trace_addr(row)).find(|addr| !narrow_at.contains(addr));
    let unique = unique.expect("the two traces named the same addresses");
    assert!(diff.contains(&format!("only {unique:#x}")), "{diff}");

    dbg.command(&format!("set rip 0x{:x}", code[0].addr)).expect("range rip");
    let stop = dbg
        .command(&format!("trace {steps} range 0x{:x} 0x{:x}", code[2].addr, code[ret_at].addr))
        .expect("range");
    assert!(stop.contains("step"), "{stop}");
    let rip = dbg.eval("rip").expect("range rip");
    assert!(rip >= code[2].addr && rip < code[ret_at].addr, "stopped at {rip:#x}");
    let range_rows = dbg.trace_lines();
    assert!(!range_rows.is_empty(), "range trace recorded nothing");
    assert!(
        range_rows.iter().any(|row| trace_addr(row) < code[2].addr),
        "range trace dropped the steps before the range\n{range_rows:?}"
    );

    let spin = dbg.symbol("spin_back").expect("spin");
    dbg.command(&format!("set rip 0x{spin:x}")).expect("spin");
    dbg.command("set rcx 0x10000").expect("rcx");
    dbg.command("trace 80").expect("spin trace");
    let timed = dbg.command("profile time").expect("profile time");
    let dec = dbg
        .disasm(spin, 16)
        .expect("spin dis")
        .into_iter()
        .find(|row| row.text.starts_with("dec "))
        .expect("dec")
        .addr;
    let hot = time_of(&timed, dec);
    let cold = time_of(&timed, spin);
    assert!(cold > 0, "entry has no time\n{timed}");
    assert!(hot > cold, "dec {hot} entry {cold}\n{timed}");

    let pick = dbg.symbol("pick").expect("pick");
    let picks = dbg.disasm(pick, 8).expect("pick");
    assert!(picks.len() >= 4, "{:?}", picks.iter().map(|row| &row.text).collect::<Vec<_>>());
    let span = picks[3].addr - picks[0].addr;
    let planted = dbg.command(&format!("bprange 0x{:x} 0x{span:x}", picks[0].addr)).expect("bprange");
    assert!(planted.contains("breakpoint"), "{planted}");
    let armed: Vec<u64> = dbg.breakpoints().into_iter().map(|bp| bp.addr).collect();
    for row in picks.iter().take(3) {
        assert!(armed.contains(&row.addr), "missing {:#x} in {armed:?}", row.addr);
    }
    assert!(!armed.contains(&picks[3].addr), "armed past the range {armed:?}");
}

fn trace_addr(line: &str) -> u64 {
    let tok = line.split_whitespace().next().unwrap_or("0");
    let hex = tok.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

fn trace_insn(line: &str) -> &str {
    let rest = line.split_once("  ").map(|(_, text)| text).unwrap_or("");
    rest.split_once("  ").map(|(text, _)| text).unwrap_or(rest)
}

#[test]
fn process_picture_entry_children_and_lua() {
    let entry_dbg = fresh();
    entry_dbg.command("entrypause on").expect("entrypause");
    let entry_stop = entry_dbg
        .command(&format!("launch {}", fixture().display()))
        .expect("launch");
    let _entry_bomb = Bomb::arm(entry_dbg.pid().expect("pid"));
    let entry = entry_dbg.symbol("_start").expect("_start");
    assert_eq!(entry_dbg.stop().expect("stop").rip, entry, "{entry_stop}");

    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let facts = oliverdbg::symbols::module_facts(fixture().to_str().expect("path")).expect("facts");
    assert_eq!(facts.format, "dwarf");
    assert!(facts.version.contains("GCC"), "{}", facts.version);
    let mods = dbg.command("lm").expect("lm");
    let line = mods.lines().find(|line| line.ends_with(" loop")).expect(&mods);
    assert!(line.contains(" dwarf "), "{line}");
    assert!(line.contains(&format!("version {}", facts.version)), "{line}");
    assert!(line.contains("entry "), "{line}");
    assert!(line.contains("size "), "{line}");
    let start = dbg.symbol("_start").expect("_start");
    assert!(line.contains(&format!("{start:#x}")), "{line}");

    let threads = dbg.command("threads").expect("threads");
    let fs = dbg.eval("fs_base").expect("fs");
    let pid = dbg.pid().expect("pid");
    let priority = task_priority(pid);
    assert!(threads.contains("suspended"), "{threads}");
    assert!(threads.contains(&format!("priority {priority}")), "{threads}");
    assert!(threads.contains(&format!("{fs:#x}")), "{threads}");

    let maps = dbg.command("maps").expect("maps");
    assert!(maps.lines().any(|line| line.starts_with("stack ")), "{maps}");
    assert!(maps.lines().any(|line| line.starts_with("image ") && line.contains("loop")), "{maps}");

    let imports = dbg.command("imports").expect("imports");
    assert!(imports.lines().any(|line| line == "usleep"), "{imports}");
    let exports = dbg.command("exports").expect("exports");
    assert!(exports.lines().any(|line| line.starts_with("main ")), "{exports}");
    assert!(exports.lines().all(|line| !line.starts_with("usleep")), "{exports}");

    let page_text = dbg.command("mapalloc 1000").expect("alloc");
    let page = u64::from_str_radix(page_text.trim_start_matches("0x"), 16).expect(&page_text);
    dbg.write_mem(page, &[0x11, 0x22, 0x33, 0x44], false).expect("write");
    let dump_path = std::env::temp_dir().join(format!("oliverdbg-map-{pid}.bin"));
    dbg.command(&format!("mapdump {page:x} {}", dump_path.display())).expect("mapdump");
    let dumped = std::fs::read(&dump_path).expect("dump file");
    let mem = dbg.read_mem(page, dumped.len()).expect("read back");
    let _ = std::fs::remove_file(&dump_path);
    assert_eq!(dumped, mem);
    assert_eq!(&dumped[..4], &[0x11, 0x22, 0x33, 0x44]);
    let maps = dbg.command("maps").expect("maps after alloc");
    assert!(
        maps.lines().any(|line| line.starts_with("anonymous ") && line.contains(&format!("{page:016x}"))),
        "{maps}"
    );

    let script = std::env::temp_dir().join(format!("oliverdbg-lua-{pid}.lua"));
    std::fs::write(&script, "local n = command(\"eval 2+2\")\nreturn n\n").expect("script");
    let got = dbg.command(&format!("lua {}", script.display())).expect("lua");
    let _ = std::fs::remove_file(&script);
    assert_eq!(got.trim(), "0x4", "{got}");
    let caps = dbg.command("caps").expect("caps");
    assert!(caps.lines().any(|line| line.starts_with("core") && line.contains("script.lua")), "{caps}");
    for name in ["seh", "handles", "backend.windows", "backend.macos"] {
        assert!(caps.lines().any(|line| line.starts_with("open") && line.contains(name)), "{name} {caps}");
    }

    reach_hit(&dbg);
    let maps = dbg.command("maps").expect("maps after run");
    assert!(maps.lines().any(|line| line.starts_with("heap ")), "{maps}");
    let parent = dbg.pid().expect("parent");
    dbg.command("children on").expect("children");
    let forks = dbg.symbol("two_forks").expect("two_forks");
    dbg.command(&format!("set rip {forks:x}")).expect("rip");
    dbg.command("g").expect("first fork");
    dbg.command("g").expect("second fork");
    let list = dbg.command("children").expect("list");
    let kids: Vec<i32> = list.lines().filter_map(|line| line.split_whitespace().nth(2)?.parse().ok()).collect();
    assert_eq!(kids.len(), 2, "{list}");
    let selected = dbg.command("child 2").expect("select");
    assert!(selected.contains(&kids[1].to_string()), "{selected}");
    assert_eq!(dbg.pid(), Some(parent), "parent pid changed");
    let rax = dbg.registers().expect("regs").into_iter().find(|row| row.name == "rax").expect("rax").value;
    assert_eq!(rax, 0, "second child rax");
    dbg.command("set rax 42").expect("set");
    let mut parent_regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, parent, 0, &mut parent_regs) };
    assert_eq!(rc, 0, "parent getregs: {}", std::io::Error::last_os_error());
    assert_ne!(parent_regs.rax, 0x42, "set rax wrote the parent");
}

fn task_priority(pid: i32) -> i64 {
    let text = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/stat")).expect("stat");
    let rest = text.rsplit_once(')').expect("comm").1;
    rest.split_whitespace().nth(15).expect("priority").parse().expect("priority number")
}

fn time_of(text: &str, addr: u64) -> u128 {
    text.lines()
        .find(|line| trace_addr(line) == addr)
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[test]
fn new_threads_are_stopped_before_ptrace_touches_them() {
    const GUARDED: &str = "OLIVERDBG_TEST_CLONEGUARD";
    if std::env::var_os(GUARDED).is_none() {
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "new_threads_are_stopped_before_ptrace_touches_them", "--nocapture"])
            .env(GUARDED, "1")
            .env("LD_PRELOAD", plugin("cloneguard.so"))
            .output()
            .expect("rerun under the guard");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && stdout.contains("1 passed"), "{stdout}{stderr}");
        return;
    }
    let dbg = fresh();
    let stop = dbg.launch(&plugin("threads"), &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    let done = dbg.symbol("done").expect("done");
    dbg.command("threadbreak on").expect("on");
    dbg.begin(Resume::Continue).expect("run");
    let stop = dbg.wait().expect("first thread");
    assert!(matches!(stop.reason, StopReason::NewThread { .. }), "{:?}", stop.reason);
    dbg.command("threadbreak off").expect("off");
    let stop = run_until(&dbg, done);
    assert_eq!(stop.rip, done, "{:?}", stop.reason);
    assert_eq!(u32_at(&dbg, dbg.symbol("counter").expect("counter")), 20);
}

fn elf_entry_and_pie(path: &std::path::Path) -> (u64, bool) {
    let data = std::fs::read(path).expect("elf");
    assert!(data.len() > 32, "short elf");
    let kind = u16::from_le_bytes(data[16..18].try_into().unwrap());
    let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    (entry, kind == 3)
}

fn program_module<'a>(dbg: &'a Debugger, path: &std::path::Path) -> oliverdbg::symbols::Module {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    dbg.modules()
        .into_iter()
        .find(|module| module.name.contains(name) || module.short() == name)
        .unwrap_or_else(|| panic!("no module for {}", path.display()))
}

#[test]
fn stripped_program_is_found_without_a_main_symbol() {
    assert!(dbg_symbol_missing_main(), "stripped fixture still has main");
    let dbg = fresh();
    let stop = dbg.launch(&stripped(), &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    dbg.set_blocking(true);
    assert!(dbg.symbol("main").is_err(), "main is still visible");

    let (file_entry, pie) = elf_entry_and_pie(&stripped());
    assert!(pie, "stripped fixture is not PIE");
    let module = program_module(&dbg, &stripped());
    assert_ne!(module.bias, 0, "PIE load bias stayed 0");
    let entry = file_entry.wrapping_add(module.bias);
    let listed = dbg.command("lm").expect("lm");
    assert!(listed.contains(&format!("{entry:#x}")), "{listed}");

    let imports = dbg.command("imports").expect("imports");
    assert!(imports.lines().any(|line| line == "usleep"), "{imports}");
    assert_ne!(imports, "no module", "{imports}");
    let exports = dbg.command("exports").expect("exports");
    assert_ne!(exports, "no module", "{exports}");

    let maps = dbg.command("maps").expect("maps");
    assert!(
        maps.lines().any(|line| line.contains("stripped")),
        "{maps}"
    );

    // The window starts with no process. Launching afterwards is the same path.
    let later = fresh();
    let later_stop = later
        .command(&format!("launch {}", stripped().display()))
        .expect("launch after open");
    let _later_bomb = Bomb::arm(later.pid().expect("pid"));
    assert!(later_stop.contains("rip"), "{later_stop}");
    let later_imports = later.command("imports").expect("imports after open");
    assert!(later_imports.lines().any(|line| line == "usleep"), "{later_imports}");
}

fn dbg_symbol_missing_main() -> bool {
    let output = std::process::Command::new("nm")
        .arg(stripped())
        .output()
        .expect("nm");
    let text = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    !text.lines().any(|line| line.split_whitespace().last() == Some("main"))
        && (output.status.success() || err.contains("no symbols"))
}

#[test]
fn stripped_entrypause_filediff_and_patchfile() {
    let entry_dbg = fresh();
    entry_dbg.command("entrypause on").expect("entrypause");
    let launched = entry_dbg
        .command(&format!("launch {}", stripped().display()))
        .expect("launch");
    let _bomb = Bomb::arm(entry_dbg.pid().expect("pid"));
    let (file_entry, _) = elf_entry_and_pie(&stripped());
    let module = program_module(&entry_dbg, &stripped());
    let entry = file_entry.wrapping_add(module.bias);
    assert_eq!(entry_dbg.stop().expect("stop").rip, entry, "{launched}");

    let orig = entry_dbg.read_mem(entry, 1).expect("entry byte")[0];
    let patched = orig ^ 0x5a;
    entry_dbg.command(&format!("eb {entry:x} {patched:02x}")).expect("eb");
    let diff = entry_dbg.command("filediff").expect("diff");
    assert!(diff.contains(&format!("{entry:#x}")), "{diff}");
    let out = std::env::temp_dir().join(format!("oliverdbg-stripped-{}.elf", entry_dbg.pid().expect("pid")));
    entry_dbg.command(&format!("patchfile {}", out.display())).expect("patchfile");
    let file = std::fs::read(&out).expect("patched elf");
    let _ = std::fs::remove_file(&out);
    let off = diff
        .lines()
        .find(|line| line.contains(&format!("{entry:#x}")))
        .and_then(|line| line.split("off ").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .expect(&diff);
    let off = u64::from_str_radix(off.trim_start_matches("0x"), 16).expect(off);
    assert_eq!(file[off as usize], patched);
}

#[test]
fn attach_finds_the_stripped_executable_from_maps() {
    let mut child = std::process::Command::new(stripped())
        .spawn()
        .expect("spawn stripped");
    let pid = child.id() as i32;
    let _bomb = Bomb::arm(pid);
    std::thread::sleep(std::time::Duration::from_millis(50));
    let dbg = fresh();
    dbg.attach(pid).expect("attach");
    dbg.set_blocking(true);
    let imports = dbg.command("imports").expect("imports");
    assert!(imports.lines().any(|line| line == "usleep"), "{imports}");
    let _ = dbg.command("kill");
    // The debugger reaps the pid when it kills the target.
    let _ = child.try_wait();
}

#[test]
fn a_stop_applies_a_pending_breakpoint_in_a_new_library() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);
    let load = dbg.symbol("load_extra").expect("load_extra");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let hit = dbg.symbol("hit").expect("hit");
    dbg.command(&format!("bp {hit:x}")).expect("bp hit");
    let at_hit = dbg.command("g").expect("load libm");
    assert!(at_hit.contains("breakpoint"), "{at_hit}");
    let libm = dbg
        .modules()
        .into_iter()
        .find(|module| module.short().contains("libm"))
        .expect("libm");
    let exec = dbg
        .maps()
        .into_iter()
        .find(|region| region.executable && region.path.contains("libm"))
        .expect("libm text");
    let off = exec.start - libm.base;
    dbg.command(&format!("bp {:x}", exec.start)).expect("bp libm");

    dbg.command("restart").expect("restart");
    let _bomb2 = Bomb::arm(dbg.pid().expect("new"));
    dbg.set_blocking(true);
    assert!(
        dbg.modules().iter().all(|module| !module.short().contains("libm")),
        "libm was already mapped after restart"
    );
    assert!(
        dbg.breakpoints().iter().all(|bp| {
            dbg.modules().iter().all(|module| !module.contains(bp.addr) || !module.short().contains("libm"))
        }),
        "libm breakpoint was armed before the library was mapped"
    );

    let hit = dbg.symbol("hit").expect("hit after restart");
    let stop = dbg.command("g").expect("hit");
    assert!(stop.contains("breakpoint") || stop.contains(&format!("{hit:x}")), "{stop}");
    assert!(
        dbg.modules().iter().all(|module| !module.short().contains("libm")),
        "the hit stop already showed libm"
    );

    // `set rip` does not give the callee a return address, so stop on the
    // instruction after `dlopen` rather than waiting for `load_extra` to return.
    let load = dbg.symbol("load_extra").expect("load_extra");
    let rows = dbg.disasm(load, 16).expect("disasm load_extra");
    let call = rows.iter().position(|row| row.text.starts_with("call")).expect("dlopen call");
    let after = rows.get(call + 1).expect("after dlopen").addr;
    dbg.command(&format!("bp {after:x}")).expect("bp after load");
    dbg.command(&format!("set rip {load:x}")).expect("rip");
    let stop = dbg.command("g").expect("load");
    assert!(stop.contains("breakpoint") || stop.contains(&format!("{after:x}")), "{stop}");
    // The stop itself refreshes maps. A later `maps` command is not required.
    let libm = dbg
        .modules()
        .into_iter()
        .find(|module| module.short().contains("libm"))
        .expect("libm after load");
    let want = libm.base + off;
    let armed = dbg.breakpoints();
    assert!(
        armed.iter().any(|bp| bp.addr == want),
        "pending libm breakpoint was not applied at {want:#x}: {armed:?}"
    );
}

#[test]
fn first_pause_can_stop_at_main_or_run() {
    let shown = fresh();
    assert_eq!(shown.command("entrypause").expect("show"), "entrypause loader");

    let main_dbg = fresh();
    main_dbg.command("entrypause main").expect("main pause");
    let launched = main_dbg
        .command(&format!("launch {}", fixture().display()))
        .expect("launch to main");
    let _main_bomb = Bomb::arm(main_dbg.pid().expect("pid"));
    let main = main_dbg.symbol("main").expect("main");
    assert_eq!(main_dbg.stop().expect("stop").rip, main, "{launched}");
    assert!(
        main_dbg.breakpoints().iter().all(|bp| bp.addr != main),
        "the one-shot main breakpoint stayed armed"
    );
    let restarted = main_dbg.command("restart").expect("restart");
    let main_again = main_dbg.symbol("main").expect("main after restart");
    assert_eq!(main_dbg.stop().expect("restart stop").rip, main_again, "{restarted}");

    let stripped_dbg = fresh();
    stripped_dbg.command("entrypause main").expect("main pause");
    let err = stripped_dbg
        .command(&format!("launch {}", stripped().display()))
        .expect_err("stripped main");
    assert!(err.to_string().contains("no main symbol"), "{err}");
    if let Some(pid) = stripped_dbg.pid() {
        let _bomb = Bomb::arm(pid);
        stripped_dbg.command("kill").expect("kill stripped");
    }

    let run_dbg = fresh();
    run_dbg.command("entrypause run").expect("run");
    let running = run_dbg
        .command(&format!("launch {}", fixture().display()))
        .expect("launch and run");
    let _run_bomb = Bomb::arm(run_dbg.pid().expect("run pid"));
    assert_eq!(running, "running");
    assert!(run_dbg.is_running(), "launch with no first pause stayed stopped");
    let keep = run_dbg.symbol("keep_tag").expect("keep_tag");
    let mut reached = false;
    for _ in 0..100 {
        let bytes = run_dbg.read_mem(keep, 8).unwrap_or_default();
        if bytes.len() == 8 && u64::from_le_bytes(bytes.try_into().unwrap()) != 0 {
            reached = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(reached, "main did not run after a launch with no first pause");
    run_dbg.command("pause").expect("pause");
    let mut stopped = None;
    for _ in 0..100 {
        if let Some(stop) = run_dbg.poll().expect("poll") {
            stopped = Some(stop);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stop = stopped.expect("pause stop");
    assert!(!run_dbg.is_running(), "pause left the process running");
    assert_ne!(stop.rip, 0, "pause reported no instruction pointer");
}

#[test]
fn launch_uses_arguments_and_working_directory() {
    let dir = std::env::temp_dir().join(format!("oliverdbg-cwd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cwd dir");
    let dir = std::fs::canonicalize(&dir).expect("canonical cwd");
    let dbg = fresh();
    let shown = dbg
        .command(&format!("cwd {}", dir.display()))
        .expect("set cwd");
    assert!(shown.contains(&dir.display().to_string()), "{shown}");
    let launched = dbg
        .command(&format!(
            "launch --cwd {} {} argone \"two words\"",
            dir.display(),
            fixture().display()
        ))
        .expect("launch with args and cwd");
    let pid = dbg.pid().expect("pid");
    let _bomb = Bomb::arm(pid);
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).expect("cmdline");
    let args: Vec<&[u8]> = cmd.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
    assert!(args.iter().any(|a| *a == b"argone"), "{launched} {args:?}");
    assert!(args.iter().any(|a| *a == b"two words"), "{launched} {args:?}");
    let live_cwd = std::fs::canonicalize(format!("/proc/{pid}/cwd")).expect("proc cwd");
    assert_eq!(live_cwd, dir, "launch cwd {live_cwd:?}");

    dbg.command("cwd inherit").expect("clear cwd setting");
    let restarted = dbg.command("restart").expect("restart");
    let new = dbg.pid().expect("restart pid");
    let _restart_bomb = Bomb::arm(new);
    let cmd = std::fs::read(format!("/proc/{new}/cmdline")).expect("restart cmdline");
    let args: Vec<&[u8]> = cmd.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
    assert!(args.iter().any(|a| *a == b"argone"), "{restarted} {args:?}");
    assert!(args.iter().any(|a| *a == b"two words"), "{restarted} {args:?}");
    let live_cwd = std::fs::canonicalize(format!("/proc/{new}/cwd")).expect("restart cwd");
    assert_eq!(live_cwd, dir, "restart cwd {live_cwd:?}");

    let missing = fresh();
    let err = missing
        .command("cwd /no/such/oliverdbg-directory")
        .expect_err("missing directory");
    assert!(err.to_string().contains("no directory"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run past the first `hit` call, then continue with no breakpoint armed.
fn run_without_breakpoint(dbg: &Debugger) {
    let hit = dbg.symbol("hit").expect("hit");
    let stop = run_until(dbg, hit);
    assert_eq!(stop.rip, hit, "{stop:?}");
    dbg.command(&format!("bc {hit:x}")).expect("clear hit");
    dbg.begin(Resume::Continue).expect("continue");
    std::thread::sleep(Duration::from_millis(30));
    if let Some(stop) = dbg.poll().expect("poll") {
        panic!("stopped before the running edit: {stop:?}");
    }
    assert!(dbg.is_running(), "process was not running");
}

fn poll_breakpoint(dbg: &Debugger) -> StopInfo {
    for _ in 0..100 {
        if let Some(stop) = dbg.poll().expect("poll") {
            return stop;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("breakpoint set while running did not stop");
}

#[test]
fn breakpoints_and_restart_work_while_the_process_runs() {
    let (dbg, _bomb) = launched();
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").expect("box");
    run_without_breakpoint(&dbg);

    dbg.command(&format!("bph {hit:x}")).expect("hw exec while running");
    assert!(dbg.is_running(), "hardware breakpoint paused the process");
    let stop = poll_breakpoint(&dbg);
    assert_eq!(stop.rip, hit, "{stop:?}");
    assert!(
        matches!(stop.reason, StopReason::Breakpoint { ref kind, .. } if kind.contains("hw")),
        "{stop:?}"
    );

    dbg.command("bc *").expect("clear");
    dbg.begin(Resume::Continue).expect("continue");
    std::thread::sleep(Duration::from_millis(30));
    assert!(dbg.poll().expect("poll").is_none());
    dbg.command(&format!("bpm {box_addr:x} w 4"))
        .expect("hw write while running");
    assert!(dbg.is_running(), "write watch paused the process");
    let stop = poll_breakpoint(&dbg);
    assert!(
        matches!(stop.reason, StopReason::Breakpoint { .. }),
        "{stop:?}"
    );

    dbg.command("bc *").expect("clear");
    dbg.begin(Resume::Continue).expect("continue");
    std::thread::sleep(Duration::from_millis(30));
    assert!(dbg.poll().expect("poll").is_none());
    let page = dbg
        .command(&format!("bpm {box_addr:x} w 3"))
        .expect("page guard while running");
    assert!(page.contains("page"), "{page}");
    assert!(dbg.is_running(), "page guard paused the process");
    let stop = poll_breakpoint(&dbg);
    assert!(
        matches!(stop.reason, StopReason::Breakpoint { ref kind, .. } if kind.contains("page")),
        "{stop:?}"
    );

    dbg.command("bc *").expect("clear");
    dbg.command(&format!("bp {hit:x}")).expect("bp");
    dbg.begin(Resume::Continue).expect("continue");
    let stop = dbg.wait().expect("hit");
    assert_eq!(stop.rip, hit);
    dbg.begin(Resume::Continue).expect("run");
    std::thread::sleep(Duration::from_millis(30));
    assert!(dbg.is_running());
    let old = dbg.pid().expect("pid");
    let restarted = dbg.command("restart").expect("restart while running");
    let new = dbg.pid().expect("restart pid");
    let _restart_bomb = Bomb::arm(new);
    assert_ne!(new, old, "restart kept the old process");
    assert!(!dbg.is_running(), "restart left the process running: {restarted}");
    let again = dbg.symbol("hit").expect("hit after restart");
    let listed = dbg.command("bl").expect("bl");
    assert!(listed.contains(&dbg.loc(again)), "{listed}");
}

#[test]
fn hardware_and_memory_breakpoints_take_a_condition_and_a_log() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    let box_addr = dbg.symbol("box").expect("box");

    dbg.command("bph hit if hits == 2").expect("hw exec condition");
    let listed = dbg.command("bl").expect("bl hw");
    assert!(listed.contains("hits == 2"), "{listed}");
    assert!(listed.contains("hw exec"), "{listed}");
    let stop = dbg.command("g").expect("second hw exec");
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let bp = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == hit)
        .expect("hw bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
    assert_eq!(bp.condition, "hits == 2");
    assert_eq!(u32_at(&dbg, box_addr), 0x11223345);

    dbg.command("bc *").expect("clear hw");
    dbg.command("bph hit log seen={hits} box={[box]} if hits == 2")
        .expect("hw log");
    let stop = dbg.command("g").expect("logged hw exec");
    assert!(stop.contains("breakpoint"), "{stop}");
    let bp = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == hit)
        .expect("logged bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
    assert!(bp.log.contains("seen={hits}"), "{bp:?}");
    let log = dbg.log().join("\n");
    assert!(log.contains("seen=0x2"), "{log}");
    assert!(!log.contains("seen=0x1"), "{log}");

    dbg.command("bc *").expect("clear log");
    dbg.command(&format!("bpm {box_addr:x} w 4 if hits == 2"))
        .expect("hw write condition");
    let stop = dbg.command("g").expect("second write");
    assert!(
        matches!(
            dbg.stop().expect("write stop").reason,
            StopReason::Breakpoint { .. }
        ),
        "{stop}"
    );
    let bp = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == box_addr)
        .expect("write bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
    assert_eq!(bp.condition, "hits == 2");

    dbg.command("bc *").expect("clear write");
    let page = dbg
        .command(&format!("bpm {box_addr:x} w 3 if hits == 2"))
        .expect("page condition");
    assert!(page.contains("page"), "{page}");
    let stop = dbg.command("g").expect("second page hit");
    assert!(
        matches!(
            dbg.stop().expect("page stop").reason,
            StopReason::Breakpoint { ref kind, .. } if kind.contains("page")
        ),
        "{stop}"
    );
    let bp = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == box_addr)
        .expect("page bp");
    assert_eq!(bp.hits, 2, "{bp:?}");

    dbg.command("bc *").expect("clear page");
    dbg.command("bph hit if hits == 2").expect("hw before restart");
    dbg.command("restart").expect("restart");
    let _restart_bomb = Bomb::arm(dbg.pid().expect("restart pid"));
    let hit = dbg.symbol("hit").expect("hit after restart");
    let listed = dbg.command("bl").expect("bl after restart");
    assert!(listed.contains("hits == 2"), "{listed}");
    assert!(listed.contains(&dbg.loc(hit)), "{listed}");
    let stop = dbg.command("g").expect("second hit after restart");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let bp = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == hit)
        .expect("restarted bp");
    assert_eq!(bp.hits, 2, "{bp:?}");
}

#[test]
fn memory_breakpoint_stops_only_inside_the_range() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let hit = dbg.symbol("hit").expect("hit");
    let marker = dbg.symbol("marker").expect("marker");
    let touch = dbg.symbol("touch_marker").expect("touch_marker");
    run_until(&dbg, hit);

    let rows = dbg.disasm(hit, 8).expect("hit listing");
    assert!(rows.len() >= 3, "{rows:?}");
    let start = rows[1].addr;
    let len = rows[2].next.saturating_sub(start).max(2);
    dbg.command("bc *").expect("clear entry bp");
    let placed = dbg
        .command(&format!("bpm {start:x} x {len}"))
        .expect("exec range");
    assert!(placed.contains("page exec"), "{placed}");
    let stop = dbg.command("g").expect("exec range");
    let rip = reg(&dbg, "rip");
    assert!(
        rip >= start && rip < start + len,
        "rip {rip:#x} range {start:#x}+{len} {stop}"
    );
    assert_ne!(rip, hit, "stopped at the function entry, outside the range");
    assert!(
        matches!(
            dbg.stop().expect("exec stop").reason,
            StopReason::Breakpoint { ref kind, .. } if kind.contains("page")
        ),
        "{stop}"
    );

    dbg.command("bc *").expect("clear exec");
    dbg.command(&format!("bp {hit:x}")).expect("rearm hit");
    let stop = dbg.command("g").expect("next hit");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");

    let placed = dbg
        .command(&format!("bpm {marker:x} w 3"))
        .expect("range watch");
    assert!(placed.contains("page write 3"), "{placed}");
    let stop = dbg.command("g").expect("box write stays outside the marker range");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let watched = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == marker)
        .expect("marker bp");
    assert_eq!(watched.hits, 0, "{watched:?}");

    dbg.command(&format!("set rip {touch:x}")).expect("touch");
    let stop = dbg.command("g").expect("marker write");
    assert!(
        matches!(
            dbg.stop().expect("marker stop").reason,
            StopReason::Breakpoint { ref kind, .. } if kind.contains("page")
        ),
        "{stop}"
    );
    let watched = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == marker)
        .expect("marker hit");
    assert_eq!(watched.hits, 1, "{watched:?}");

    dbg.command("bc *").expect("clear marker");
    dbg.command(&format!("bpm {marker:x} w 3")).expect("range before restart");
    dbg.command("restart").expect("restart");
    let _restart = Bomb::arm(dbg.pid().expect("pid"));
    let hit = dbg.symbol("hit").expect("hit after restart");
    let marker = dbg.symbol("marker").expect("marker after restart");
    let reached = run_until(&dbg, hit);
    assert_eq!(reached.rip, hit, "{reached:?}");
    let stop = dbg.command("g").expect("box write after restart");
    assert!(stop.contains(&format!("{hit:#x}")), "{stop}");
    let watched = dbg
        .breakpoints()
        .into_iter()
        .find(|bp| bp.addr == marker)
        .expect("marker after restart");
    assert_eq!(watched.hits, 0, "{watched:?}");
}

fn exportlib() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("exportlib.so")
}

fn importlib() -> PathBuf {
    PathBuf::from(env!("OUT_DIR")).join("importlib.so")
}

fn reg(dbg: &Debugger, name: &str) -> u64 {
    dbg.registers()
        .expect("regs")
        .into_iter()
        .find(|row| row.name == name)
        .unwrap_or_else(|| panic!("{name}"))
        .value
}

#[test]
fn loadlib_stops_after_the_library_is_mapped() {
    let dbg = fresh();
    dbg.set_blocking(true);
    let text = dbg
        .command(&format!("loadlib {}", exportlib().display()))
        .expect("loadlib");
    let pid = dbg.pid().expect("pid");
    let _bomb = Bomb::arm(pid);
    assert!(text.contains("oliver_add"), "{text}");
    assert!(text.contains("oliver_answer"), "{text}");
    let maps = dbg.command("maps").expect("maps");
    assert!(maps.contains("exportlib.so"), "{maps}");
    let ready = dbg.symbol("oliver_loadlib_ready").expect("ready");
    assert_eq!(reg(&dbg, "rip"), ready);
    let listed = dbg.command("exports exportlib.so").expect("exports");
    assert!(listed.contains("oliver_sum7"), "{listed}");
}

#[test]
fn imports_lists_a_named_module() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp");
    dbg.command("g").expect("run");
    let program = dbg.command("imports").expect("imports");
    assert!(program.lines().any(|line| line == "usleep"), "{program}");
    let named = dbg.command("imports loop").expect("imports program");
    assert_eq!(named, program, "{named}");
    let libc = dbg.command("imports libc.so.6").expect("imports libc");
    assert_ne!(libc, "no module", "{libc}");
    assert_ne!(libc, program, "{libc}");
    assert!(
        libc.lines().any(|line| line == "calloc" || line == "__tls_get_addr"),
        "{libc}"
    );
    assert!(!libc.lines().any(|line| line == "usleep"), "{libc}");
    let missing = dbg.command("imports no-such-module.so").expect("missing");
    assert_eq!(missing, "no module", "{missing}");
    let exports = dbg.command("exports libc.so.6").expect("exports libc");
    assert!(exports.lines().any(|line| line.starts_with("malloc ")), "{exports}");
}

#[test]
fn got_names_cover_glob_dat_slots() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp");
    dbg.command("g").expect("run");
    let program = dbg.command("imports").expect("imports");
    assert!(program.lines().any(|line| line == "usleep"), "{program}");
    assert!(
        program.lines().any(|line| line == "__libc_start_main"),
        "{program}"
    );
    let inter = dbg.command("findinter __libc_start_main").expect("findinter");
    assert!(
        inter.to_ascii_lowercase().contains("__libc_start_main"),
        "{inter}"
    );
    let libc = dbg.command("imports libc.so.6").expect("imports libc");
    assert!(libc.lines().any(|line| line == "stdout"), "{libc}");
    assert!(libc.lines().any(|line| line == "calloc"), "{libc}");
    let exports = dbg.command("exports libc.so.6").expect("exports libc");
    assert!(exports.lines().any(|line| line.starts_with("malloc ")), "{exports}");

    let dbg = fresh();
    let stop = dbg.launch(&gotcall(), &[]).expect("launch gotcall");
    let _bomb = Bomb::arm(stop.pid);
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp");
    dbg.command("g").expect("run");
    let imports = dbg.command("imports").expect("imports");
    assert!(imports.lines().any(|line| line == "getpid"), "{imports}");
    assert_ne!(imports, "no imports", "{imports}");
    let main = dbg.symbol("main").expect("main");
    let listing = dbg.command(&format!("u {main:x} 8")).expect("listing");
    assert!(listing.to_ascii_lowercase().contains("getpid"), "{listing}");
    let rows = dbg.disasm(main, 8).expect("disasm");
    let call = rows
        .iter()
        .find(|row| row.text.to_ascii_lowercase().starts_with("call"))
        .expect("call");
    assert!(call.mem.is_some(), "{call:?}");
    let named = dbg
        .disasm(main, 8)
        .expect("disasm")
        .into_iter()
        .find(|row| row.addr == call.addr)
        .expect("call row");
    assert!(
        named.comment.to_ascii_lowercase().contains("getpid"),
        "{}",
        named.comment
    );
    let inter = dbg.command("findinter getpid").expect("findinter");
    assert!(
        inter.lines().any(|line| line.contains(&format!("{:#x}", call.addr))),
        "{inter}"
    );
    let found = dbg.command("findasm call getpid").expect("findasm");
    assert!(
        found.lines().any(|line| line.contains(&format!("{:#x}", call.addr))),
        "{found}"
    );
}

#[test]
fn imports_lists_a_loaded_library() {
    let dbg = fresh();
    dbg.set_blocking(true);
    dbg.command(&format!("loadlib {}", importlib().display()))
        .expect("loadlib");
    let pid = dbg.pid().expect("pid");
    let _bomb = Bomb::arm(pid);
    let host = dbg.command("imports").expect("host imports");
    let listed = dbg.command("imports importlib.so").expect("imports lib");
    assert!(listed.lines().any(|line| line == "usleep"), "{listed}");
    assert!(listed.lines().any(|line| line == "malloc"), "{listed}");
    assert_ne!(listed, host, "host {host}\nlib {listed}");
    let exports = dbg.command("exports importlib.so").expect("exports lib");
    assert!(exports.contains("oliver_import_probe"), "{exports}");
}

#[test]
fn call_returns_an_export_and_restores_registers() {
    let dbg = fresh();
    dbg.set_blocking(true);
    dbg.command(&format!("loadlib {}", exportlib().display()))
        .expect("loadlib");
    let pid = dbg.pid().expect("pid");
    let _bomb = Bomb::arm(pid);
    let rip = reg(&dbg, "rip");
    let rsp = reg(&dbg, "rsp");
    let rax = reg(&dbg, "rax");
    let sum = dbg.command("call oliver_add 3 4").expect("add");
    assert!(sum.contains("0x7"), "{sum}");
    assert_eq!(reg(&dbg, "rip"), rip);
    assert_eq!(reg(&dbg, "rsp"), rsp);
    assert_eq!(reg(&dbg, "rax"), rax);
    let answer = dbg.command("call oliver_answer").expect("answer");
    assert!(answer.contains("0x2a"), "{answer}");
    let wide = dbg.command("call oliver_sum7 1 2 3 4 5 6 7").expect("sum7");
    assert!(wide.contains("0x1c"), "{wide}");
    assert_eq!(reg(&dbg, "rip"), rip);
}

#[test]
fn loadlib_refuses_a_missing_library_and_a_live_session() {
    let dbg = fresh();
    dbg.set_blocking(true);
    let err = dbg
        .command("loadlib /tmp/oliverdbg-no-such-library.so")
        .unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");
    assert!(dbg.pid().is_none());

    let (live, _bomb) = launched();
    live.set_blocking(true);
    let err = live
        .command(&format!("loadlib {}", exportlib().display()))
        .unwrap_err();
    assert!(err.to_string().contains("kill or detach"), "{err}");
}

/// Produce an ELF core of the crash fixture.
/// A host that writes `/tmp/core.<name>.<pid>` keeps that kernel dump.
/// GitHub runners often leave no core file, so the crash is then traced
/// and the core is written from the SIGSEGV stop.
fn write_crash_core() -> (PathBuf, PathBuf) {
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("c{}{n}", std::process::id() % 100_000);
    let dir = std::env::temp_dir();
    let exe = dir.join(&name);
    std::fs::copy(crash_bin(), &exe).expect("copy crash");
    if let Some(core) = dump_kernel_core(&exe, &dir, &name) {
        return (exe, core);
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.current_dir(&dir);
    unsafe {
        cmd.pre_exec(|| {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("crash");
    let pid = child.id() as i32;
    wait_stop(pid);
    let rc = unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) };
    assert_eq!(rc, 0, "continue crash: {}", std::io::Error::last_os_error());
    let sig = wait_stop(pid);
    assert_eq!(sig, libc::SIGSEGV, "crash stop signal {sig}");
    let core = dir.join(format!("{name}.core"));
    write_elf_core(pid, &exe, &core);
    unsafe {
        libc::ptrace(libc::PTRACE_KILL, pid, 0, 0);
    }
    let _ = child.wait();
    (exe, core)
}

fn dump_kernel_core(exe: &std::path::Path, dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(exe);
    cmd.current_dir(dir);
    unsafe {
        cmd.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("crash");
    let pid = child.id();
    let status = child.wait().expect("wait crash");
    assert!(!status.success(), "crash fixture exited cleanly");
    let core = dir.join(format!("core.{name}.{pid}"));
    if core.is_file() {
        return Some(core);
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.starts_with(&format!("core.{name}.")) {
                return Some(ent.path());
            }
        }
    }
    None
}

fn wait_stop(pid: i32) -> i32 {
    let mut status = 0;
    let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(rc, pid, "waitpid: {}", std::io::Error::last_os_error());
    assert!(libc::WIFSTOPPED(status), "crash did not stop ({status})");
    libc::WSTOPSIG(status)
}

fn write_elf_core(pid: i32, exe: &std::path::Path, core: &std::path::Path) {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) };
    assert_eq!(rc, 0, "getregs: {}", std::io::Error::last_os_error());
    let mut fp: libc::user_fpregs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETFPREGS, pid, 0, &mut fp) };
    assert_eq!(rc, 0, "getfpregs: {}", std::io::Error::last_os_error());
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, pid, 0, &mut info) };
    assert_eq!(rc, 0, "getsiginfo: {}", std::io::Error::last_os_error());

    let maps_text = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("maps");
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).expect("mem");
    let mut loads = Vec::new();
    let mut files = Vec::new();
    for line in maps_text.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        let Some(off) = parts.next() else { continue };
        let _dev = parts.next();
        let _inode = parts.next();
        let path = parts.collect::<Vec<_>>().join(" ");
        let Some((start_s, end_s)) = range.split_once('-') else { continue };
        let start = u64::from_str_radix(start_s, 16).expect(start_s);
        let end = u64::from_str_radix(end_s, 16).expect(end_s);
        let file_off = u64::from_str_radix(off, 16).unwrap_or(0);
        if end <= start || !perms.starts_with('r') {
            continue;
        }
        let len = (end - start) as usize;
        if len > 8 * 1024 * 1024 {
            continue;
        }
        let mut bytes = vec![0u8; len];
        use std::os::unix::fs::FileExt;
        if mem.read_at(&mut bytes, start).ok() != Some(len) {
            continue;
        }
        let mut flags = 4u32;
        if perms.as_bytes().get(1) == Some(&b'w') {
            flags |= 2;
        }
        if perms.as_bytes().get(2) == Some(&b'x') {
            flags |= 1;
        }
        loads.push((start, flags, bytes));
        if !path.is_empty() {
            files.push((start, end, file_off / 4096, path));
        }
    }
    assert!(!loads.is_empty(), "crash maps had no readable memory");

    let mut prstatus = vec![0u8; 336];
    prstatus[0..4].copy_from_slice(&libc::SIGSEGV.to_le_bytes());
    prstatus[12..14].copy_from_slice(&(libc::SIGSEGV as i16).to_le_bytes());
    prstatus[32..36].copy_from_slice(&pid.to_le_bytes());
    let greg = [
        regs.r15, regs.r14, regs.r13, regs.r12, regs.rbp, regs.rbx, regs.r11, regs.r10, regs.r9,
        regs.r8, regs.rax, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.orig_rax, regs.rip, regs.cs,
        regs.eflags, regs.rsp, regs.ss, regs.fs_base, regs.gs_base, regs.ds, regs.es, regs.fs, regs.gs,
    ];
    for (i, value) in greg.iter().enumerate() {
        let at = 112 + i * 8;
        prstatus[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let fpregs = unsafe {
        std::slice::from_raw_parts(
            &fp as *const libc::user_fpregs_struct as *const u8,
            std::mem::size_of::<libc::user_fpregs_struct>(),
        )
    }
    .to_vec();
    let mut siginfo = vec![0u8; 128];
    siginfo[0..4].copy_from_slice(&info.si_signo.to_le_bytes());
    siginfo[8..12].copy_from_slice(&info.si_code.to_le_bytes());
    let fault = unsafe { info.si_addr() } as u64;
    siginfo[16..24].copy_from_slice(&fault.to_le_bytes());
    let mut prpsinfo = vec![0u8; 136];
    let comm = exe.file_name().unwrap().to_string_lossy();
    let comm_bytes = comm.as_bytes();
    let n = comm_bytes.len().min(15);
    prpsinfo[40..40 + n].copy_from_slice(&comm_bytes[..n]);
    let args = format!("{} ", exe.display());
    let arg_bytes = args.as_bytes();
    let n = arg_bytes.len().min(79);
    prpsinfo[56..56 + n].copy_from_slice(&arg_bytes[..n]);
    let mut nt_file = Vec::new();
    nt_file.extend_from_slice(&(files.len() as u64).to_le_bytes());
    nt_file.extend_from_slice(&4096u64.to_le_bytes());
    for (start, end, page_off, _) in &files {
        nt_file.extend_from_slice(&start.to_le_bytes());
        nt_file.extend_from_slice(&end.to_le_bytes());
        nt_file.extend_from_slice(&page_off.to_le_bytes());
    }
    for (_, _, _, path) in &files {
        nt_file.extend_from_slice(path.as_bytes());
        nt_file.push(0);
    }

    let mut notes = Vec::new();
    push_note(&mut notes, 1, &prstatus);
    push_note(&mut notes, 3, &prpsinfo);
    push_note(&mut notes, 0x5349_4749, &siginfo);
    push_note(&mut notes, 2, &fpregs);
    push_note(&mut notes, 0x4649_4c45, &nt_file);

    let phnum = 1 + loads.len();
    let mut offset = 64 + phnum * 56;
    let note_off = offset as u64;
    offset += notes.len();
    let mut load_offs = Vec::new();
    for (_, _, bytes) in &loads {
        offset = (offset + 7) & !7;
        load_offs.push(offset as u64);
        offset += bytes.len();
    }

    let mut out = vec![0u8; offset];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&4u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    write_phdr(&mut out, 0, 4, 0, note_off, 0, notes.len() as u64, notes.len() as u64);
    out[note_off as usize..note_off as usize + notes.len()].copy_from_slice(&notes);
    for (i, ((start, flags, bytes), file_off)) in loads.iter().zip(load_offs.iter()).enumerate() {
        write_phdr(
            &mut out,
            i + 1,
            1,
            *flags,
            *file_off,
            *start,
            bytes.len() as u64,
            bytes.len() as u64,
        );
        let at = *file_off as usize;
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    std::fs::write(core, out).expect("write core");
}

fn push_note(notes: &mut Vec<u8>, ntype: u32, desc: &[u8]) {
    let name = b"CORE\0";
    notes.extend_from_slice(&(name.len() as u32).to_le_bytes());
    notes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    notes.extend_from_slice(&ntype.to_le_bytes());
    notes.extend_from_slice(name);
    while notes.len() % 4 != 0 {
        notes.push(0);
    }
    notes.extend_from_slice(desc);
    while notes.len() % 4 != 0 {
        notes.push(0);
    }
}

fn write_phdr(out: &mut [u8], index: usize, p_type: u32, flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) {
    let at = 64 + index * 56;
    out[at..at + 4].copy_from_slice(&p_type.to_le_bytes());
    out[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
    out[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
    out[at + 16..at + 24].copy_from_slice(&vaddr.to_le_bytes());
    out[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
    out[at + 40..at + 48].copy_from_slice(&memsz.to_le_bytes());
    out[at + 48..at + 56].copy_from_slice(&0x1000u64.to_le_bytes());
}

#[test]
fn core_dump_shows_the_crash_and_refuses_to_run() {
    let (exe, core) = write_crash_core();
    let dbg = fresh();
    dbg.set_blocking(true);
    let stop = dbg
        .command(&format!("core {}", core.display()))
        .expect("core");
    assert!(stop.contains("SIGSEGV"), "{stop}");
    let crash = dbg.symbol("crash_here").expect("crash_here");
    let rip = reg(&dbg, "rip");
    assert!(rip >= crash && rip < crash + 64, "rip {rip:#x} crash {crash:#x}");
    let marker = dbg.symbol("marker").expect("marker");
    assert_eq!(u32_at(&dbg, marker), 0xa1b2c3d4);
    let maps = dbg.command("maps").expect("maps");
    assert!(maps.contains(exe.file_name().unwrap().to_str().unwrap()), "{maps}");
    let listing = dbg.command(&format!("u {rip:x}")).expect("disasm");
    assert!(!listing.trim().is_empty(), "{listing}");
    let run = dbg.command("g").unwrap_err();
    assert!(run.to_string().contains("read-only"), "{run}");
    let set = dbg.command("set rax 1").unwrap_err();
    assert!(set.to_string().contains("read-only"), "{set}");
    dbg.command("detach").expect("detach");
    let _ = std::fs::remove_file(&core);
    let _ = std::fs::remove_file(&exe);

    let (live, _bomb) = launched();
    let err = live
        .command(&format!("core {}", core.display()))
        .unwrap_err();
    assert!(err.to_string().contains("kill or detach"), "{err}");
}

#[test]
fn regs_or_stack_show_the_string_keep_tag_holds() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let keep = dbg.symbol("keep_tag").expect("keep_tag");
    let tag = dbg.symbol("tag").expect("tag");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main, "{stop:?}");
    let mut pointed = false;
    for _ in 0..80 {
        let bytes = dbg.read_mem(keep, 8).expect("keep_tag");
        if bytes.len() == 8 && u64::from_le_bytes(bytes.try_into().unwrap()) == tag {
            pointed = true;
            break;
        }
        dbg.command("t").expect("step");
    }
    assert!(pointed, "keep_tag did not point at tag");
    let regs = dbg.command("regs").expect("regs");
    let stack = dbg.command("stack 64").expect("stack");
    let shown = format!("{regs}\n{stack}");
    assert!(
        shown.contains("oliverdbg-unique-string"),
        "regs or stack should show the string keep_tag holds:\n{shown}"
    );
    let rip = dbg
        .registers()
        .expect("registers")
        .into_iter()
        .find(|row| row.name == "rip")
        .expect("rip");
    assert!(!rip.text.is_empty(), "rip should stay named: {rip:?}");
    dbg.command("set rax 0x2a").expect("small rax");
    let rax = dbg
        .registers()
        .expect("registers")
        .into_iter()
        .find(|row| row.name == "rax")
        .expect("rax");
    assert!(rax.text.is_empty(), "a bare integer should stay uncommented: {rax:?}");

    dbg.command(&format!("set rdi {tag:x}")).expect("rdi");
    dbg.command("trace 2").expect("trace");
    let saved = dbg.command("traceview 0").expect("traceview");
    assert!(saved.contains("trace row 0"), "{saved}");
    let browsed = dbg.command("regs").expect("saved regs");
    assert!(
        browsed.contains("oliverdbg-unique-string"),
        "a saved register row should still show the string:\n{browsed}"
    );
    dbg.command("traceview off").expect("traceview off");
}

#[test]
fn listing_shows_the_main_module_and_an_offset() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main, "{stop:?}");
    let module = dbg
        .modules()
        .into_iter()
        .find(|m| m.contains(main) && !m.name.starts_with('['))
        .expect("main module");
    let shown = dbg.loc(main);
    assert!(
        shown.starts_with(&format!("{}+", module.short())),
        "expected module+offset, got {shown}"
    );
    let listing = dbg.command("u main 4").expect("u");
    assert!(
        listing.contains(&shown),
        "listing should show {shown}, not only a 16-digit address:\n{listing}"
    );
    assert!(
        !listing.lines().any(|line| line.contains(&format!("{main:016x}"))),
        "listing still printed the absolute address:\n{listing}"
    );
    dbg.command("bp main").expect("bp");
    let bps = dbg.command("bl").expect("bl");
    assert!(bps.contains(&shown), "breakpoint list should show {shown}:\n{bps}");
    let callstack = dbg.command("k").expect("k");
    assert!(
        callstack.contains(&format!("{}+", module.short())),
        "call stack should show a module offset:\n{callstack}"
    );
    let stack = dbg.command("stack 8").expect("stack");
    assert!(!stack.is_empty(), "{stack}");
    let resolved = dbg.command(&format!("eval {shown}")).expect("eval loc");
    assert_eq!(dbg.eval(&shown).expect("eval"), main, "{resolved}");
    let off = main - module.base;
    let form = format!("{}+{off:#x}", module.short());
    let again = dbg.command(&format!("eval {form}")).expect("eval module+offset");
    assert_eq!(dbg.eval(&form).expect("module+offset"), main, "{again}");
}

#[test]
fn cxx_names_and_listing_show_the_demangled_signature() {
    let dbg = fresh();
    let stop = dbg.launch(&cxx_bin(), &[]).expect("launch");
    let _bomb = Bomb::arm(stop.pid);
    dbg.set_blocking(true);
    let add = dbg.symbol("oliver_add").expect("oliver_add");
    assert_eq!(dbg.eval("oliver_add").expect("eval oliver_add"), add);
    assert_eq!(dbg.eval("_Z10oliver_addii").expect("eval mangled"), add);
    let names = dbg.command("names oliver_add").expect("names");
    assert!(
        names.contains("oliver_add(int, int)"),
        "names should show the demangled signature:\n{names}"
    );
    assert!(
        !names.lines().any(|line| line.split_whitespace().last() == Some("_Z10oliver_addii")),
        "names still listed only the mangled symbol:\n{names}"
    );
    let hit = run_until(&dbg, add);
    assert_eq!(hit.rip, add, "{hit:?}");
    let listing = dbg.command("u oliver_add 6").expect("u");
    assert!(
        listing.contains("oliver_add(int, int)"),
        "listing should show the demangled signature:\n{listing}"
    );
    assert!(
        !listing.contains("_Z10oliver_addii"),
        "listing still showed the mangled name:\n{listing}"
    );
    let callstack = dbg.command("k").expect("k");
    assert!(
        callstack.contains("oliver_add(int, int)"),
        "call stack should show the demangled name:\n{callstack}"
    );
}

fn names_list(dbg: &Debugger, filter: &str, name: &str) -> String {
    let names = dbg.command(&format!("names {filter}")).expect("names");
    assert!(
        names.split_whitespace().any(|word| word == name),
        "names should list {name}:\n{names}"
    );
    names
}

fn lm_line_for(dbg: &Debugger, short: &str) -> String {
    let mods = dbg.command("lm").expect("lm");
    mods.lines()
        .find(|line| line.ends_with(&format!(" {short}")) || line.ends_with(short))
        .unwrap_or_else(|| panic!("lm missing {short}:\n{mods}"))
        .to_string()
}

#[test]
fn padded_elf_over_64_mib_still_resolves_names_and_entry() {
    let unpadded = largesym_bin();
    let plain = fresh();
    let plain_stop = plain.launch(&unpadded, &[]).expect("launch unpadded");
    let _plain_bomb = Bomb::arm_ticks(plain_stop.pid, 200);
    let export = plain.eval("large_export").expect("eval large_export");
    let note = plain.eval("large_note").expect("eval large_note");
    assert_eq!(plain.symbol("large_export").expect("large_export"), export);
    assert_eq!(plain.symbol("large_note").expect("large_note"), note);
    names_list(&plain, "large_export", "large_export");
    names_list(&plain, "large_note", "large_note");

    let dir = std::env::temp_dir().join(format!(
        "oliverdbg-largesym-{}-{}",
        std::process::id(),
        plain_stop.pid
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("pad dir");
    let padded = dir.join("largesym");
    std::fs::copy(&unpadded, &padded).expect("copy largesym");
    pad_past_64_mib(&padded);

    let dbg = fresh();
    dbg.command("entrypause entry").expect("entrypause");
    let launched = dbg
        .command(&format!("launch {}", padded.display()))
        .expect("launch padded");
    let _bomb = Bomb::arm_ticks(dbg.pid().expect("pid"), 200);
    let (file_entry, _) = elf_entry_and_pie(&padded);
    let module = program_module(&dbg, &padded);
    let entry = file_entry.wrapping_add(module.bias);
    assert_eq!(dbg.stop().expect("stop").rip, entry, "{launched}");
    assert_ne!(entry, 0, "padded ELF entry");
    assert_eq!(
        dbg.eval("large_export").expect("padded large_export"),
        dbg.symbol("large_export").expect("symbol export")
    );
    assert_eq!(
        dbg.eval("large_note").expect("padded large_note"),
        dbg.symbol("large_note").expect("symbol note")
    );
    names_list(&dbg, "large_export", "large_export");
    names_list(&dbg, "large_note", "large_note");
    let line = lm_line_for(&dbg, "largesym");
    assert!(
        !line.contains("entry 0x0"),
        "lm should print a non-zero entry for the padded module:\n{line}"
    );
    assert!(line.contains(" dwarf "), "{line}");
    let facts = oliverdbg::symbols::module_facts(padded.to_str().expect("path")).expect("padded facts");
    assert_ne!(facts.entry, 0, "padded module_facts entry");
    assert_eq!(facts.format, "dwarf");
    let _ = std::fs::remove_dir_all(&dir);
}

fn find_hits(text: &str) -> Vec<u64> {
    if text.trim() == "not found" {
        return Vec::new();
    }
    text.lines()
        .map(|line| u64::from_str_radix(line.trim().trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("find line {line}")))
        .collect()
}

#[test]
fn find_matches_masks_utf16_and_continues() {
    let (dbg, _bomb) = launched();
    let tag = dbg.symbol("tag").expect("tag");
    let exact = dbg.command("find oliverdbg-unique-string").expect("exact find");
    assert!(
        find_hits(&exact).contains(&tag),
        "exact find missed tag {tag:#x}:\n{exact}"
    );

    let text = dbg.command("mapalloc 1000").expect("alloc bytes");
    let page = u64::from_str_radix(text.trim_start_matches("0x"), 16).expect(&text);
    let run = [0xde, 0xad, 0x5a, 0xf1, 0x6e, 0xc3, 0x91];
    let mut planted = Vec::new();
    for i in 0..33u64 {
        let addr = page + i * 16;
        dbg.write_mem(addr, &run, false).expect("plant bytes");
        planted.push(addr);
    }
    let masked = dbg.command("find de ad ? f1 6e c3 91").expect("masked find");
    let masked_hits = find_hits(&masked);
    assert_eq!(masked_hits.len(), 32, "{masked}");
    assert!(
        planted.iter().take(32).all(|addr| masked_hits.contains(addr)),
        "masked find missed a planted run:\n{masked}"
    );
    let again = dbg.command("findnext").expect("findnext");
    let again_hits = find_hits(&again);
    assert!(
        again_hits.contains(&planted[32]),
        "repeat did not continue to {:#x}:\n{again}",
        planted[32]
    );
    assert!(
        again_hits.iter().all(|addr| !masked_hits.contains(addr)),
        "repeat listed a previous hit:\n{again}"
    );
    let bare = dbg.command("find de ad 5a f1 6e c3 91").expect("exact bytes");
    assert!(
        find_hits(&bare).contains(&planted[0]),
        "exact byte find missed {:#x}:\n{bare}",
        planted[0]
    );

    let wide_text = dbg.command("mapalloc 1000").expect("alloc utf16");
    let wide_page = u64::from_str_radix(wide_text.trim_start_matches("0x"), 16).expect(&wide_text);
    let mut wide = Vec::new();
    for unit in "odbg16-plant".encode_utf16() {
        wide.extend(unit.to_le_bytes());
    }
    dbg.write_mem(wide_page, &wide, false).expect("plant utf16");
    let utf = dbg.command("find utf16 odbg16-plant").expect("utf16 find");
    assert!(
        find_hits(&utf).contains(&wide_page),
        "utf16 find missed {wide_page:#x}:\n{utf}"
    );

    let code_text = dbg.command("mapalloc 1000").expect("alloc code");
    let code = u64::from_str_radix(code_text.trim_start_matches("0x"), 16).expect(&code_text);
    let code_run = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6];
    dbg.write_mem(code, &code_run, false).expect("plant code");
    dbg.command(&format!("mapprot {code:x} rx")).expect("rx");
    let maps = dbg.command("maps").expect("maps");
    assert!(
        maps.lines().any(|line| line.contains(&format!("{code:016x}")) && line.contains("r-x")),
        "{maps}"
    );
    let in_code = dbg.command("find a1 b2 ? d4 e5 f6").expect("masked find in rx");
    assert!(
        find_hits(&in_code).contains(&code),
        "masked find missed executable {code:#x}:\n{in_code}"
    );
}

#[test]
fn search_and_reference_results_keep_a_follow_address() {
    let (dbg, _bomb) = launched();
    let tag = dbg.symbol("tag").expect("tag");
    let found = dbg.command("find oliverdbg-unique-string").expect("find");
    assert!(found.contains(&format!("{tag:#x}")), "{found}");
    let find_rows = dbg.listed_rows();
    assert!(
        find_rows.iter().any(|row| row.addr == tag),
        "find rows missed {tag:#x}: {:?}",
        find_rows.iter().map(|row| row.addr).collect::<Vec<_>>()
    );
    assert_eq!(dbg.listed_text(), found);

    let asm = dbg.command("findasm call usleep").expect("findasm");
    let asm_addr = asm
        .lines()
        .find_map(|line| u64::from_str_radix(line.split_whitespace().next()?.trim_start_matches("0x"), 16).ok())
        .expect(&asm);
    assert!(
        dbg.listed_rows().iter().any(|row| row.addr == asm_addr),
        "findasm rows missed {asm_addr:#x}"
    );
    assert!(dbg.listed_rows().iter().any(|row| row.text.contains("call")), "{:?}", dbg.listed_rows());

    dbg.command("analyze").expect("analyze");
    let main = dbg.symbol("main").expect("main");
    let xrefs = dbg.command(&format!("xref {main:x}")).expect("xref");
    if !xrefs.starts_with("no xrefs") {
        let first = u64::from_str_radix(xrefs.lines().next().unwrap().trim_start_matches("0x"), 16).expect(&xrefs);
        assert!(
            dbg.listed_rows().iter().any(|row| row.addr == first),
            "xref rows missed {first:#x}:\n{xrefs}"
        );
    }

    let scanned = dbg.command("scan u32 eq 0").expect("scan");
    assert!(scanned.contains("hits"), "{scanned}");
    let list = dbg.command("scanlist").expect("scanlist");
    if !list.starts_with("no hits") {
        let hit = list
            .lines()
            .find_map(|line| {
                let tok = line.split_whitespace().next()?;
                let hex = tok.strip_prefix("0x")?;
                u64::from_str_radix(hex, 16).ok()
            })
            .expect(&list);
        assert!(
            dbg.listed_rows().iter().any(|row| row.addr == hit),
            "scanlist rows missed {hit:#x}:\n{list}"
        );
    }
    assert_eq!(dbg.command("find oliverdbg-unique-string").expect("find again"), found);
}

fn sig_addr(text: &str, name: &str) -> u64 {
    let line = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap_or_else(|| panic!("{name} missing:\n{text}"));
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap().trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("bad sig line {line}"))
}

#[test]
fn sig_names_library_wrappers_in_a_stripped_copy() {
    let dbg = fresh();
    let stop = dbg.launch(&sigcopy(), &[]).expect("launch sigcopy");
    let _bomb = Bomb::arm(stop.pid);
    assert!(dbg.symbol("getpid").is_err(), "stripped copy still has a getpid symbol");
    let before = dbg.command("names getpid").unwrap_or_default();
    assert!(!before.to_ascii_lowercase().contains("getpid"), "{before}");

    let sig = dbg.command("sig").expect("sig");
    assert!(!sig.contains("dec_ecx"), "{sig}");
    let getpid = sig_addr(&sig, "getpid");
    let gettid = sig_addr(&sig, "gettid");
    let pause = sig_addr(&sig, "pause");
    assert_ne!(getpid, gettid, "{sig}");
    assert_eq!(dbg.read_mem(getpid, 4).unwrap(), vec![0xf3, 0x0f, 0x1e, 0xfa], "{sig}");
    assert_eq!(dbg.read_mem(getpid + 4, 5).unwrap(), vec![0xb8, 0x27, 0x00, 0x00, 0x00], "{sig}");
    assert_eq!(dbg.eval("getpid").expect("eval getpid"), getpid);
    assert_eq!(dbg.eval("gettid").expect("eval gettid"), gettid);
    assert_eq!(dbg.eval("pause").expect("eval pause"), pause);
    let names = dbg.command("names getpid").expect("names");
    assert!(names.contains(&format!("{getpid:#x}")) || names.to_ascii_lowercase().contains("getpid"), "{names}");
    let only = dbg.command("sig getpid").expect("sig getpid");
    assert!(only.lines().all(|line| line.starts_with("getpid ")), "{only}");
    assert!(only.contains(&format!("{getpid:#x}")), "{only}");
}

#[test]
fn sig_finds_libc_getpid_and_a_planted_wrapper() {
    let (dbg, _bomb) = launched();
    let main = dbg.symbol("main").expect("main");
    run_until(&dbg, main);
    let libc_getpid = dbg.eval("getpid").expect("libc getpid");
    let sig = dbg.command("sig getpid").expect("sig getpid");
    assert!(
        sig.lines().any(|line| line.contains(&format!("{libc_getpid:#x}"))),
        "libc getpid {libc_getpid:#x} missing:\n{sig}"
    );

    let text = dbg.command("mapalloc 1000").expect("alloc");
    let page = u64::from_str_radix(text.trim_start_matches("0x"), 16).expect(&text);
    let wrapper = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 0x6e, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3,
    ];
    dbg.write_mem(page, &wrapper, false).expect("plant getppid");
    dbg.command(&format!("mapprot {page:x} rx")).expect("rx");
    let planted = dbg.command("sig getppid").expect("sig getppid");
    assert!(
        planted.lines().any(|line| line.contains(&format!("{page:#x}"))),
        "planted getppid {page:#x} missing:\n{planted}"
    );
    assert!(!planted.contains("dec_ecx"), "{planted}");
}

#[test]
fn source_lists_files_and_opens_another_file() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    run_until(&dbg, main);
    let pane = dbg.source_pane().expect("source pane");
    assert_eq!(pane.file, "loop.c");
    assert!(
        pane.rows.iter().any(|row| row.text.contains("#include <pthread.h>")),
        "default pane is still only the current function"
    );
    assert!(pane.rows.iter().any(|row| row.text.contains("trick")));
    assert!(pane.rows.len() > 120, "pane stopped at {} lines", pane.rows.len());
    let files = dbg.command("source files").expect("source files");
    assert!(files.contains("loop.c"), "{files}");
    let opened = dbg.command("source loop.c:1").expect("source loop.c:1");
    assert!(opened.contains("#include <pthread.h>"), "{opened}");
    assert!(opened.lines().any(|line| line.starts_with(">   1 ")), "{opened}");
    let pinned = dbg.source_pane().expect("pinned pane");
    assert!(pinned.rows.iter().any(|row| row.line == 1 && row.current));
    let missing = dbg.command("source no-such-file.c").unwrap_err();
    assert!(missing.to_string().contains("no source file"), "{missing}");
    let follow = dbg.command("source").expect("source");
    assert!(follow.contains("int main(void)"), "{follow}");

    let other = fresh();
    other.set_blocking(true);
    let stop = other.launch(&srcbrowse(), &[]).expect("launch srcbrowse");
    let _bomb = Bomb::arm(stop.pid);
    let browse_main = other.symbol("main").expect("srcbrowse main");
    run_until(&other, browse_main);
    let here = other.source_pane().expect("srcbrowse pane");
    assert_eq!(here.file, "srcbrowse.c");
    let peer = other.command("source srcpeer.c").expect("source srcpeer.c");
    assert!(peer.contains("srcpeer_mark"), "{peer}");
    let browsed = other.source_pane().expect("peer pane");
    assert_eq!(browsed.file, "srcpeer.c");
    assert!(browsed.rows.iter().any(|row| row.text.contains("return 7")));
    other.command("t").expect("step");
    let after = other.source_pane().expect("after step");
    assert_ne!(after.file, "srcpeer.c", "browse stayed after the instruction pointer moved");
}

fn scan_addr(text: &str, name: &str) -> u64 {
    let line = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap_or_else(|| panic!("{name} missing:\n{text}"));
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap().trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("bad libscan line {line}"))
}

#[test]
fn libscan_names_functions_from_an_object_and_an_archive() {
    let dbg = fresh();
    dbg.set_blocking(true);
    let stop = dbg.launch(&libscan_bin(), &[]).expect("launch libscan");
    let _bomb = Bomb::arm(stop.pid);
    assert!(dbg.symbol("libscan_mark").is_err(), "stripped copy still has libscan_mark");
    let before = dbg.command("names libscan_mark").unwrap_or_default();
    assert!(!before.contains("libscan_mark"), "{before}");

    let missing = dbg.command("libscan").unwrap_err();
    assert!(missing.to_string().contains("libscan <path>"), "{missing}");
    let absent = dbg.command("libscan /tmp/oliverdbg-no-such-object.o").unwrap_err();
    assert!(absent.to_string().contains("cannot read"), "{absent}");
    let linked = dbg
        .command(&format!("libscan {}", libscan_bin().display()))
        .unwrap_err();
    assert!(linked.to_string().contains("not an object file"), "{linked}");

    let scanned = dbg
        .command(&format!("libscan {}", libscan_obj().display()))
        .expect("libscan object");
    let mark = scan_addr(&scanned, "libscan_mark");
    let peer = scan_addr(&scanned, "libscan_peer");
    assert_ne!(mark, peer, "{scanned}");
    assert_eq!(dbg.eval("libscan_mark").expect("eval mark"), mark);
    assert_eq!(dbg.eval("libscan_peer").expect("eval peer"), peer);
    let names = dbg.command("names libscan_mark").expect("names");
    assert!(names.contains("libscan_mark"), "{names}");
    let bytes = dbg.read_mem(mark, 32).expect("mark bytes");
    assert!(
        bytes.windows(4).any(|window| window == [0xdf, 0x9b, 0x57, 0x13]),
        "libscan_mark lost its constant: {bytes:?}"
    );

    let again = fresh();
    again.set_blocking(true);
    let stop = again.launch(&libscan_bin(), &[]).expect("launch archive");
    let _bomb = Bomb::arm(stop.pid);
    let archived = again
        .command(&format!("libscan {}", libscan_archive().display()))
        .expect("libscan archive");
    let archived_mark = scan_addr(&archived, "libscan_mark");
    assert_eq!(again.eval("libscan_mark").expect("eval archive mark"), archived_mark);
    let dir = libscan_obj().parent().expect("out dir").to_path_buf();
    let from_dir = again
        .command(&format!("libscan {}", dir.display()))
        .expect("libscan dir");
    assert!(from_dir.contains("libscan_mark"), "{from_dir}");
}

#[test]
fn padded_ctor_over_64_mib_still_stops_on_the_constructor() {
    let dir = std::env::temp_dir().join(format!(
        "oliverdbg-pad-ctor-live-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("pad dir");
    let padded = dir.join("ctor.so");
    std::fs::copy(ctor_so(), &padded).expect("copy ctor.so");
    pad_past_64_mib(&padded);

    let dbg = fresh();
    dbg.set_blocking(true);
    let stop = dbg
        .launch(&ctorhost(), &[padded.display().to_string()])
        .expect("launch ctorhost");
    let _bomb = Bomb::arm_ticks(stop.pid, 200);
    let before = dbg.symbol("before_load").expect("before_load");
    dbg.command(&format!("bp {before:x}")).expect("bp");
    let at_before = dbg.command("g").expect("before load");
    assert!(at_before.contains("breakpoint"), "{at_before}");
    dbg.command("bc *").expect("clear");
    dbg.command("modbreak on").expect("modbreak");
    let mapped = dbg.command("g").expect("load padded ctor");
    assert!(dbg.breakpoints().is_empty(), "user breakpoint planted the module stop");
    assert!(mapped.contains("new module"), "{mapped}");
    assert!(mapped.contains("ctor.so"), "{mapped}");
    assert!(!mapped.contains("breakpoint"), "{mapped}");
    let ctor = dbg.symbol("oliver_ctor").expect("oliver_ctor");
    assert_eq!(dbg.eval("oliver_ctor").expect("eval ctor"), ctor);
    let names = dbg.command("names oliver_ctor").expect("names");
    assert!(names.contains("oliver_ctor"), "{names}");
    let init = dbg.command("g").expect("constructor");
    assert!(dbg.breakpoints().is_empty(), "constructor stop is a user breakpoint");
    assert!(init.contains(&format!("rip {ctor:#x}")), "{init}");
    assert!(init.contains(&format!("init_array {ctor:#x}")), "{init}");
    assert!(!init.contains("breakpoint"), "{init}");
    assert_eq!(dbg.stop().expect("stop").rip, ctor);
    let _ = std::fs::remove_dir_all(&dir);
}

fn proc_addr(text: &str) -> u64 {
    u64::from_str_radix(
        text.split_whitespace()
            .next()
            .unwrap_or(text)
            .trim_start_matches("0x"),
        16,
    )
    .unwrap_or_else(|_| panic!("procedure line {text}"))
}

#[test]
fn next_and_previous_procedure_walk_function_starts() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    run_until(&dbg, main);
    let next = dbg.command("nproc").expect("nproc");
    let next_addr = proc_addr(&next);
    assert!(next_addr > main, "next {next} is not after main {main:#x}");
    assert!(
        dbg.listed_rows().iter().any(|row| row.addr == next_addr),
        "nproc row missed {next_addr:#x}"
    );
    let back = dbg.command(&format!("pproc {next_addr:x}")).expect("pproc from next");
    assert_eq!(proc_addr(&back), main, "previous of {next} is {back}");
    let inside = main + 4;
    let from_inside = dbg.command(&format!("pproc {inside:x}")).expect("pproc inside main");
    assert_eq!(proc_addr(&from_inside), main, "{from_inside}");
    let next_inside = dbg.command(&format!("nproc {inside:x}")).expect("nproc inside main");
    assert_eq!(proc_addr(&next_inside), next_addr, "{next_inside}");
    let prev = dbg.command("pproc").expect("pproc");
    assert!(proc_addr(&prev) < main, "previous {prev} is not before main {main:#x}");
    let again = dbg.command("nextproc").expect("nextproc");
    assert_eq!(proc_addr(&again), next_addr, "{again}");
    let missing = dbg.command("nproc").is_ok();
    assert!(missing);
    let mut cursor = next_addr;
    let mut steps = 0usize;
    loop {
        match dbg.command(&format!("nproc {cursor:x}")) {
            Ok(line) => {
                let addr = proc_addr(&line);
                assert!(addr > cursor, "{line}");
                cursor = addr;
                steps += 1;
                assert!(steps < 10_000, "procedure walk did not end");
            }
            Err(err) => {
                assert!(err.to_string().contains("no next procedure"), "{err}");
                break;
            }
        }
    }
}

fn xref_addrs(text: &str) -> Vec<u64> {
    let mut addrs: Vec<u64> = text
        .lines()
        .filter_map(|line| {
            let tok = line.split_whitespace().next()?;
            u64::from_str_radix(tok.trim_start_matches("0x"), 16).ok()
        })
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

#[test]
fn next_and_previous_reference_walk_xref_sites() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    run_until(&dbg, main);
    dbg.command("analyze").expect("analyze");
    let box_addr = dbg.symbol("box").expect("box");
    let listed = dbg.command(&format!("xref {box_addr:x}")).expect("xref box");
    let sites = xref_addrs(&listed);
    assert!(sites.len() >= 2, "box needs two references: {listed}");
    let first = sites[0];
    let second = sites[1];
    let next = dbg.command(&format!("nref {first:x}")).expect("nref from first");
    assert_eq!(proc_addr(&next), second, "{next}");
    assert!(
        dbg.listed_rows().iter().any(|row| row.addr == second),
        "nref row missed {second:#x}"
    );
    let back = dbg.command(&format!("pref {second:x}")).expect("pref from second");
    assert_eq!(proc_addr(&back), first, "{back}");
    let from_main = dbg.command("nref").expect("nref from main");
    let after_main = sites.iter().copied().find(|addr| *addr > main).expect("reference after main");
    assert_eq!(proc_addr(&from_main), after_main, "{from_main}");
    let before_main = sites.iter().copied().rev().find(|addr| *addr < main).expect("reference before main");
    let prev = dbg.command("pref").expect("pref from main");
    assert_eq!(proc_addr(&prev), before_main, "{prev}");
    let last = *sites.last().expect("last");
    let missing = dbg.command(&format!("nref {last:x}")).expect_err("no next reference");
    assert!(missing.to_string().contains("no next reference"), "{missing}");
    let first_prev = dbg.command(&format!("pref {first:x}")).expect_err("no previous reference");
    assert!(first_prev.to_string().contains("no previous reference"), "{first_prev}");
    let hit = dbg.symbol("hit").expect("hit");
    let callers = dbg.command(&format!("xref {hit:x}")).expect("xref hit");
    let hit_sites = xref_addrs(&callers);
    assert!(!hit_sites.is_empty(), "{callers}");
    let from_hit = dbg.command(&format!("nref {hit:x}")).expect("nref from hit");
    assert!(hit_sites.contains(&proc_addr(&from_hit)), "{from_hit} not in {callers}");
}

#[test]
fn comments_lists_every_user_comment() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let hit = dbg.symbol("hit").expect("hit");
    run_until(&dbg, main);
    assert_eq!(dbg.command("comments").expect("empty comments"), "no comments");
    dbg.command(&format!("comment {hit:x} increments box")).expect("comment hit");
    dbg.command(&format!("comment {main:x} entry of the loop")).expect("comment main");
    let listed = dbg.command("comments").expect("comments");
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "{listed}");
    let first = u64::from_str_radix(lines[0].split_whitespace().next().unwrap().trim_start_matches("0x"), 16).expect("first addr");
    let second = u64::from_str_radix(lines[1].split_whitespace().next().unwrap().trim_start_matches("0x"), 16).expect("second addr");
    assert!(first < second, "{listed}");
    assert!(listed.contains("increments box"), "{listed}");
    assert!(listed.contains("entry of the loop"), "{listed}");
    assert!(listed.contains(&format!("{hit:#x}")), "{listed}");
    assert!(listed.contains(&format!("{main:#x}")), "{listed}");
    assert!(
        dbg.listed_rows().iter().any(|row| row.addr == hit) && dbg.listed_rows().iter().any(|row| row.addr == main),
        "comment rows missed a follow address: {:?}",
        dbg.listed_rows()
    );
    let filtered = dbg.command("comments increments").expect("filter");
    assert!(filtered.contains("increments box"), "{filtered}");
    assert!(!filtered.contains("entry of the loop"), "{filtered}");
    let row = dbg.disasm(hit, 1).expect("disasm hit").remove(0);
    assert!(row.comment.contains("increments box"), "{:?}", row.comment);
    let rows = dbg.comment_rows();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().any(|row| row.addr == hit && row.text == "increments box"), "{rows:?}");
}

#[test]
fn switches_lists_the_loop_jump_table() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let sw = dbg.symbol("sw").expect("sw");
    run_until(&dbg, main);
    let listed = dbg.command("switches").expect("switches");
    assert_ne!(listed, "no switches", "{listed}");
    let row = listed
        .lines()
        .find(|line| line.contains("sw"))
        .unwrap_or_else(|| panic!("no sw row in {listed}"));
    let jump = u64::from_str_radix(row.split_whitespace().next().unwrap().trim_start_matches("0x"), 16).expect("jump");
    assert!(jump > sw, "jump {jump:#x} sw {sw:#x} {row}");
    let insn = dbg.disasm(jump, 1).expect("disasm jump").remove(0);
    assert!(insn.text.contains("jmp"), "{:?}", insn.text);
    assert!(
        dbg.listed_rows().iter().any(|item| item.addr == jump),
        "switch rows missed a follow address: {:?}",
        dbg.listed_rows()
    );
    let filtered = dbg.command("switches sw").expect("filter");
    assert!(filtered.contains(&format!("{jump:#x}")), "{filtered}");
    assert_eq!(dbg.command("switches missing-switch").expect("missing"), "no switches");
    dbg.command("analyze").expect("analyze");
    let rows = dbg.switch_rows();
    assert!(rows.iter().any(|item| item.addr == jump && item.cases.len() >= 6), "{rows:?}");
    let case = rows.iter().find(|item| item.addr == jump).expect("sw table").cases[0];
    let cases = dbg.command(&format!("xref {case:x}")).expect("xref case");
    assert!(cases.contains(&format!("{jump:#x}")), "{cases}");
}

#[test]
fn cascades_lists_the_loop_compare_chain() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let cascade = dbg.symbol("cascade").expect("cascade");
    let chainif = dbg.symbol("chainif").expect("chainif");
    run_until(&dbg, main);
    let listed = dbg.command("cascades").expect("cascades");
    assert_ne!(listed, "no cascades", "{listed}");
    let row = listed
        .lines()
        .find(|line| line.contains("cascade"))
        .unwrap_or_else(|| panic!("no cascade row in {listed}"));
    let start = u64::from_str_radix(row.split_whitespace().next().unwrap().trim_start_matches("0x"), 16).expect("start");
    assert!(start >= cascade, "start {start:#x} cascade {cascade:#x} {row}");
    assert!(row.contains("0x1=") && row.contains("0x2=") && row.contains("0x3="), "{row}");
    let insn = dbg.disasm(start, 1).expect("disasm compare").remove(0);
    assert!(insn.text.to_ascii_lowercase().contains("cmp"), "{:?}", insn.text);
    assert!(
        dbg.listed_rows().iter().any(|item| item.addr == start),
        "cascade rows missed a follow address: {:?}",
        dbg.listed_rows()
    );
    let filtered = dbg.command("cascades cascade").expect("filter");
    assert!(filtered.contains(&format!("{start:#x}")), "{filtered}");
    assert_eq!(dbg.command("cascades missing-cascade").expect("missing"), "no cascades");
    let chained = dbg.command("cascades chainif").expect("chainif");
    assert!(chained.contains("chainif"), "{chained}");
    let chain_row = dbg
        .cascade_rows()
        .into_iter()
        .find(|item| item.addr >= chainif && item.cases.len() >= 3)
        .expect("chainif cascade");
    assert!(chain_row.cases.iter().any(|(value, _)| *value == 4), "{chain_row:?}");
    dbg.command("analyze").expect("analyze");
    let rows = dbg.cascade_rows();
    let found = rows.iter().find(|item| item.addr == start).expect("stored cascade");
    assert!(found.cases.len() >= 3, "{found:?}");
    let case = found.cases[0].1;
    let cases = dbg.command(&format!("xref {case:x}")).expect("xref case");
    assert!(cases.contains(&format!("{start:#x}")), "{cases}");
    let report = dbg.command("analyze").expect("analyze again");
    assert!(report.contains("cascade cases"), "{report}");
}

#[test]
fn loops_lists_nested_counted_loops() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let nest = dbg.symbol("nest_loops").expect("nest_loops");
    let spin = dbg.symbol("spin_back").expect("spin");
    let forks = dbg.symbol("two_forks").expect("two_forks");
    run_until(&dbg, main);
    let listed = dbg.command("loops").expect("loops");
    assert_ne!(listed, "no loops", "{listed}");
    let nest_rows: Vec<&str> = listed.lines().filter(|line| line.contains("nest_loops")).collect();
    assert!(nest_rows.len() >= 2, "{listed}");
    let inner = nest_rows
        .iter()
        .find(|line| line.contains("depth 2"))
        .unwrap_or_else(|| panic!("no depth 2 nest_loops row in {listed}"));
    let outer = nest_rows
        .iter()
        .find(|line| line.contains("depth 1"))
        .unwrap_or_else(|| panic!("no depth 1 nest_loops row in {listed}"));
    assert!(inner.contains("+1") || inner.contains("+0x1"), "{inner}");
    assert!(outer.contains("+2") || outer.contains("+0x2"), "{outer}");
    let start = u64::from_str_radix(inner.split_whitespace().next().unwrap().trim_start_matches("0x"), 16).expect("start");
    assert!(start >= nest, "start {start:#x} nest {nest:#x} {inner}");
    assert!(
        dbg.listed_rows().iter().any(|item| item.addr == start),
        "loop rows missed a follow address: {:?}",
        dbg.listed_rows()
    );
    let filtered = dbg.command("loops nest_loops").expect("filter");
    assert!(filtered.contains("nest_loops"), "{filtered}");
    assert_eq!(dbg.command("loops missing-loop").expect("missing"), "no loops");
    let spin_listed = dbg.command("loops spin_back").expect("spin loops");
    assert!(spin_listed.contains("spin_back"), "{spin_listed}");
    assert!(spin_listed.contains("depth 1"), "{spin_listed}");
    let spin_row = dbg
        .loop_rows()
        .into_iter()
        .find(|item| item.addr >= spin && item.name.contains("spin_back"))
        .expect("spin_back loop");
    assert_eq!(spin_row.depth, 1, "{spin_row:?}");
    let forks_listed = dbg.command("loops two_forks").expect("two_forks");
    assert!(forks_listed.contains("two_forks"), "{forks_listed}");
    let fork_row = dbg
        .loop_rows()
        .into_iter()
        .find(|item| item.addr >= forks && item.name.contains("two_forks"))
        .expect("two_forks loop");
    let back = dbg.disasm(fork_row.end, 1).expect("fork latch").remove(0);
    assert!(back.text.to_ascii_lowercase().contains("jmp"), "{:?}", back.text);
    dbg.command("loops").expect("loops again");
    let marked = dbg.disasm(nest, 16).expect("nest listing");
    assert!(
        marked.iter().any(|row| row.gutter.chars().all(|c| c.is_ascii_digit()) && !row.gutter.is_empty()),
        "{marked:?}"
    );
    let report = dbg.command("analyze").expect("analyze");
    assert!(report.contains(" loops"), "{report}");
    let stored = dbg.loop_rows();
    assert!(stored.iter().any(|item| item.depth == 2 && item.name.contains("nest_loops")), "{stored:?}");
}

#[test]
fn prediction_fills_a_call_that_is_not_the_stop() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let join = dbg.symbol("predict_join").expect("predict_join");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    let report = dbg.command("predict").expect("predict");
    assert!(report.contains("predictions"), "{report}");
    let listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(listing.contains("=>"), "{listing}");
    assert!(
        listing.contains("0x1234") || listing.contains("1234"),
        "predicted immediate missing:\n{listing}"
    );
    assert!(
        listing.contains("usleep(usec=0x1234)"),
        "call that is not the stop was not filled:\n{listing}"
    );
    let rows = dbg.disasm(nap, 12).expect("nap rows");
    let load = rows
        .iter()
        .find(|row| row.text.to_ascii_lowercase().contains("edi") && row.comment.contains("=>"))
        .or_else(|| rows.iter().find(|row| row.comment.contains("0x1234")));
    assert!(load.is_some(), "{rows:?}");
    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let usleep = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    assert!(
        usleep.comment.contains("usleep(usec=0x4e20)") || usleep.comment.contains("usleep(usec)"),
        "{:?}",
        usleep.comment
    );
    let join_rows = dbg.disasm(join, 24).expect("join rows");
    let ret = join_rows.iter().rev().find(|row| row.text.starts_with("ret")).expect("ret");
    let before_ret = join_rows
        .iter()
        .rev()
        .skip_while(|row| row.addr != ret.addr)
        .nth(1);
    if let Some(row) = before_ret {
        assert!(
            !row.comment.contains("eax=0xb") && !row.comment.contains("eax=0x16"),
            "join kept one path's value: {:?}",
            row.comment
        );
    }
    let live = dbg.command("explain").expect("explain at main");
    assert!(!live.is_empty(), "{live}");
    let analyzed = dbg.command("analyze").expect("analyze");
    assert!(analyzed.contains("predictions"), "{analyzed}");
}

#[test]
fn known_api_decode_names_constants_and_strings() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_rows = dbg.disasm(clock, 16).expect("take_clock rows");
    let clock_call = clock_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("clock_gettime"))
        .expect("clock_gettime call");
    assert!(
        clock_call.comment.contains("CLOCK_MONOTONIC"),
        "predicted clock id was not named: {:?}",
        clock_call.comment
    );
    assert!(
        clock_call.comment.contains("rsp"),
        "predicted stack pointer missing: {:?}",
        clock_call.comment
    );
    let clock_load = clock_rows.iter().find(|row| row.comment.contains("CLOCK_MONOTONIC") && !row.text.starts_with("call"));
    assert!(clock_load.is_some(), "load of CLOCK_MONOTONIC was not named: {clock_rows:?}");

    let load = dbg.symbol("load_extra").expect("load_extra");
    let load_rows = dbg.disasm(load, 16).expect("load_extra rows");
    let dlopen = load_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("dlopen"))
        .expect("dlopen call");
    assert!(
        dlopen.comment.contains("libm.so.6"),
        "dlopen string missing: {:?}",
        dlopen.comment
    );
    assert!(
        dlopen.comment.contains("RTLD_NOW"),
        "dlopen flag was not named: {:?}",
        dlopen.comment
    );
    let flag_load = load_rows.iter().find(|row| row.comment.contains("RTLD_NOW") && !row.text.starts_with("call"));
    assert!(flag_load.is_some(), "load of RTLD_NOW was not named: {load_rows:?}");

    let mono = dbg.command("eval CLOCK_MONOTONIC").expect("eval CLOCK_MONOTONIC");
    assert!(mono.contains("0x1") || mono == "1", "{mono}");
    dbg.command("watch SIGTERM").expect("watch");
    let watches = dbg.command("watches").expect("watches");
    assert!(watches.contains("0xf") || watches.contains("SIGTERM"), "{watches}");

    let call = dbg
        .disasm(clock, 16)
        .expect("clock rows")
        .into_iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("clock_gettime"))
        .expect("clock call addr");
    dbg.command(&format!("bp {:x} if CLOCK_MONOTONIC==1", call.addr))
        .expect("bp clock_gettime");
    dbg.command(&format!("set rip {clock:x}")).expect("rip take_clock");
    dbg.begin(Resume::Continue).expect("continue");
    let at_call = dbg.wait().expect("clock_gettime stop");
    assert_eq!(at_call.rip, call.addr);
    let live = dbg.disasm(call.addr, 1).expect("live clock").remove(0);
    assert!(live.comment.contains("CLOCK_MONOTONIC"), "{:?}", live.comment);
    assert!(
        live.comment.contains("clk=0x1") || live.comment.contains("clk=1"),
        "live clock id missing: {:?}",
        live.comment
    );
    let explained = dbg.command("explain").expect("explain");
    assert!(explained.contains("CLOCK_MONOTONIC"), "{explained}");

    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );
}

#[test]
fn stack_vars_name_locals_args_and_retaddr() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_rows = dbg.disasm(clock, 20).expect("take_clock rows");
    let canary = clock_rows
        .iter()
        .find(|row| row.comment.contains("stack rsp-0x10"))
        .expect("canary slot");
    assert!(canary.comment.contains("LOCAL.1"), "{:?}", canary.comment);
    let tick = clock_rows
        .iter()
        .find(|row| row.comment.contains("stack rsp-0x28"))
        .expect("tick slot");
    assert!(tick.comment.contains("LOCAL.4"), "{:?}", tick.comment);
    let clock_call = clock_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("clock_gettime"))
        .expect("clock_gettime call");
    assert!(
        clock_call.comment.contains("CLOCK_MONOTONIC"),
        "predicted clock id was not named: {:?}",
        clock_call.comment
    );
    assert!(
        clock_call.comment.contains("rsp-0x28") && clock_call.comment.contains("LOCAL.4"),
        "predicted stack pointer missing the local name: {:?}",
        clock_call.comment
    );

    let take7 = dbg.symbol("take7").expect("take7");
    let take7_rows = dbg.disasm(take7, 32).expect("take7 rows");
    for (off, local) in [
        ("stack rsp-0x10", "LOCAL.1"),
        ("stack rsp-0x18", "LOCAL.2"),
        ("stack rsp-0x20", "LOCAL.3"),
        ("stack rsp-0x28", "LOCAL.4"),
        ("stack rsp-0x30", "LOCAL.5"),
        ("stack rsp-0x38", "LOCAL.6"),
    ] {
        let row = take7_rows
            .iter()
            .find(|row| row.comment.contains(off))
            .unwrap_or_else(|| panic!("spill {off} missing: {take7_rows:?}"));
        assert!(row.comment.contains(local), "{off} was not {local}: {:?}", row.comment);
        assert!(!row.comment.contains("ARG."), "spill named as a stack argument: {:?}", row.comment);
    }
    let arg = take7_rows
        .iter()
        .find(|row| row.comment.contains("stack rsp+0x8"))
        .expect("seventh argument");
    assert!(arg.comment.contains("ARG.1"), "{:?}", arg.comment);

    let nfp = dbg.symbol("nfp_stack").expect("nfp_stack");
    let nfp_rows = dbg.disasm(nfp, 20).expect("nfp_stack rows");
    let nfp_canary = nfp_rows
        .iter()
        .find(|row| row.comment.contains("stack rsp-0x10"))
        .expect("nfp canary");
    assert!(nfp_canary.comment.contains("LOCAL.1"), "{:?}", nfp_canary.comment);
    let cells0 = nfp_rows
        .iter()
        .find(|row| row.comment.contains("stack rsp-0xd8"))
        .expect("cells[0]");
    assert!(cells0.comment.contains("LOCAL.26"), "{:?}", cells0.comment);

    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let thread = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("pthread_create"))
        .expect("pthread_create");
    assert!(
        thread.comment.contains("rsp-0x18") && thread.comment.contains("LOCAL.2"),
        "main local missing: {:?}",
        thread.comment
    );
    let usleep = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    assert!(
        usleep.comment.contains("usleep(usec=0x4e20)") || usleep.comment.contains("usleep(usec)"),
        "{:?}",
        usleep.comment
    );
    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );

    dbg.command(&format!("bp {nfp:#x}")).expect("bp nfp_stack");
    dbg.begin(Resume::Continue).expect("continue to nfp_stack");
    let at_nfp = dbg.wait().expect("nfp_stack stop");
    assert_eq!(at_nfp.rip, nfp);
    dbg.disasm(nfp, 8).expect("list nfp_stack");
    let rsp_nfp = dbg.eval("rsp").expect("rsp nfp");
    assert_eq!(dbg.eval("LOCAL.1").expect("nfp LOCAL.1"), rsp_nfp - 0x10);
    assert_eq!(dbg.eval("RETADDR").expect("nfp RETADDR"), rsp_nfp);

    dbg.command(&format!("set rip {clock:x}")).expect("rip take_clock");
    dbg.disasm(clock, 8).expect("list take_clock");
    let rsp = dbg.eval("rsp").expect("rsp");
    assert_eq!(dbg.eval("RETADDR").expect("RETADDR"), rsp);
    assert_eq!(dbg.eval("LOCAL.0").expect("LOCAL.0"), rsp - 8);
    assert_eq!(dbg.eval("LOCAL.1").expect("LOCAL.1"), rsp - 0x10);
    assert_eq!(dbg.eval("LOCAL.4").expect("LOCAL.4"), rsp - 0x28);
    let listed = dbg.command("eval LOCAL.1").expect("eval LOCAL.1");
    assert!(listed.contains(&format!("{:#x}", rsp - 0x10)), "{listed}");

    dbg.command(&format!("set rip {take7:x}")).expect("rip take7");
    dbg.disasm(take7, 8).expect("list take7");
    let rsp7 = dbg.eval("rsp").expect("rsp take7");
    assert_eq!(dbg.eval("ARG.1").expect("ARG.1"), rsp7 + 8);
    assert_eq!(dbg.eval("LOCAL.1").expect("take7 LOCAL.1"), rsp7 - 0x10);
}

fn stack_row_at(dbg: &Debugger, addr: u64) -> (u64, String) {
    let row = dbg
        .stack(64)
        .expect("stack")
        .into_iter()
        .find(|row| row.addr == addr)
        .unwrap_or_else(|| panic!("stack missing {addr:#x}"));
    (row.value, row.symbol)
}

fn step_until_stack_name(dbg: &Debugger, name: &str) {
    let start = dbg.eval("rip").expect("rip");
    for _ in 0..24 {
        let rows = dbg.stack(64).expect("stack");
        if rows.iter().any(|row| row.symbol.split_whitespace().next() == Some(name)) {
            return;
        }
        dbg.command("si").expect("step");
        let rip = dbg.eval("rip").expect("rip after step");
        assert!(rip >= start && rip < start + 0x80, "left the procedure before {name}: {rip:#x}");
    }
    panic!("stack never named {name}: {:?}", dbg.stack(64).ok());
}

fn assert_take7_stack_names(dbg: &Debugger) {
    let take7 = dbg.symbol("take7").expect("take7");
    dbg.command(&format!("bp {take7:#x}")).expect("bp take7");
    let stopped = dbg.command("call pass7");
    let rip = dbg.eval("rip").expect("rip take7");
    assert_eq!(rip, take7, "call pass7 did not stop at take7: {stopped:?}");
    dbg.command(&format!("bc {take7:#x}")).expect("clear take7");
    let rsp = dbg.eval("rsp").expect("rsp take7");
    let (_, ret) = stack_row_at(dbg, rsp);
    assert!(
        ret.split_whitespace().next() == Some("RETADDR"),
        "take7 return slot was not RETADDR: {ret:?}"
    );
    let arg_addr = dbg.eval("ARG.1").expect("ARG.1");
    assert_eq!(arg_addr, rsp + 8);
    let (arg_value, arg) = stack_row_at(dbg, arg_addr);
    assert_eq!(arg_value, 7, "ARG.1 did not hold 0x7: {arg:?}");
    assert!(
        arg.split_whitespace().next() == Some("ARG.1"),
        "take7 stack argument was not ARG.1: {arg:?}"
    );
    let printed = dbg.command("stack 24").expect("stack 24");
    assert!(printed.contains("RETADDR"), "{printed}");
    assert!(printed.contains("ARG.1"), "{printed}");

    let take7 = dbg.eval("rip").expect("rip in take7");
    for _ in 0..16 {
        let rows = dbg.stack(64).expect("stack");
        let spilled = rows.iter().any(|row| {
            row.symbol.split_whitespace().next() == Some("LOCAL.6") && row.value == 6
        });
        if spilled {
            break;
        }
        dbg.command("si").expect("step");
        let rip = dbg.eval("rip").expect("rip after step");
        assert!(rip >= take7 && rip < take7 + 0x50, "left take7 before the spills: {rip:#x}");
    }
    let rows = dbg.stack(64).expect("spill stack");
    for (local, value) in [
        ("LOCAL.1", 1),
        ("LOCAL.2", 2),
        ("LOCAL.3", 3),
        ("LOCAL.4", 4),
        ("LOCAL.5", 5),
        ("LOCAL.6", 6),
    ] {
        let row = rows
            .iter()
            .find(|row| row.symbol.split_whitespace().next() == Some(local))
            .unwrap_or_else(|| panic!("spill home {local} missing: {rows:?}"));
        assert_eq!(row.value, value, "{local} did not hold the spilled argument: {row:?}");
    }
    let local1 = dbg.eval("LOCAL.1").expect("LOCAL.1");
    let (_, home) = stack_row_at(dbg, local1);
    assert!(
        home.split_whitespace().next() == Some("LOCAL.1"),
        "eval LOCAL.1 did not match the named slot: {home:?}"
    );
}

fn assert_nfp_stack_names(dbg: &Debugger) {
    let nfp = dbg.symbol("nfp_stack").expect("nfp_stack");
    dbg.command(&format!("bp {nfp:#x}")).expect("bp nfp_stack");
    let stopped = dbg.command("call parent 1");
    let rip = dbg.eval("rip").expect("rip nfp_stack");
    assert_eq!(rip, nfp, "call parent did not stop at nfp_stack: {stopped:?}");
    dbg.command(&format!("bc {nfp:#x}")).expect("clear nfp");
    // Entry still has rsp on RETADDR. The omitted frame pointer names locals after rsp drops.
    dbg.command("si").expect("nfp endbr");
    dbg.command("si").expect("nfp frame");
    step_until_stack_name(dbg, "LOCAL.1");
    let rsp = dbg.eval("rsp").expect("rsp nfp");
    let rows = dbg.stack(64).expect("nfp stack");
    let from_rsp = rows.iter().find(|row| row.addr == rsp).expect("nfp word at rsp");
    assert!(
        from_rsp.symbol.split_whitespace().next().is_some_and(|name| name.starts_with("LOCAL.")),
        "nfp_stack did not name the word at rsp from rsp: {:?}",
        from_rsp.symbol
    );
    let local1 = dbg.eval("LOCAL.1").expect("nfp LOCAL.1");
    let (_, named) = stack_row_at(dbg, local1);
    assert!(
        named.split_whitespace().next() == Some("LOCAL.1"),
        "nfp LOCAL.1 was not named: {named:?}"
    );
}

#[test]
fn stack_pane_names_retaddr_locals_and_args() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let before = dbg.stack(8).expect("main stack");
    assert!(
        before.iter().all(|row| {
            let head = row.symbol.split_whitespace().next().unwrap_or("");
            head != "ARG.2"
        }),
        "a word outside the current arguments was named: {before:?}"
    );

    let shown = log_called_args(&dbg, "pass_string", "show_text");
    assert!(
        shown.contains("show_text(") && shown.contains("oliverdbg-guess-string"),
        "guessed show_text log failed before the stack names: {shown}"
    );

    assert_nfp_stack_names(&dbg);
    assert_take7_stack_names(&dbg);

    let stripped = std::env::temp_dir().join(format!("oliverdbg-stack-pane-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    assert_take7_stack_names(&stripped_dbg);
    assert_nfp_stack_names(&stripped_dbg);
    let _ = std::fs::remove_file(&stripped);
}

fn take7_call_comment(dbg: &Debugger, pass: u64) -> String {
    let rows = dbg.disasm(pass, 24).expect("pass7 rows");
    rows.into_iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("take7"))
        .unwrap_or_else(|| panic!("take7 call missing"))
        .comment
}

fn assert_seven_guessed_args(comment: &str) {
    for piece in [
        "take7(",
        "rdi=0x1",
        "rsi=0x2",
        "rdx=0x3",
        "rcx=0x4",
        "r8=0x5",
        "r9=0x6",
        "[rsp]=0x7",
    ] {
        assert!(comment.contains(piece), "guessed take7 call missing {piece}: {comment}");
    }
}

#[test]
fn guessed_argument_counts_fill_unknown_calls() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let pass = dbg.symbol("pass7").expect("pass7");
    assert_seven_guessed_args(&take7_call_comment(&dbg, pass));

    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let parent = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("parent"))
        .expect("parent call");
    assert!(
        parent.comment.contains("parent(rdi=0x1)") || parent.comment.contains("parent(rdi=1)"),
        "one-register guess missing: {:?}",
        parent.comment
    );
    assert!(
        !parent.comment.contains("rsi="),
        "parent guess showed a second argument: {:?}",
        parent.comment
    );

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_rows = dbg.disasm(clock, 20).expect("take_clock rows");
    let clock_call = clock_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("clock_gettime"))
        .expect("clock_gettime call");
    assert!(
        clock_call.comment.contains("CLOCK_MONOTONIC"),
        "known clock id missing: {:?}",
        clock_call.comment
    );
    assert!(
        clock_call.comment.contains("rsp-0x28") && clock_call.comment.contains("LOCAL.4"),
        "known stack name missing: {:?}",
        clock_call.comment
    );

    let load = dbg.symbol("load_extra").expect("load_extra");
    let load_rows = dbg.disasm(load, 16).expect("load_extra rows");
    let dlopen = load_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("dlopen"))
        .expect("dlopen call");
    assert!(dlopen.comment.contains("libm.so.6"), "{:?}", dlopen.comment);
    assert!(dlopen.comment.contains("RTLD_NOW"), "{:?}", dlopen.comment);

    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );

    let usleep = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    dbg.command(&format!("bp {:x}", usleep.addr)).expect("bp usleep");
    dbg.begin(Resume::Continue).expect("continue to usleep");
    let at_usleep = dbg.wait().expect("usleep stop");
    assert_eq!(at_usleep.rip, usleep.addr);
    let live = dbg.disasm(usleep.addr, 1).expect("live usleep").remove(0);
    assert!(live.comment.contains("usleep(usec=0x4e20)"), "{:?}", live.comment);
    let explained = dbg.command("explain").expect("explain");
    assert!(explained.contains("usleep(usec=0x4e20)"), "{explained}");

    let stripped = std::env::temp_dir().join(format!("oliverdbg-guess-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    let stripped_pass = stripped_dbg.symbol("pass7").expect("stripped pass7");
    assert_seven_guessed_args(&take7_call_comment(&stripped_dbg, stripped_pass));
    let _ = std::fs::remove_file(&stripped);
}

fn call_comment_named(dbg: &Debugger, start: u64, name: &str) -> String {
    let rows = dbg.disasm(start, 24).expect("call rows");
    rows.into_iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains(name))
        .unwrap_or_else(|| panic!("{name} call missing"))
        .comment
}

#[test]
fn guessed_argument_meaning_previews_strings_and_formats() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let pass_string = dbg.symbol("pass_string").expect("pass_string");
    let shown = call_comment_named(&dbg, pass_string, "show_text");
    assert!(shown.contains("show_text("), "{shown}");
    assert!(shown.contains("oliverdbg-guess-string"), "{shown}");

    let pass_log = dbg.symbol("pass_log").expect("pass_log");
    let logged = call_comment_named(&dbg, pass_log, "log_like");
    assert!(logged.contains("log_like("), "{logged}");
    assert!(logged.contains("count %d"), "{logged}");
    assert!(
        logged.contains("rsi=0x3") && logged.contains(" 3"),
        "converted %d argument missing: {logged}"
    );

    let say = dbg.symbol("say").expect("say");
    let puts = call_comment_named(&dbg, say, "puts");
    assert!(puts.contains("oliverdbg-guess-string"), "{puts}");

    let pass = dbg.symbol("pass7").expect("pass7");
    assert_seven_guessed_args(&take7_call_comment(&dbg, pass));

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_call = call_comment_named(&dbg, clock, "clock_gettime");
    assert!(clock_call.contains("CLOCK_MONOTONIC"), "{clock_call}");
    assert!(clock_call.contains("LOCAL.4"), "{clock_call}");

    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(nap_listing.contains("usleep(usec=0x1234)"), "{nap_listing}");

    let stripped = std::env::temp_dir().join(format!("oliverdbg-meaning-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    let stripped_pass = stripped_dbg.symbol("pass_string").expect("stripped pass_string");
    let stripped_shown = call_comment_named(&stripped_dbg, stripped_pass, "show_text");
    assert!(
        stripped_shown.contains("oliverdbg-guess-string"),
        "stripped guess missing the string: {stripped_shown}"
    );
    let stripped_say = stripped_dbg.symbol("say").expect("stripped say");
    let stripped_puts = call_comment_named(&stripped_dbg, stripped_say, "puts");
    assert!(stripped_puts.contains("oliverdbg-guess-string"), "{stripped_puts}");
    let _ = std::fs::remove_file(&stripped);
}

#[test]
fn user_prototype_fills_a_described_call() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let pass_string = dbg.symbol("pass_string").expect("pass_string");
    let guessed = call_comment_named(&dbg, pass_string, "show_text");
    assert!(guessed.contains("show_text(rdi="), "undescribed call lost the guess: {guessed}");
    assert!(!guessed.contains("show_text(s="), "undescribed call used a name: {guessed}");

    assert_eq!(dbg.command("prototype show_text(s)").expect("prototype"), "show_text(s)");
    let shown = call_comment_named(&dbg, pass_string, "show_text");
    assert!(shown.contains("show_text(s="), "described call missing s=: {shown}");
    assert!(shown.contains("oliverdbg-guess-string"), "{shown}");
    assert!(!shown.contains("show_text(rdi="), "described call still guessed: {shown}");

    let pass_log = dbg.symbol("pass_log").expect("pass_log");
    let logged = call_comment_named(&dbg, pass_log, "log_like");
    assert!(logged.contains("log_like(rdi="), "undescribed log_like lost the guess: {logged}");

    let say = dbg.symbol("say").expect("say");
    let puts = call_comment_named(&dbg, say, "puts");
    assert!(puts.contains("s="), "{puts}");
    assert!(puts.contains("oliverdbg-guess-string"), "{puts}");

    let pass = dbg.symbol("pass7").expect("pass7");
    assert_seven_guessed_args(&take7_call_comment(&dbg, pass));

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_call = call_comment_named(&dbg, clock, "clock_gettime");
    assert!(clock_call.contains("CLOCK_MONOTONIC"), "{clock_call}");
    assert!(clock_call.contains("LOCAL.4"), "{clock_call}");

    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(nap_listing.contains("usleep(usec=0x1234)"), "{nap_listing}");

    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let usleep = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    dbg.command(&format!("bp {:x}", usleep.addr)).expect("bp usleep");
    dbg.begin(Resume::Continue).expect("continue to usleep");
    let at_usleep = dbg.wait().expect("usleep stop");
    assert_eq!(at_usleep.rip, usleep.addr);
    let live = dbg.disasm(usleep.addr, 1).expect("live usleep").remove(0);
    assert!(live.comment.contains("usleep(usec=0x4e20)"), "{:?}", live.comment);
    let explained = dbg.command("explain").expect("explain");
    assert!(explained.contains("usleep(usec=0x4e20)"), "{explained}");

    let path = std::env::temp_dir().join(format!("oliverdbg-proto-{}.json", dbg.pid().expect("pid")));
    dbg.command(&format!("session save {}", path.display())).expect("save");
    dbg.command("prototype show_text -").expect("clear prototype");
    let cleared = call_comment_named(&dbg, pass_string, "show_text");
    assert!(cleared.contains("show_text(rdi="), "removed prototype did not restore the guess: {cleared}");
    dbg.command(&format!("session load {}", path.display())).expect("load");
    let _ = std::fs::remove_file(&path);
    let restored = call_comment_named(&dbg, pass_string, "show_text");
    assert!(restored.contains("show_text(s="), "session did not restore the prototype: {restored}");
    assert!(restored.contains("oliverdbg-guess-string"), "{restored}");

    let stripped = std::env::temp_dir().join(format!("oliverdbg-proto-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    stripped_dbg.command("prototype show_text(s)").expect("stripped prototype");
    let stripped_pass = stripped_dbg.symbol("pass_string").expect("stripped pass_string");
    let stripped_shown = call_comment_named(&stripped_dbg, stripped_pass, "show_text");
    assert!(
        stripped_shown.contains("show_text(s=") && stripped_shown.contains("oliverdbg-guess-string"),
        "stripped build lost the user name: {stripped_shown}"
    );
    let stripped_log = stripped_dbg.symbol("pass_log").expect("stripped pass_log");
    let stripped_guess = call_comment_named(&stripped_dbg, stripped_log, "log_like");
    assert!(
        stripped_guess.contains("log_like(rdi="),
        "stripped undescribed call lost the guess: {stripped_guess}"
    );
    let _ = std::fs::remove_file(&stripped);
}

fn call_addr_named(dbg: &Debugger, start: u64, name: &str) -> u64 {
    let rows = dbg.disasm(start, 24).expect("call rows");
    rows.into_iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains(name))
        .unwrap_or_else(|| panic!("{name} call missing"))
        .addr
}

fn log_called_args(dbg: &Debugger, caller: &str, callee: &str) -> String {
    let start = dbg.symbol(caller).expect(caller);
    let addr = call_addr_named(dbg, start, callee);
    dbg.command(&format!("bplog {addr:x} args")).expect("bplog");
    let before = dbg.log().len();
    dbg.command(&format!("call {caller}")).unwrap_or_else(|err| panic!("call {caller}: {err}"));
    let added = dbg.log()[before..].join("\n");
    dbg.command(&format!("bc {addr:x}")).expect("clear log breakpoint");
    added
}

fn log_entered_args(dbg: &Debugger, caller: &str, callee: &str) -> String {
    let addr = dbg.symbol(callee).unwrap_or_else(|_| panic!("{callee}"));
    dbg.command(&format!("bplog {addr:x} args")).unwrap_or_else(|err| panic!("bplog {callee}: {err}"));
    let before = dbg.log().len();
    dbg.command(&format!("call {caller}")).unwrap_or_else(|err| panic!("call {caller}: {err}"));
    let added = dbg.log()[before..].join("\n");
    dbg.command(&format!("bc {addr:x}")).unwrap_or_else(|err| panic!("clear {callee}: {err}"));
    added
}

#[test]
fn guessed_call_arguments_are_logged() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);

    dbg.command("predict").expect("predict");

    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let hit_call = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("hit"))
        .expect("hit call");
    let usleep_stop = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    dbg.command(&format!("bplog {:x} args", hit_call.addr)).expect("hit bplog");
    dbg.command(&format!("bp {:x}", usleep_stop.addr)).expect("stop at usleep");
    let before_hit = dbg.log().len();
    dbg.command("g").expect("run through hit");
    let unguessed = dbg.log()[before_hit..].join("\n");
    dbg.command(&format!("bc {:x}", hit_call.addr)).expect("clear hit");
    dbg.command(&format!("bc {:x}", usleep_stop.addr)).expect("clear usleep stop");
    assert!(
        unguessed.contains("hit rdi="),
        "a call with no guess should still log the registers: {unguessed}"
    );
    assert!(
        !unguessed.contains("hit("),
        "a call with no guess used a guessed log: {unguessed}"
    );

    let shown = log_called_args(&dbg, "pass_string", "show_text");
    assert!(shown.contains("show_text("), "undescribed show_text did not log the guess: {shown}");
    assert!(shown.contains("rdi="), "undescribed show_text lost the guessed register: {shown}");
    assert!(
        shown.contains("oliverdbg-guess-string"),
        "undescribed show_text did not log the guessed string: {shown}"
    );
    assert!(!shown.contains("show_text(s="), "undescribed show_text used a name: {shown}");

    let logged = log_called_args(&dbg, "pass_log", "log_like");
    assert!(logged.contains("log_like("), "undescribed log_like did not log the guess: {logged}");
    assert!(logged.contains("count %d"), "undescribed log_like lost the format: {logged}");
    assert!(
        logged.contains("rsi=0x3") && logged.contains(" 3"),
        "undescribed log_like lost the converted argument: {logged}"
    );

    let seven = log_called_args(&dbg, "pass7", "take7");
    assert_seven_guessed_args(&seven);

    assert_eq!(dbg.command("prototype show_text(s)").expect("prototype"), "show_text(s)");
    let described = log_called_args(&dbg, "pass_string", "show_text");
    assert!(described.contains("show_text(s="), "described show_text lost s=: {described}");
    assert!(
        described.contains("oliverdbg-guess-string"),
        "described show_text lost the string: {described}"
    );
    assert!(!described.contains("show_text(rdi="), "described show_text still guessed: {described}");
    dbg.command("prototype show_text -").expect("clear prototype");

    let say = dbg.symbol("say").expect("say");
    let puts_call = call_addr_named(&dbg, say, "puts");
    dbg.command(&format!("bplog {puts_call:x} args")).expect("puts bplog");
    let before_puts = dbg.log().len();
    dbg.command("call say").expect("call say");
    let puts_log = dbg.log()[before_puts..].join("\n");
    dbg.command(&format!("bc {puts_call:x}")).expect("clear puts");
    assert!(puts_log.contains("puts(s="), "puts lost the known name: {puts_log}");
    assert!(
        puts_log.contains("oliverdbg-guess-string"),
        "puts lost the known string: {puts_log}"
    );

    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let usleep = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    dbg.command(&format!("bp {:x}", usleep.addr)).expect("bp usleep");
    dbg.begin(Resume::Continue).expect("continue to usleep");
    let at_usleep = dbg.wait().expect("usleep stop");
    assert_eq!(at_usleep.rip, usleep.addr);
    let live = dbg.disasm(usleep.addr, 1).expect("live usleep").remove(0);
    assert!(live.comment.contains("usleep(usec=0x4e20)"), "{:?}", live.comment);
    let explained = dbg.command("explain").expect("explain");
    assert!(explained.contains("usleep(usec=0x4e20)"), "{explained}");

    let stripped = std::env::temp_dir().join(format!("oliverdbg-guess-log-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    let stripped_shown = log_called_args(&stripped_dbg, "pass_string", "show_text");
    assert!(
        stripped_shown.contains("show_text(") && stripped_shown.contains("oliverdbg-guess-string"),
        "stripped build did not log the guessed string: {stripped_shown}"
    );
    let _ = std::fs::remove_file(&stripped);
}

fn stop_called(dbg: &Debugger, caller: &str, callee: &str) {
    let addr = dbg.symbol(callee).unwrap_or_else(|_| panic!("{callee}"));
    dbg.command(&format!("bp {addr:#x}")).unwrap_or_else(|err| panic!("bp {callee}: {err}"));
    let stopped = dbg.command(&format!("call {caller}"));
    let rip = dbg.eval("rip").unwrap_or_else(|err| panic!("rip {callee}: {err}"));
    assert_eq!(rip, addr, "call {caller} did not stop at {callee}: {stopped:?} rip {rip:#x}");
    dbg.command(&format!("bc {addr:#x}")).unwrap_or_else(|err| panic!("clear {callee}: {err}"));
}

fn assert_take7_stack_decode(dbg: &Debugger) {
    stop_called(dbg, "pass7", "take7");
    let printed = dbg.command("stack 24").expect("stack take7");
    for piece in [
        "take7(",
        "rdi=0x1",
        "rsi=0x2",
        "rdx=0x3",
        "rcx=0x4",
        "r8=0x5",
        "r9=0x6",
        "ARG.1=0x7",
    ] {
        assert!(printed.contains(piece), "take7 stack decode missing {piece}:\n{printed}");
    }
    let rsp = dbg.eval("rsp").expect("rsp take7");
    let (_, ret) = stack_row_at(dbg, rsp);
    assert!(
        ret.split_whitespace().next() == Some("RETADDR"),
        "take7 return slot was not RETADDR: {ret:?}"
    );
    let arg_addr = dbg.eval("ARG.1").expect("ARG.1");
    assert_eq!(arg_addr, rsp + 8);
    let (arg_value, arg) = stack_row_at(dbg, arg_addr);
    assert_eq!(arg_value, 7, "ARG.1 did not hold 0x7: {arg:?}");
    assert!(
        arg.split_whitespace().next() == Some("ARG.1"),
        "take7 stack argument was not ARG.1: {arg:?}"
    );
    assert_eq!(dbg.eval("RETADDR").expect("RETADDR"), rsp);
}

fn assert_show_text_stack_decode(dbg: &Debugger, named: bool) {
    stop_called(dbg, "pass_string", "show_text");
    let printed = dbg.command("stack 16").expect("stack show_text");
    assert!(
        printed.contains("oliverdbg-guess-string"),
        "show_text stack decode missing the guessed string:\n{printed}"
    );
    if named {
        assert!(printed.contains("show_text(s="), "described show_text did not use s:\n{printed}");
        assert!(!printed.contains("show_text(rdi="), "described show_text still guessed:\n{printed}");
    } else {
        assert!(printed.contains("show_text("), "guessed show_text decode missing:\n{printed}");
        assert!(!printed.contains("show_text(s="), "undescribed show_text used a name:\n{printed}");
    }
}

#[test]
fn stack_pane_decodes_paused_arguments() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let shown = log_called_args(&dbg, "pass_string", "show_text");
    assert!(
        shown.contains("show_text(") && shown.contains("oliverdbg-guess-string"),
        "guessed show_text log failed before the stack decode: {shown}"
    );

    assert_take7_stack_decode(&dbg);
    assert_show_text_stack_decode(&dbg, false);

    assert_eq!(dbg.command("prototype show_text(s)").expect("prototype"), "show_text(s)");
    assert_show_text_stack_decode(&dbg, true);
    dbg.command("prototype show_text -").expect("clear prototype");

    let puts = dbg.symbol("puts").expect("puts");
    dbg.command(&format!("bp {puts:#x}")).expect("bp puts");
    let stopped = dbg.command("call say");
    let rip = dbg.eval("rip").expect("rip puts");
    assert_eq!(rip, puts, "call say did not stop at puts: {stopped:?} rip {rip:#x}");
    dbg.command(&format!("bc {puts:#x}")).expect("clear puts");
    let puts_stack = dbg.command("stack 16").expect("stack puts");
    assert!(
        puts_stack.contains("puts(s=") && puts_stack.contains("oliverdbg-guess-string"),
        "puts stack decode missing the known string:\n{puts_stack}"
    );

    let nfp = dbg.symbol("nfp_stack").expect("nfp_stack");
    dbg.command(&format!("bp {nfp:#x}")).expect("bp nfp_stack");
    let stopped = dbg.command("call parent 1");
    let rip = dbg.eval("rip").expect("rip nfp_stack");
    assert_eq!(rip, nfp, "call parent did not stop at nfp_stack: {stopped:?}");
    dbg.command(&format!("bc {nfp:#x}")).expect("clear nfp");
    let nfp_stack = dbg.command("stack 16").expect("stack nfp_stack");
    assert!(
        nfp_stack.contains("nfp_stack(") && nfp_stack.contains("rdi="),
        "nfp_stack decode missing the guessed argument:\n{nfp_stack}"
    );

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_call = call_comment_named(&dbg, clock, "clock_gettime");
    assert!(clock_call.contains("CLOCK_MONOTONIC"), "{clock_call}");
    assert!(clock_call.contains("LOCAL.4"), "{clock_call}");
    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );

    let stripped = std::env::temp_dir().join(format!("oliverdbg-stack-decode-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    assert_show_text_stack_decode(&stripped_dbg, false);
    assert_take7_stack_decode(&stripped_dbg);
    let _ = std::fs::remove_file(&stripped);
}

fn callstack_line<'a>(printed: &'a str, needle: &str) -> &'a str {
    printed
        .lines()
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("call stack missing {needle}:\n{printed}"))
}

fn continue_to_symbol(dbg: &Debugger, name: &str) {
    let addr = dbg.symbol(name).unwrap_or_else(|_| panic!("{name}"));
    dbg.command(&format!("bp {addr:#x}")).unwrap_or_else(|err| panic!("bp {name}: {err}"));
    let stopped = dbg.command("g");
    let rip = dbg.eval("rip").unwrap_or_else(|err| panic!("rip {name}: {err}"));
    assert_eq!(rip, addr, "g did not stop at {name}: {stopped:?} rip {rip:#x}");
    dbg.command(&format!("bc {addr:#x}")).unwrap_or_else(|err| panic!("clear {name}: {err}"));
}

fn assert_take7_callstack(dbg: &Debugger) {
    stop_called(dbg, "pass7", "take7");
    let printed = dbg.command("k").expect("k take7");
    let top = callstack_line(&printed, "take7");
    for piece in ["take7(", "rdi=0x1", "rsi=0x2", "rdx=0x3", "rcx=0x4", "r8=0x5", "r9=0x6", "ARG.1=0x7"] {
        assert!(top.contains(piece), "take7 frame missing {piece}:\n{printed}");
    }
    let parent = callstack_line(&printed, "pass7");
    assert!(
        !parent.contains("pass7("),
        "pass7 frame grew arguments of its own:\n{printed}"
    );
    let stack = dbg.command("stack 16").expect("stack take7");
    assert!(
        stack.contains("take7(") && stack.contains("ARG.1=0x7"),
        "stack pane decode was lost:\n{stack}"
    );
}

fn assert_show_text_callstack(dbg: &Debugger, named: bool) {
    stop_called(dbg, "pass_string", "show_text");
    let printed = dbg.command("k").expect("k show_text");
    let top = callstack_line(&printed, "show_text");
    assert!(
        top.contains("oliverdbg-guess-string"),
        "show_text frame missing the guessed string:\n{printed}"
    );
    if named {
        assert!(top.contains("show_text(s="), "described show_text frame did not use s:\n{printed}");
        assert!(!top.contains("show_text(rdi="), "described show_text frame still guessed:\n{printed}");
    } else {
        assert!(top.contains("show_text("), "guessed show_text frame missing:\n{printed}");
        assert!(!top.contains("show_text(s="), "undescribed show_text frame used a name:\n{printed}");
    }
}

fn assert_parent_argument(dbg: &Debugger, callee: &str) {
    let printed = dbg.command("k").expect("k parent");
    let top = callstack_line(&printed, callee);
    assert!(
        top.contains(&format!("{callee}(")) && top.contains("rdi="),
        "{callee} frame missing the guessed argument:\n{printed}"
    );
    let parent = printed
        .lines()
        .find(|line| line.contains("parent+") || line.split_whitespace().any(|word| word == "parent"))
        .unwrap_or_else(|| panic!("call stack missing parent:\n{printed}"));
    assert!(
        parent.contains("parent(") && parent.contains("rdi=0x1"),
        "parent frame did not recover parent(1) from the call:\n{printed}"
    );
    assert!(
        !parent.contains(&format!("  {callee}(")),
        "parent frame decoded the child call instead of parent:\n{printed}"
    );
}

#[test]
fn call_stack_decodes_frame_arguments() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let shown = log_called_args(&dbg, "pass_string", "show_text");
    assert!(
        shown.contains("show_text(") && shown.contains("oliverdbg-guess-string"),
        "guessed show_text log failed before the call-stack decode: {shown}"
    );

    assert_take7_callstack(&dbg);
    assert_show_text_callstack(&dbg, false);

    assert_eq!(dbg.command("prototype show_text(s)").expect("prototype"), "show_text(s)");
    assert_show_text_callstack(&dbg, true);
    dbg.command("prototype show_text -").expect("clear prototype");

    let puts = dbg.symbol("puts").expect("puts");
    dbg.command(&format!("bp {puts:#x}")).expect("bp puts");
    let stopped = dbg.command("call say");
    let rip = dbg.eval("rip").expect("rip puts");
    assert_eq!(rip, puts, "call say did not stop at puts: {stopped:?} rip {rip:#x}");
    dbg.command(&format!("bc {puts:#x}")).expect("clear puts");
    let puts_stack = dbg.command("k").expect("k puts");
    let puts_frame = callstack_line(&puts_stack, "puts");
    assert!(
        (puts_frame.contains("puts(s=") || puts_frame.contains("_IO_puts"))
            && puts_stack.contains("oliverdbg-guess-string"),
        "puts frame missing the known string:\n{puts_stack}"
    );
    assert!(
        puts_stack.contains("puts(s="),
        "puts frame did not decode puts(s=...):\n{puts_stack}"
    );

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_call = call_comment_named(&dbg, clock, "clock_gettime");
    assert!(clock_call.contains("CLOCK_MONOTONIC"), "{clock_call}");
    assert!(clock_call.contains("LOCAL.4"), "{clock_call}");
    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );

    let (nested, _nested_bomb) = launched();
    nested.set_blocking(true);
    let nested_main = nested.symbol("main").expect("nested main");
    let nested_stop = run_until(&nested, nested_main);
    assert_eq!(nested_stop.rip, nested_main);
    nested.command("predict").expect("nested predict");
    continue_to_symbol(&nested, "leaf");
    assert_parent_argument(&nested, "leaf");
    continue_to_symbol(&nested, "nfp_stack");
    assert_parent_argument(&nested, "nfp_stack");

    let stripped = std::env::temp_dir().join(format!("oliverdbg-callstack-args-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    assert_take7_callstack(&stripped_dbg);
    assert_show_text_callstack(&stripped_dbg, false);

    let nested_strip = fresh();
    let nested_strip_stop = nested_strip.launch(&stripped, &[]).expect("launch stripped nested");
    let _nested_strip_bomb = Bomb::arm(nested_strip_stop.pid);
    nested_strip.set_blocking(true);
    let nested_strip_main = nested_strip.symbol("main").expect("stripped nested main");
    let nested_strip_at = run_until(&nested_strip, nested_strip_main);
    assert_eq!(nested_strip_at.rip, nested_strip_main);
    nested_strip.command("predict").expect("stripped nested predict");
    continue_to_symbol(&nested_strip, "leaf");
    assert_parent_argument(&nested_strip, "leaf");
    let _ = std::fs::remove_file(&stripped);
}

fn assert_take7_entry_log(logged: &str) {
    for piece in [
        "take7(",
        "rdi=0x1",
        "rsi=0x2",
        "rdx=0x3",
        "rcx=0x4",
        "r8=0x5",
        "r9=0x6",
        "ARG.1=0x7",
    ] {
        assert!(logged.contains(piece), "take7 entry log missing {piece}: {logged}");
    }
    assert!(!logged.contains("[rsp]="), "take7 entry log used the call-site stack slot: {logged}");
}

fn assert_show_text_entry_log(logged: &str, named: bool) {
    assert!(
        logged.contains("oliverdbg-guess-string"),
        "show_text entry log missing the guessed string: {logged}"
    );
    if named {
        assert!(logged.contains("show_text(s="), "described show_text entry log did not use s: {logged}");
        assert!(!logged.contains("show_text(rdi="), "described show_text entry log still guessed: {logged}");
    } else {
        assert!(logged.contains("show_text("), "guessed show_text entry log missing: {logged}");
        assert!(!logged.contains("show_text(s="), "undescribed show_text entry log used a name: {logged}");
    }
}

#[test]
fn function_entry_arguments_are_logged() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main);
    dbg.command("predict").expect("predict");

    let shown = log_called_args(&dbg, "pass_string", "show_text");
    assert!(
        shown.contains("show_text(") && shown.contains("oliverdbg-guess-string"),
        "guessed show_text call log failed before the entry log: {shown}"
    );

    let seven = log_entered_args(&dbg, "pass7", "take7");
    assert_take7_entry_log(&seven);

    let guessed = log_entered_args(&dbg, "pass_string", "show_text");
    assert_show_text_entry_log(&guessed, false);

    assert_eq!(dbg.command("prototype show_text(s)").expect("prototype"), "show_text(s)");
    let described = log_entered_args(&dbg, "pass_string", "show_text");
    assert_show_text_entry_log(&described, true);
    dbg.command("prototype show_text -").expect("clear prototype");

    let puts_log = log_entered_args(&dbg, "say", "puts");
    assert!(puts_log.contains("puts(s="), "puts entry log lost the known name: {puts_log}");
    assert!(
        puts_log.contains("oliverdbg-guess-string"),
        "puts entry log lost the known string: {puts_log}"
    );
    assert!(
        !puts_log.contains("_IO_puts rdi="),
        "puts entry log used the alias register line: {puts_log}"
    );

    let logged = log_entered_args(&dbg, "pass_log", "log_like");
    assert!(logged.contains("log_like("), "log_like entry log did not log the guess: {logged}");
    assert!(logged.contains("count %d"), "log_like entry log lost the format: {logged}");
    assert!(
        logged.contains("rsi=0x3") && logged.contains(" 3"),
        "log_like entry log lost the converted argument: {logged}"
    );

    let hit = dbg.symbol("hit").expect("hit");
    let main_rows = dbg.disasm(main, 80).expect("main rows");
    let usleep_stop = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("main usleep");
    dbg.command(&format!("bplog {hit:x} args")).expect("hit entry bplog");
    dbg.command(&format!("bp {:x}", usleep_stop.addr)).expect("stop at usleep");
    let before_hit = dbg.log().len();
    dbg.command("g").expect("run through hit entry");
    let hit_log = dbg.log()[before_hit..].join("\n");
    dbg.command(&format!("bc {hit:x}")).expect("clear hit entry");
    dbg.command(&format!("bc {:x}", usleep_stop.addr)).expect("clear usleep stop");
    assert!(
        hit_log.contains("hit rdi="),
        "a function with no guess should still log the registers: {hit_log}"
    );
    assert!(!hit_log.contains("hit("), "a function with no guess used a guessed log: {hit_log}");

    let hit_call = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("hit"))
        .expect("hit call");
    dbg.command(&format!("bplog {:x} args", hit_call.addr)).expect("hit call bplog");
    dbg.command(&format!("bp {:x}", usleep_stop.addr)).expect("stop at usleep again");
    let before_call = dbg.log().len();
    dbg.command("g").expect("run through hit call");
    let unguessed_call = dbg.log()[before_call..].join("\n");
    dbg.command(&format!("bc {:x}", hit_call.addr)).expect("clear hit call");
    dbg.command(&format!("bc {:x}", usleep_stop.addr)).expect("clear usleep stop again");
    assert!(
        unguessed_call.contains("hit rdi="),
        "a call with no guess should still log the registers: {unguessed_call}"
    );
    assert!(
        !unguessed_call.contains("hit("),
        "a call with no guess used a guessed log: {unguessed_call}"
    );

    assert_take7_stack_decode(&dbg);
    assert_take7_callstack(&dbg);

    let clock = dbg.symbol("take_clock").expect("take_clock");
    let clock_call = call_comment_named(&dbg, clock, "clock_gettime");
    assert!(clock_call.contains("CLOCK_MONOTONIC"), "{clock_call}");
    assert!(clock_call.contains("LOCAL.4"), "{clock_call}");
    let nap = dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = dbg.command(&format!("u {nap:#x} 12")).expect("nap listing");
    assert!(
        nap_listing.contains("usleep(usec=0x1234)"),
        "predicted usleep missing:\n{nap_listing}"
    );

    let stripped = std::env::temp_dir().join(format!("oliverdbg-entry-log-{}.strip", dbg.pid().expect("pid")));
    std::fs::copy(fixture(), &stripped).expect("copy fixture");
    let status = std::process::Command::new("strip")
        .args(["--strip-debug"])
        .arg(&stripped)
        .status()
        .expect("strip");
    assert!(status.success(), "strip --strip-debug failed");
    let stripped_dbg = fresh();
    let stripped_stop = stripped_dbg.launch(&stripped, &[]).expect("launch stripped");
    let _stripped_bomb = Bomb::arm(stripped_stop.pid);
    stripped_dbg.set_blocking(true);
    let stripped_main = stripped_dbg.symbol("main").expect("stripped main");
    let stripped_at = run_until(&stripped_dbg, stripped_main);
    assert_eq!(stripped_at.rip, stripped_main);
    stripped_dbg.command("predict").expect("stripped predict");
    assert_take7_entry_log(&log_entered_args(&stripped_dbg, "pass7", "take7"));
    assert_show_text_entry_log(&log_entered_args(&stripped_dbg, "pass_string", "show_text"), false);
    let stripped_puts = log_entered_args(&stripped_dbg, "say", "puts");
    assert!(
        stripped_puts.contains("puts(s=") && stripped_puts.contains("oliverdbg-guess-string"),
        "stripped puts entry log lost the known string: {stripped_puts}"
    );
    let stripped_like = log_entered_args(&stripped_dbg, "pass_log", "log_like");
    assert!(
        stripped_like.contains("log_like(") && stripped_like.contains("count %d") && stripped_like.contains(" 3"),
        "stripped log_like entry log lost the format: {stripped_like}"
    );
    let _ = std::fs::remove_file(&stripped);
}

fn first_call(dbg: &Debugger, start: u64, count: usize) -> oliverdbg::debugger::InsnView {
    dbg.disasm(start, count)
        .expect("listing")
        .into_iter()
        .find(|row| row.text.to_ascii_lowercase().starts_with("call"))
        .unwrap_or_else(|| panic!("no call in listing at {start:#x}"))
}

#[test]
fn predicted_register_calls_to_imports_are_named() {
    let dbg = fresh();
    let stop = dbg.launch(&napreg(), &[]).expect("launch napreg");
    let _bomb = Bomb::arm(stop.pid);
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let at_main = run_until(&dbg, main);
    assert_eq!(at_main.rip, main);
    dbg.command("predict").expect("predict");

    let nap_reg = dbg.symbol("nap_reg").expect("nap_reg");
    let reg_listing = dbg.command(&format!("u {nap_reg:#x} 12")).expect("nap_reg listing");
    assert!(
        reg_listing.contains("usleep(usec=0x1234)"),
        "GOT register call was not named:\n{reg_listing}"
    );
    let reg_call = first_call(&dbg, nap_reg, 12);
    assert!(
        reg_call.comment.contains("usleep(usec=0x1234)"),
        "nap_reg call comment: {}",
        reg_call.comment
    );

    let nap_ptr = dbg.symbol("nap_ptr").expect("nap_ptr");
    let ptr_listing = dbg.command(&format!("u {nap_ptr:#x} 16")).expect("nap_ptr listing");
    assert!(
        ptr_listing.contains("usleep(usec=0x1234)"),
        "spilled GOT pointer was not named:\n{ptr_listing}"
    );
    let ptr_call = first_call(&dbg, nap_ptr, 16);
    assert!(
        ptr_call.comment.contains("usleep(usec=0x1234)"),
        "nap_ptr call comment: {}",
        ptr_call.comment
    );

    let other = dbg.symbol("call_other").expect("call_other");
    let other_call = first_call(&dbg, other, 16);
    assert!(
        !other_call.comment.to_ascii_lowercase().contains("usleep"),
        "a register call to a local function was named as an import: {}",
        other_call.comment
    );

    let inter = dbg.command("findinter usleep").expect("findinter");
    assert!(
        inter.lines().any(|line| line.contains(&format!("{:#x}", reg_call.addr))),
        "findinter missed the GOT register call:\n{inter}"
    );
    assert!(
        inter.lines().any(|line| line.contains(&format!("{:#x}", ptr_call.addr))),
        "findinter missed the spilled GOT register call:\n{inter}"
    );
    assert!(
        !inter.lines().any(|line| line.contains(&format!("{:#x}", other_call.addr))),
        "findinter listed a local register call:\n{inter}"
    );
    let main_rows = dbg.disasm(main, 16).expect("main listing");
    let plt = main_rows
        .iter()
        .find(|row| row.text.starts_with("call") && row.comment.contains("usleep"))
        .expect("PLT usleep in main");
    assert!(
        inter.lines().any(|line| line.contains(&format!("{:#x}", plt.addr))),
        "findinter missed the PLT call:\n{inter}"
    );

    dbg.command(&format!("bp {nap_reg:x}")).expect("bp nap_reg");
    dbg.command("g").expect("run to nap_reg");
    dbg.command(&format!("bp {:x}", reg_call.addr)).expect("bp nap_reg call");
    dbg.command("g").expect("run to nap_reg call");
    let live = dbg.disasm(reg_call.addr, 1).expect("live nap_reg call").remove(0);
    assert!(live.comment.contains("usleep(usec=0x1234)"), "{:?}", live.comment);
    let explained = dbg.command("explain").expect("explain");
    assert!(explained.contains("usleep(usec=0x1234)"), "{explained}");

    let (loop_dbg, _loop_bomb) = launched();
    loop_dbg.set_blocking(true);
    let loop_main = loop_dbg.symbol("main").expect("loop main");
    let loop_at = run_until(&loop_dbg, loop_main);
    assert_eq!(loop_at.rip, loop_main);
    loop_dbg.command("predict").expect("loop predict");
    let clock = loop_dbg.symbol("take_clock").expect("take_clock");
    let clock_listing = loop_dbg.command(&format!("u {clock:#x} 16")).expect("take_clock");
    assert!(clock_listing.contains("clock_gettime"), "{clock_listing}");
    let nap = loop_dbg.symbol("predict_nap").expect("predict_nap");
    let nap_listing = loop_dbg.command(&format!("u {nap:#x} 12")).expect("predict_nap");
    assert!(nap_listing.contains("usleep(usec=0x1234)"), "{nap_listing}");
    let clock_inter = loop_dbg.command("findinter clock_gettime").expect("findinter clock");
    assert!(
        clock_inter.to_ascii_lowercase().contains("clock_gettime"),
        "{clock_inter}"
    );

    let got = fresh();
    let got_stop = got.launch(&gotcall(), &[]).expect("launch gotcall");
    let _got_bomb = Bomb::arm(got_stop.pid);
    got.set_blocking(true);
    let got_main = got.symbol("main").expect("gotcall main");
    let _ = run_until(&got, got_main);
    let got_listing = got.command(&format!("u {got_main:#x} 8")).expect("gotcall listing");
    assert!(got_listing.to_ascii_lowercase().contains("getpid"), "{got_listing}");
    let got_inter = got.command("findinter getpid").expect("findinter getpid");
    assert!(got_inter.to_ascii_lowercase().contains("getpid"), "{got_inter}");
}

fn findasm_insn(line: &str) -> &str {
    line.split_once("  ").map(|(_, rest)| rest).unwrap_or(line).trim()
}

fn findasm_dest(line: &str) -> String {
    let insn = findasm_insn(line);
    let rest = insn.split_once(char::is_whitespace).map(|(_, rest)| rest).unwrap_or("");
    rest.split(',').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn is_reg_width(name: &str, bits: u8) -> bool {
    let r32 = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d",
        "r14d", "r15d",
    ];
    let r64 = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
        "r15",
    ];
    match bits {
        32 => r32.contains(&name),
        64 => r64.contains(&name),
        _ => false,
    }
}

#[test]
fn imprecise_findasm_tokens_match_register_classes() {
    let (dbg, _bomb) = launched();
    let r32 = dbg.command("findasm mov R32").expect("findasm mov R32");
    assert!(!r32.starts_with("no instruction"), "{r32}");
    let r32_lines: Vec<&str> = r32.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        r32_lines.iter().any(|line| {
            let dest = findasm_dest(line);
            dest == "edi" || dest == "eax" || dest == "ecx" || dest == "esi"
        }),
        "mov R32 missed a 32-bit destination:\n{r32}"
    );
    for line in &r32_lines {
        let dest = findasm_dest(line);
        assert!(
            is_reg_width(&dest, 32),
            "mov R32 listed a destination that is not 32-bit: {line}"
        );
    }

    let any = dbg.command("findasm mov ANY").expect("findasm mov ANY");
    assert!(!any.starts_with("no instruction"), "{any}");
    assert!(
        any.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("mov ")),
        "{any}"
    );

    let r64 = dbg.command("findasm mov R64").expect("findasm mov R64");
    assert!(!r64.starts_with("no instruction"), "{r64}");
    let r64_lines: Vec<&str> = r64.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        r64_lines.iter().any(|line| {
            let dest = findasm_dest(line);
            dest == "rbp" || dest == "rax" || dest == "rsp" || dest == "rdi"
        }),
        "mov R64 missed a 64-bit destination:\n{r64}"
    );
    for line in &r64_lines {
        let dest = findasm_dest(line);
        assert!(
            is_reg_width(&dest, 64),
            "mov R64 listed a destination that is not 64-bit: {line}"
        );
    }

    let wild = dbg.command("findasm mov ?").expect("findasm mov ?");
    assert!(!wild.starts_with("no instruction"), "{wild}");
    let masked = dbg.command("findasm mov rax,?").expect("findasm mov rax,?");
    assert!(!masked.starts_with("no instruction"), "{masked}");
    assert!(
        masked.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("mov rax,")),
        "{masked}"
    );

    let mem = dbg.command("findasm lea rax,[R64+CONST]").expect("memory form");
    assert!(!mem.starts_with("no instruction"), "{mem}");
    assert!(
        mem.lines().any(|line| {
            let lower = findasm_insn(line).to_ascii_lowercase();
            lower.starts_with("lea rax,[") && lower.contains("rbp")
        }),
        "memory form missed lea rax,[rbp-...]:\n{mem}"
    );

    let seq = dbg.command("findseq push R64 ; mov R64,rsp").expect("findseq");
    assert!(!seq.starts_with("no sequence"), "{seq}");
    assert!(seq.to_ascii_lowercase().contains("push"), "{seq}");
    assert!(seq.to_ascii_lowercase().contains("mov"), "{seq}");
}

fn xor_regs(line: &str) -> Option<(String, String)> {
    let insn = findasm_insn(line).to_ascii_lowercase();
    let rest = insn.split_once(char::is_whitespace).map(|(_, rest)| rest)?;
    let mut ops = rest.split(',').map(|op| op.trim().to_string());
    Some((ops.next()?, ops.next()?))
}

fn seq_insns(line: &str) -> Vec<String> {
    findasm_insn(line)
        .split(" ; ")
        .filter(|part| !part.starts_with("skip "))
        .map(|part| part.trim().to_ascii_lowercase())
        .collect()
}

fn first_reg(insn: &str) -> String {
    let rest = insn.split_once(char::is_whitespace).map(|(_, rest)| rest).unwrap_or("");
    rest.split(',').next().unwrap_or("").trim().to_string()
}

#[test]
fn depending_findasm_registers_bind_ra_and_rb() {
    let (dbg, _bomb) = launched();
    let same = dbg.command("findasm xor RA,RA").expect("findasm xor RA,RA");
    assert!(!same.starts_with("no instruction"), "{same}");
    let same_lines: Vec<&str> = same.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        same_lines.iter().any(|line| {
            xor_regs(line).is_some_and(|(left, right)| left == right && left != "eax" && is_reg_width(&left, 32))
        }),
        "xor RA,RA missed a same-register 32-bit xor other than eax:\n{same}"
    );
    for line in &same_lines {
        let (left, right) = xor_regs(line).unwrap_or_else(|| panic!("xor operands: {line}"));
        assert_eq!(left, right, "xor RA,RA listed different registers: {line}");
        assert!(is_reg_width(&left, 32), "xor RA,RA listed a register that is not 32-bit: {line}");
        assert!(!line.to_ascii_lowercase().contains("xor rax,rax"), "{line}");
    }

    let diff = dbg.command("findasm xor RA,RB").expect("findasm xor RA,RB");
    assert!(!diff.starts_with("no instruction"), "{diff}");
    let diff_lines: Vec<&str> = diff.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        diff_lines.iter().any(|line| {
            xor_regs(line).is_some_and(|(left, right)| left != right && is_reg_width(&left, 32) && is_reg_width(&right, 32))
        }),
        "xor RA,RB missed a different-register 32-bit xor:\n{diff}"
    );
    for line in &diff_lines {
        let (left, right) = xor_regs(line).unwrap_or_else(|| panic!("xor operands: {line}"));
        assert_ne!(left, right, "xor RA,RB listed a same-register pair: {line}");
        assert!(
            is_reg_width(&left, 32) && is_reg_width(&right, 32),
            "xor RA,RB listed a register that is not 32-bit: {line}"
        );
    }

    let seq = dbg
        .command("findseq mov RA,[CONST] ; cmp RA,[CONST]")
        .expect("findseq depending");
    assert!(!seq.starts_with("no sequence"), "{seq}");
    let seq_lines: Vec<&str> = seq.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        seq_lines.iter().any(|line| {
            let parts = seq_insns(line);
            parts.len() == 2 && first_reg(&parts[0]) == first_reg(&parts[1]) && is_reg_width(&first_reg(&parts[0]), 32)
        }),
        "findseq missed a load and compare that share one 32-bit register:\n{seq}"
    );
    for line in &seq_lines {
        let parts = seq_insns(line);
        assert_eq!(parts.len(), 2, "{line}");
        let load = first_reg(&parts[0]);
        let cmp = first_reg(&parts[1]);
        assert_eq!(load, cmp, "findseq used two registers: {line}");
        assert!(is_reg_width(&load, 32), "findseq register is not 32-bit: {line}");
    }
}

fn skipped_insns(line: &str) -> Vec<String> {
    findasm_insn(line)
        .split(" ; ")
        .filter_map(|part| part.trim().strip_prefix("skip ").map(|rest| rest.to_ascii_lowercase()))
        .filter(|rest| !rest.chars().all(|c| c.is_ascii_hexdigit()))
        .collect()
}

fn writes_bound_reg(skip: &str, bound: &str) -> bool {
    let mnem = skip.split_whitespace().next().unwrap_or("");
    if matches!(
        mnem,
        "cmp" | "test" | "push" | "nop" | "bt" | "jmp" | "call" | "ret" | "leave"
    ) || mnem.starts_with('j')
        || mnem.starts_with("set")
        || mnem.starts_with("cmov")
    {
        return false;
    }
    let dest = skip
        .split_once(char::is_whitespace)
        .map(|(_, rest)| rest.split(',').next().unwrap_or("").trim())
        .unwrap_or("");
    if dest.starts_with('[') {
        return false;
    }
    same_gpr(dest, bound)
}

fn same_gpr(left: &str, right: &str) -> bool {
    fn family(name: &str) -> Option<&'static str> {
        Some(match name {
            "al" | "ah" | "ax" | "eax" | "rax" => "a",
            "cl" | "ch" | "cx" | "ecx" | "rcx" => "c",
            "dl" | "dh" | "dx" | "edx" | "rdx" => "d",
            "bl" | "bh" | "bx" | "ebx" | "rbx" => "b",
            "spl" | "sp" | "esp" | "rsp" => "sp",
            "bpl" | "bp" | "ebp" | "rbp" => "bp",
            "sil" | "si" | "esi" | "rsi" => "si",
            "dil" | "di" | "edi" | "rdi" => "di",
            "r8b" | "r8w" | "r8d" | "r8" => "r8",
            "r9b" | "r9w" | "r9d" | "r9" => "r9",
            "r10b" | "r10w" | "r10d" | "r10" => "r10",
            "r11b" | "r11w" | "r11d" | "r11" => "r11",
            "r12b" | "r12w" | "r12d" | "r12" => "r12",
            "r13b" | "r13w" | "r13d" | "r13" => "r13",
            "r14b" | "r14w" | "r14d" | "r14" => "r14",
            "r15b" | "r15w" | "r15d" | "r15" => "r15",
            _ => return None,
        })
    }
    family(left).is_some() && family(left) == family(right)
}

#[test]
fn findseq_ignore_skips_intervening_instructions() {
    let (dbg, _bomb) = launched();
    reach_hit(&dbg);

    let adjacent = dbg
        .command("findseq mov RA,[CONST] ; cmp RA,[CONST]")
        .expect("default findseq");
    assert!(!adjacent.starts_with("no sequence"), "{adjacent}");
    for line in adjacent.lines().filter(|line| !line.is_empty()) {
        assert!(
            skipped_insns(line).is_empty(),
            "default findseq skipped a whole instruction: {line}"
        );
        let parts = seq_insns(line);
        assert_eq!(parts.len(), 2, "{line}");
        assert_eq!(first_reg(&parts[0]), first_reg(&parts[1]), "{line}");
    }

    let ignored = dbg
        .command("findseq ignore mov RA,[CONST] ; cmp RA,[CONST]")
        .expect("findseq ignore");
    assert!(!ignored.starts_with("no sequence"), "{ignored}");
    let ignored_lines: Vec<&str> = ignored.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        ignored_lines.iter().any(|line| !skipped_insns(line).is_empty()),
        "findseq ignore missed a pair with an intervening instruction:\n{ignored}"
    );
    assert!(
        ignored_lines.iter().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("mov eax,[rbx+68h]") && lower.contains("mov esi,[rbx+6ch]") && lower.contains("cmp eax,[rbp-98h]")
        }),
        "findseq ignore missed the libc load, intervening mov, and compare:\n{ignored}"
    );
    for line in &ignored_lines {
        let parts = seq_insns(line);
        assert_eq!(parts.len(), 2, "{line}");
        let load = first_reg(&parts[0]);
        let cmp = first_reg(&parts[1]);
        assert_eq!(load, cmp, "findseq ignore used two registers: {line}");
        assert!(is_reg_width(&load, 32), "findseq ignore register is not 32-bit: {line}");
        for skip in skipped_insns(line) {
            assert!(
                !writes_bound_reg(&skip, &load),
                "findseq ignore skipped an instruction that overwrites {load}: {line}"
            );
        }
    }

    let prologue = dbg
        .command("findseq push rbp ; sub rsp,CONST")
        .expect("default prologue");
    for line in prologue.lines().filter(|line| !line.is_empty()) {
        assert!(
            skipped_insns(line).is_empty(),
            "default findseq skipped a whole prologue instruction: {line}"
        );
    }
    let ignored_prologue = dbg
        .command("findseq ignore push rbp ; sub rsp,CONST")
        .expect("ignore prologue");
    assert!(!ignored_prologue.starts_with("no sequence"), "{ignored_prologue}");
    assert!(
        ignored_prologue.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("push rbp") && lower.contains("skip mov rbp,rsp") && lower.contains("sub rsp,")
        }),
        "findseq ignore missed push rbp ; mov rbp,rsp ; sub rsp:\n{ignored_prologue}"
    );

    let last = dbg
        .command("findseq last ignore push rbp ; sub rsp,CONST")
        .expect("last ignore");
    assert_eq!(last.lines().count(), 1, "{last}");
    let last_addr = row_addr_live(last.lines().next().unwrap()).unwrap();
    let up = dbg
        .command(&format!("findseq ignore up {last_addr:x} push rbp ; sub rsp,CONST"))
        .expect("up ignore");
    let up_addr = row_addr_live(up.lines().next().unwrap()).unwrap();
    assert_eq!(up_addr, last_addr, "{up}");

    let hist = dbg.command("searchhist").expect("searchhist");
    assert!(hist.contains("findseq ignore mov RA,[CONST] ; cmp RA,[CONST]"), "{hist}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("findseq [ignore]"), "{help}");
}

#[test]
fn findseq_nojumps_rejects_an_outside_jump_between_parts() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp main");
    let stop = dbg.command("g").expect("run to main");
    assert!(stop.contains("breakpoint"), "{stop}");

    let chainif = dbg.symbol("chainif").expect("chainif");
    let rows = dbg.disasm(chainif, 24).expect("disasm chainif");
    let jmp_at = rows
        .windows(2)
        .find(|pair| {
            pair[0].text.to_ascii_lowercase().starts_with("jmp")
                && pair[1].text.to_ascii_lowercase().starts_with("cmp")
        })
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .expect("chainif jmp then cmp");
    let (jmp, cmp) = jmp_at;
    let incoming = rows.iter().find(|row| row.branch == Some(cmp.addr) && row.addr < jmp.addr);
    let incoming = incoming.unwrap_or_else(|| {
        panic!(
            "chainif has no jump from outside onto the cmp after the jmp\njmp {:#x} {}\ncmp {:#x} {}\nrows {rows:?}",
            jmp.addr, jmp.text, cmp.addr, cmp.text
        )
    });
    assert!(
        incoming.text.to_ascii_lowercase().starts_with("jne") || incoming.text.to_ascii_lowercase().starts_with("je"),
        "incoming jump is not a conditional jump: {}",
        incoming.text
    );

    let query = format!("{} ; {}", jmp.text, cmp.text);
    let allowed = dbg.command(&format!("findseq {query}")).expect("default findseq");
    assert!(!allowed.starts_with("no sequence"), "{allowed}");
    assert!(
        allowed.lines().any(|line| row_addr_live(line) == Some(jmp.addr)),
        "default findseq missed the chainif jmp then cmp at {:#x}:\n{allowed}",
        jmp.addr
    );

    let rejected = dbg
        .command(&format!("findseq nojumps {query}"))
        .expect("findseq nojumps");
    assert!(
        rejected.lines().all(|line| row_addr_live(line) != Some(jmp.addr)),
        "findseq nojumps kept the chainif pair that a jump from outside enters:\n{rejected}"
    );

    let kept = dbg
        .command("findseq nojumps push rbp ; mov rbp,rsp")
        .expect("nojumps prologue");
    assert!(!kept.starts_with("no sequence"), "{kept}");
    assert!(
        kept.lines().any(|line| {
            let Some(addr) = row_addr_live(line) else { return false };
            addr >= chainif && addr < chainif + 0x20
        }),
        "findseq nojumps dropped the chainif prologue, which has no jump between the parts:\n{kept}"
    );

    let ignored = dbg
        .command(&format!("findseq ignore {query}"))
        .expect("ignore still allows outside jumps");
    assert!(
        ignored.lines().any(|line| row_addr_live(line) == Some(jmp.addr)),
        "findseq ignore without nojumps dropped the chainif pair:\n{ignored}"
    );
    let ignored_rejected = dbg
        .command(&format!("findseq ignore nojumps {query}"))
        .expect("ignore nojumps");
    assert!(
        ignored_rejected.lines().all(|line| row_addr_live(line) != Some(jmp.addr)),
        "findseq ignore nojumps kept the chainif pair:\n{ignored_rejected}"
    );

    let hist = dbg.command("searchhist").expect("searchhist");
    assert!(hist.contains("findseq nojumps"), "{hist}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("findseq [ignore] [nojumps]"), "{help}");
    assert!(help.contains("nojumps"), "{help}");
}

fn insn_mnem(line: &str) -> String {
    findasm_insn(line)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_jcc_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "ja" | "jae"
            | "jb"
            | "jbe"
            | "je"
            | "jne"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "jo"
            | "jno"
            | "jp"
            | "jnp"
            | "js"
            | "jns"
    )
}

fn is_setcc_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "seta" | "setae"
            | "setb"
            | "setbe"
            | "sete"
            | "setne"
            | "setg"
            | "setge"
            | "setl"
            | "setle"
            | "seto"
            | "setno"
            | "setp"
            | "setnp"
            | "sets"
            | "setns"
    )
}

fn is_cmovcc_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "cmova" | "cmovae"
            | "cmovb"
            | "cmovbe"
            | "cmove"
            | "cmovne"
            | "cmovg"
            | "cmovge"
            | "cmovl"
            | "cmovle"
            | "cmovo"
            | "cmovno"
            | "cmovp"
            | "cmovnp"
            | "cmovs"
            | "cmovns"
    )
}

#[test]
fn mnemonic_classes_match_jcc_setcc_and_cmovcc() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp main");
    let stop = dbg.command("g").expect("run to main");
    assert!(stop.contains("breakpoint"), "{stop}");

    let jcc = dbg.command("findasm jcc").expect("findasm jcc");
    assert!(!jcc.starts_with("no instruction"), "{jcc}");
    let jcc_lines: Vec<&str> = jcc.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        jcc_lines.iter().any(|line| insn_mnem(line) == "je"),
        "findasm jcc missed je:\n{jcc}"
    );
    assert!(
        jcc_lines.iter().any(|line| insn_mnem(line) == "jne" || insn_mnem(line) == "jle" || insn_mnem(line) == "jg"),
        "findasm jcc missed another fixture condition:\n{jcc}"
    );
    for line in &jcc_lines {
        let mnem = insn_mnem(line);
        assert!(is_jcc_mnem(&mnem), "findasm jcc listed {mnem}: {line}");
        assert_ne!(mnem, "jmp", "findasm jcc listed jmp: {line}");
    }

    let je = dbg.command("findasm je").expect("findasm je");
    assert!(!je.starts_with("no instruction"), "{je}");
    for line in je.lines().filter(|line| !line.is_empty()) {
        assert_eq!(insn_mnem(line), "je", "findasm je listed another mnemonic: {line}");
    }

    let jcc_const = dbg.command("findasm jcc CONST").expect("findasm jcc CONST");
    assert!(!jcc_const.starts_with("no instruction"), "{jcc_const}");
    for line in jcc_const.lines().filter(|line| !line.is_empty()) {
        assert!(is_jcc_mnem(&insn_mnem(line)), "findasm jcc CONST listed {line}");
    }

    let setcc = dbg.command("findasm setcc").expect("findasm setcc");
    assert!(!setcc.starts_with("no instruction"), "{setcc}");
    assert!(
        setcc.lines().any(|line| insn_mnem(line) == "sete" || insn_mnem(line) == "setne"),
        "findasm setcc missed libc sete/setne:\n{setcc}"
    );
    for line in setcc.lines().filter(|line| !line.is_empty()) {
        assert!(is_setcc_mnem(&insn_mnem(line)), "findasm setcc listed {line}");
    }
    assert!(
        setcc.lines().any(|line| findasm_dest(line).contains('[')),
        "findasm setcc missed a memory destination:\n{setcc}"
    );

    let setcc_r8 = dbg.command("findasm setcc R8").expect("findasm setcc R8");
    assert!(!setcc_r8.starts_with("no instruction"), "{setcc_r8}");
    for line in setcc_r8.lines().filter(|line| !line.is_empty()) {
        assert!(is_setcc_mnem(&insn_mnem(line)), "findasm setcc R8 listed {line}");
        let dest = findasm_dest(line);
        assert!(
            !dest.contains('['),
            "findasm setcc R8 listed a memory destination: {line}"
        );
        assert!(
            matches!(
                dest.as_str(),
                "al" | "cl" | "dl" | "bl" | "ah" | "ch" | "dh" | "bh" | "spl" | "bpl" | "sil" | "dil" | "r8b"
                    | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b"
            ),
            "findasm setcc R8 listed a destination that is not 8-bit: {line}"
        );
    }

    let cmovcc = dbg.command("findasm cmovcc").expect("findasm cmovcc");
    assert!(!cmovcc.starts_with("no instruction"), "{cmovcc}");
    assert!(
        cmovcc.lines().any(|line| insn_mnem(line) == "cmove" || insn_mnem(line) == "cmovne"),
        "findasm cmovcc missed libc cmove/cmovne:\n{cmovcc}"
    );
    for line in cmovcc.lines().filter(|line| !line.is_empty()) {
        assert!(is_cmovcc_mnem(&insn_mnem(line)), "findasm cmovcc listed {line}");
    }

    let seq = dbg.command("findseq jcc CONST ; ret").expect("findseq jcc CONST ; ret");
    assert!(!seq.starts_with("no sequence"), "{seq}");
    assert!(
        seq.lines().any(|line| {
            let parts = seq_insns(line);
            parts.len() == 2 && is_jcc_mnem(&parts[0].split_whitespace().next().unwrap_or("")) && parts[1].starts_with("ret")
        }),
        "findseq jcc CONST ; ret missed a conditional jump then ret:\n{seq}"
    );

    let hist = dbg.command("searchhist").expect("searchhist");
    assert!(hist.contains("findasm jcc"), "{hist}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("JCC"), "{help}");
    assert!(help.contains("SETCC"), "{help}");
    assert!(help.contains("CMOVCC"), "{help}");
}

fn is_xmm_reg(name: &str) -> bool {
    matches!(
        name,
        "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" | "xmm8" | "xmm9" | "xmm10"
            | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15"
    )
}

fn is_fpu_reg(name: &str) -> bool {
    matches!(name, "st" | "st(0)" | "st(1)" | "st(2)" | "st(3)" | "st(4)" | "st(5)" | "st(6)" | "st(7)")
}

fn findasm_src(line: &str) -> String {
    let insn = findasm_insn(line);
    let rest = insn.split_once(char::is_whitespace).map(|(_, rest)| rest).unwrap_or("");
    rest.split(',').nth(1).unwrap_or("").trim().to_ascii_lowercase()
}

#[test]
fn operand_classes_match_sse_fpu_and_seg() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    dbg.command("bp main").expect("bp main");
    let stop = dbg.command("g").expect("run to main");
    assert!(stop.contains("breakpoint"), "{stop}");

    let sse = dbg.command("findasm movq SSEREG").expect("findasm movq SSEREG");
    assert!(!sse.starts_with("no instruction"), "{sse}");
    assert!(
        sse.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("movq xmm0,rax")),
        "findasm movq SSEREG missed the fixture movq:\n{sse}"
    );
    for line in sse.lines().filter(|line| !line.is_empty()) {
        let dest = findasm_dest(line);
        assert!(is_xmm_reg(&dest), "findasm movq SSEREG listed a destination that is not XMM: {line}");
        assert!(!dest.starts_with("ymm"), "findasm movq SSEREG listed YMM: {line}");
    }

    let sse_r64 = dbg.command("findasm movq SSEREG,R64").expect("findasm movq SSEREG,R64");
    assert!(
        sse_r64.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("movq xmm0,rax")),
        "findasm movq SSEREG,R64 missed movq xmm0,rax:\n{sse_r64}"
    );

    let pinsrq = dbg.command("findasm pinsrq SSEREG").expect("findasm pinsrq SSEREG");
    assert!(!pinsrq.starts_with("no instruction"), "{pinsrq}");
    assert!(
        pinsrq.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("pinsrq xmm0,rax,1")),
        "findasm pinsrq SSEREG missed the fixture pinsrq:\n{pinsrq}"
    );
    for line in pinsrq.lines().filter(|line| !line.is_empty()) {
        assert!(
            is_xmm_reg(&findasm_dest(line)),
            "findasm pinsrq SSEREG listed a destination that is not XMM: {line}"
        );
    }

    let exact = dbg.command("findasm movq xmm0,rax").expect("findasm movq xmm0,rax");
    assert!(!exact.starts_with("no instruction"), "{exact}");
    assert!(
        exact.lines().any(|line| findasm_insn(line).to_ascii_lowercase().starts_with("movq xmm0,rax")),
        "findasm movq xmm0,rax missed that form:\n{exact}"
    );
    for line in exact.lines().filter(|line| !line.is_empty()) {
        let insn = findasm_insn(line).to_ascii_lowercase();
        assert!(
            insn.starts_with("movq xmm0,"),
            "findasm movq xmm0,rax listed another destination: {line}"
        );
        assert!(
            insn.contains("rax"),
            "findasm movq xmm0,rax listed a form that does not name rax: {line}"
        );
        assert!(
            !insn.starts_with("movq xmm1,") && !insn.starts_with("movq xmm2,"),
            "findasm movq xmm0,rax listed another XMM register: {line}"
        );
    }
    assert!(
        sse.lines().any(|line| {
            let dest = findasm_dest(line);
            is_xmm_reg(&dest) && dest != "xmm0"
        }),
        "findasm movq SSEREG listed only xmm0, so the class did not widen the exact search:\n{sse}"
    );

    let seg = dbg.command("findasm mov SEG").expect("findasm mov SEG");
    assert!(!seg.starts_with("no instruction"), "{seg}");
    assert!(
        seg.lines().any(|line| findasm_insn(line).to_ascii_lowercase().contains("fs:[28h]")),
        "findasm mov SEG missed the fixture fs canary:\n{seg}"
    );
    for line in seg.lines().filter(|line| !line.is_empty()) {
        let dest = findasm_dest(line);
        let src = findasm_src(line);
        let insn = findasm_insn(line).to_ascii_lowercase();
        let seg_dest = matches!(dest.as_str(), "es" | "cs" | "ss" | "ds" | "fs" | "gs");
        let seg_src = matches!(src.as_str(), "es" | "cs" | "ss" | "ds" | "fs" | "gs")
            || src.contains("es:[")
            || src.contains("cs:[")
            || src.contains("ss:[")
            || src.contains("ds:[")
            || src.contains("fs:[")
            || src.contains("gs:[")
            || insn.contains("es:[")
            || insn.contains("cs:[")
            || insn.contains("ss:[")
            || insn.contains("ds:[")
            || insn.contains("fs:[")
            || insn.contains("gs:[");
        assert!(seg_dest || seg_src, "findasm mov SEG listed a form with no segment: {line}");
    }

    let fld = dbg.command("findasm fld FPUREG").expect("findasm fld FPUREG");
    assert!(!fld.starts_with("no instruction"), "{fld}");
    for line in fld.lines().filter(|line| !line.is_empty()) {
        assert_eq!(insn_mnem(line), "fld", "findasm fld FPUREG listed {line}");
        assert!(
            is_fpu_reg(&findasm_dest(line)),
            "findasm fld FPUREG listed a destination that is not an FPU register: {line}"
        );
    }

    let fstp = dbg.command("findasm fstp FPUREG").expect("findasm fstp FPUREG");
    assert!(!fstp.starts_with("no instruction"), "{fstp}");
    for line in fstp.lines().filter(|line| !line.is_empty()) {
        assert_eq!(insn_mnem(line), "fstp", "findasm fstp FPUREG listed {line}");
        assert!(
            is_fpu_reg(&findasm_dest(line)),
            "findasm fstp FPUREG listed a destination that is not an FPU register: {line}"
        );
    }

    let seq = dbg
        .command("findseq ignore movq SSEREG,R64 ; pinsrq SSEREG")
        .expect("findseq SSEREG");
    assert!(!seq.starts_with("no sequence"), "{seq}");
    assert!(
        seq.to_ascii_lowercase().contains("movq") && seq.to_ascii_lowercase().contains("pinsrq"),
        "findseq missed an SSE class pair:\n{seq}"
    );
    assert!(
        seq.to_ascii_lowercase().contains("movq xmm0,rax") && seq.to_ascii_lowercase().contains("pinsrq xmm0,rax,1"),
        "findseq ignore missed the fixture SSE pair:\n{seq}"
    );

    let hist = dbg.command("searchhist").expect("searchhist");
    assert!(hist.contains("findasm movq SSEREG") || hist.to_ascii_lowercase().contains("findasm movq ssereg"), "{hist}");
    let help = dbg.command("help").expect("help");
    assert!(help.contains("SSEREG"), "{help}");
    assert!(help.contains("FPUREG"), "{help}");
    assert!(help.contains("MMXREG"), "{help}");
    assert!(help.contains("SEG"), "{help}");
    assert!(help.contains("CRREG"), "{help}");
    assert!(help.contains("DRREG"), "{help}");
}

#[test]
fn search_history_keeps_earlier_lists() {
    let (dbg, _bomb) = launched();
    let guess = dbg.command("find oliverdbg-guess-string").expect("find guess");
    let unique = dbg.command("find oliverdbg-unique-string").expect("find unique");
    let listed = dbg.command("searchhist").expect("searchhist");
    assert!(listed.contains("find oliverdbg-unique-string"), "{listed}");
    assert!(listed.contains("find oliverdbg-guess-string"), "{listed}");
    let guess_n = listed
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(2, "  ");
            let n = parts.next()?;
            let name = parts.next()?;
            if name == "find oliverdbg-guess-string" {
                Some(n.to_string())
            } else {
                None
            }
        })
        .expect(&listed);
    let recalled = dbg.command(&format!("searchhist {guess_n}")).expect("recall guess");
    assert_eq!(recalled, guess);
    assert_eq!(dbg.listed_text(), guess);
    assert!(
        dbg.listed_rows().iter().any(|row| guess.contains(&format!("{:#x}", row.addr))),
        "{:?}",
        dbg.listed_rows()
    );
    let again = dbg.command("find").expect("bare find");
    assert_eq!(again, "not found");
    let next = dbg.command("findnext").expect("findnext");
    assert_eq!(next, "not found");
    let after = dbg.command("find oliverdbg-unique-string").expect("find unique again");
    assert_eq!(after, unique);

    let mov = dbg.command("findasm mov edi").expect("findasm mov edi");
    let calls = dbg.command("findasm call usleep").expect("findasm call usleep");
    assert_ne!(mov, calls);
    let hist = dbg.command("searchhist").expect("searchhist after findasm");
    let mov_n = hist
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(2, "  ");
            let n = parts.next()?;
            let name = parts.next()?;
            if name == "findasm mov edi" {
                Some(n.to_string())
            } else {
                None
            }
        })
        .expect(&hist);
    let recalled_mov = dbg
        .command(&format!("searchhist {mov_n}"))
        .expect("recall mov edi");
    assert_eq!(recalled_mov, mov);
    assert_eq!(dbg.listed_text(), mov);
    assert!(dbg.listed_rows().iter().any(|row| row.text.contains("mov")), "{:?}", dbg.listed_rows());
    assert!(hist.contains("findasm call usleep"), "{hist}");
}

#[test]
fn module_qualified_names_resolve_inside_that_module() {
    let (dbg, _bomb) = launched();
    dbg.set_blocking(true);
    let main = dbg.symbol("main").expect("main");
    let stop = run_until(&dbg, main);
    assert_eq!(stop.rip, main, "{stop:?}");

    let module = dbg
        .modules()
        .into_iter()
        .find(|m| m.contains(main) && !m.name.starts_with('['))
        .expect("main module");
    let short = module.short();
    let libc = dbg
        .modules()
        .into_iter()
        .find(|m| m.short() == "libc.so.6")
        .expect("libc.so.6");
    let usleep = libc
        .symbols
        .iter()
        .find(|sym| sym.name == "usleep")
        .map(|sym| sym.addr)
        .expect("usleep in libc.so.6");
    let bare_usleep = dbg.eval("usleep").expect("bare usleep");
    assert_eq!(dbg.eval("main").expect("bare main"), main);
    assert_eq!(dbg.eval(&short).expect("module base"), module.base);
    assert_eq!(dbg.eval("libc.so.6").expect("libc base"), libc.base);

    let bang_main = format!("{short}!main");
    let bang_usleep = "libc.so.6!usleep";
    assert_eq!(dbg.eval(&bang_main).expect("module!main"), main);
    assert_eq!(dbg.eval(bang_usleep).expect("libc!usleep"), usleep);
    assert_eq!(bare_usleep, dbg.eval("usleep").expect("bare usleep again"));
    assert_eq!(
        dbg.command(&format!("eval {bang_main}")).expect("eval bang"),
        format!("{main:#x}")
    );
    assert_eq!(
        dbg.command(&format!("eval {bang_usleep}")).expect("eval libc bang"),
        format!("{usleep:#x}")
    );

    let dotted_main = format!("{short}.main");
    assert_eq!(dbg.eval(&dotted_main).expect("module.main"), main);
    assert_eq!(dbg.eval("libc.so.6.usleep").expect("libc.so.6.usleep"), usleep);

    let off = main - module.base;
    let form = format!("{short}+{off:#x}");
    assert_eq!(dbg.eval(&form).expect("module+offset"), main);

    let missing_mod = dbg.command("eval nosuchmod!main").expect_err("unknown module");
    assert!(
        missing_mod.to_string().contains("unknown name nosuchmod!main"),
        "{missing_mod}"
    );
    let missing_sym = dbg
        .command(&format!("eval {short}!nosuchsym"))
        .expect_err("unknown symbol");
    assert!(
        missing_sym.to_string().contains(&format!("unknown name {short}!nosuchsym")),
        "{missing_sym}"
    );
    let wrong_mod = dbg.command("eval libc.so.6!main").expect_err("main is not in libc");
    assert!(
        wrong_mod.to_string().contains("unknown name libc.so.6!main"),
        "{wrong_mod}"
    );

    dbg.command(&format!("bp {bang_main}")).expect("bp qualified");
    let bps = dbg.command("bl").expect("bl");
    assert!(
        bps.contains(&format!("{main:x}")) || bps.contains(&dbg.loc(main)),
        "breakpoint list missed qualified main:\n{bps}"
    );
    dbg.command(&format!("watch {bang_usleep}")).expect("watch qualified");
    let watches = dbg.command("watches").expect("watches");
    assert!(watches.contains(bang_usleep), "{watches}");
    let dump = dbg
        .command(&format!("db {bang_main} 4"))
        .expect("dump qualified");
    assert!(
        dump.contains(&format!("{main:016x}")) || dump.to_ascii_lowercase().contains(&format!("{main:x}")),
        "{dump}"
    );
    let listing = dbg
        .command(&format!("u {bang_main} 2"))
        .expect("goto-style disassembly");
    assert!(
        listing.contains("main") || listing.contains(&dbg.loc(main)),
        "{listing}"
    );
    let help = dbg.command("help").expect("help");
    assert!(help.contains("module!name"), "{help}");
}
