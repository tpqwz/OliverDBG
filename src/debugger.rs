use crate::asmtext::assemble_line;
use crate::backend::{HwSlot, RawKind, RawStop, Target};
use crate::disasm::{self, Flow};
use crate::error::{
    err, Result, MAX_ANALYZE_INSNS, MAX_ANALYZE_MAP, MAX_DISASM, MAX_HITS, MAX_LOG, MAX_SEARCH_BYTES,
    MAX_SEARCH_HITS, MAX_SEARCH_INSNS, MAX_TRACE,
};
use crate::expr::{self, ExprEnv, Val};
use crate::model::{RegSet, Region};
use crate::pattern::Pattern;
use crate::plugin::{self, GbdHost, LoadedPlugin};
use crate::scan::{self, Hit, ScanMode, ValueType};
use crate::session::{SavedBp, Session};
use crate::symbols::{self, Module};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::os::raw::{c_char, c_void};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::Command;

const PAGE: u64 = 4096;

/// Anonymous readable writable mapping that is not a thread stack.
fn anonymous_heap_map(region: &Region) -> bool {
    region.path.is_empty() && region.readable && region.writable && !region.executable
}
/// Longest memory-breakpoint range. A larger request would guard too many pages.
const MAX_MEM_RANGE: u64 = 1 << 20;
/// `si_code` values of a SIGTRAP: a finished single step, and an int3.
const TRAP_BRKPT: i32 = 1;
const TRAP_TRACE: i32 = 2;
const SI_KERNEL: i32 = 0x80;
/// Instructions `rtu` will step while the instruction pointer stays in system code.
const TILL_USER_CAP: u32 = 2_000_000;
/// Longest run of intervening instructions one `findseq ignore` gap may skip.
const MAX_SEQ_SKIP: usize = 8;

/// Where a launch stops before the user continues. The loader is the default.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstPause {
    Loader,
    Entry,
    Main,
    Run,
}

impl FirstPause {
    fn parse(text: &str) -> Result<Self> {
        match text.to_ascii_lowercase().as_str() {
            "off" | "loader" => Ok(Self::Loader),
            "on" | "entry" => Ok(Self::Entry),
            "main" => Ok(Self::Main),
            "run" | "none" => Ok(Self::Run),
            _ => Err(err("entrypause loader|entry|main|run")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Loader => "loader",
            Self::Entry => "entry",
            Self::Main => "main",
            Self::Run => "run",
        }
    }
}

/// Inputs for one Ghidra run. The window owns the thread. `command dec` waits.
pub struct DecRequest {
    pub path: PathBuf,
    pub key: String,
    pub epoch: u64,
    pub ghidra_query: String,
    pub runtime: Option<u64>,
    pub facts: Option<PathBuf>,
    pub cached: Option<String>,
}

/// The debugger. UI, the command line, and plugins all call this.
///
/// `RefCell` is here because a plugin callback has to re-enter the debugger
/// while the plugin frame is still on the stack. The cell is the single owner
/// of the process state. Callbacks run only after that borrow has been dropped.
pub struct Debugger {
    inner: RefCell<Inner>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopReason {
    Entry,
    Breakpoint { addr: u64, kind: String },
    Step,
    Signal { signo: i32, name: String },
    Interrupt,
    Exit { code: i32 },
    Exec,
    NewThread { tid: i32 },
    /// Stopped at `PTRACE_EVENT_EXIT`. The thread has not left the process yet.
    ThreadExit { tid: i32, code: i32 },
    NewModule { name: String },
    Unload { name: String },
    /// A module constructor from `.init_array`. `addr` is that function.
    Init { addr: u64 },
    /// Stopped in the child after `fork` or `vfork`. Later register and memory commands use the child.
    Fork,
}

#[derive(Clone, Debug)]
pub struct StopInfo {
    pub pid: i32,
    pub tid: i32,
    pub rip: u64,
    pub reason: StopReason,
}

#[derive(Clone, Copy, Debug)]
pub enum Resume {
    Continue,
    StepIn,
    StepOver,
    StepOut,
    RunTo(u64),
    Trace(u32),
    /// Trace, stepping over a call that leaves the current module and over a repeated string instruction.
    TraceOver(u32),
    /// Step into, one instruction at a time, until the count is done or pause.
    AnimateIn(u32),
    /// Step over calls, one instruction at a time, until the count is done or pause.
    AnimateOver(u32),
    /// Single-step until the source line changes.
    Source,
    /// Step over calls until the source line changes.
    SourceOver,
    /// Step while the instruction pointer is in a system module.
    TillUser,
}

#[derive(Clone, Debug)]
pub struct InsnView {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    pub comment: String,
    pub source: String,
    pub label: String,
    pub branch: Option<u64>,
    /// RIP-relative memory address, when the instruction has one.
    pub mem: Option<u64>,
    /// Address of the next instruction.
    pub next: u64,
    pub is_bp: bool,
    pub is_ip: bool,
    pub hits: u32,
    pub proven: bool,
    pub bookmark: bool,
    /// call, jump, const, breakpoint, patched, or plain.
    pub class: String,
    /// back, forward, loop, a nesting depth, or empty. The gutter draws this.
    pub gutter: String,
}

#[derive(Clone, Debug)]
pub struct RegRow {
    pub name: &'static str,
    pub value: u64,
    pub changed: bool,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct StackWord {
    pub addr: u64,
    pub value: u64,
    /// Slot name of the current procedure, then the value comment.
    pub symbol: String,
}

#[derive(Clone, Debug)]
pub struct Frame {
    pub addr: u64,
    pub symbol: String,
    pub via: &'static str,
}

#[derive(Clone, Debug)]
pub struct NameInfo {
    pub addr: u64,
    pub module: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct BpInfo {
    pub addr: u64,
    pub kind: String,
    pub enabled: bool,
    pub condition: String,
    pub log: String,
    pub temporary: bool,
    pub hits: u32,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct ThreadInfo {
    pub tid: i32,
    pub running: bool,
    pub current: bool,
    pub priority: i64,
    pub nice: i64,
    pub suspended: bool,
    pub held: bool,
    pub name: String,
    pub fs_base: u64,
}

#[derive(Clone, Debug)]
pub struct ScanHitView {
    pub addr: u64,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct PatchInfo {
    pub addr: u64,
    pub original: Vec<u8>,
    pub current: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BlockView {
    pub start: u64,
    pub lines: Vec<String>,
    pub successors: Vec<u64>,
}

#[derive(Clone)]
struct Bp {
    addr: u64,
    kind: Kind,
    len: u64,
    enabled: bool,
    armed: bool,
    original: u8,
    condition: Option<String>,
    log_only: bool,
    log_text: Option<String>,
    /// Log decoded arguments when this breakpoint is hit.
    log_args: bool,
    /// Log the return value when the call or function returns.
    log_ret: bool,
    temporary: bool,
    once: bool,
    hits: u32,
    /// Log this many hits and keep running. 0 means stop on the hit.
    cap: u32,
}

/// A return the debugger is waiting to log. `planted` means this catch owns
/// the temporary breakpoint at `ret`.
#[derive(Clone)]
struct RetCatch {
    tid: i32,
    ret: u64,
    name: String,
    planted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Soft,
    HwExec,
    HwWrite,
    HwAccess,
    PageWrite,
    PageAccess,
    PageExec,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Soft => "soft",
            Kind::HwExec => "hw exec",
            Kind::HwWrite => "hw write",
            Kind::HwAccess => "hw access",
            Kind::PageWrite => "page write",
            Kind::PageAccess => "page access",
            Kind::PageExec => "page exec",
        }
    }
    fn is_hw(self) -> bool {
        matches!(self, Kind::HwExec | Kind::HwWrite | Kind::HwAccess)
    }
    fn is_page(self) -> bool {
        matches!(self, Kind::PageWrite | Kind::PageAccess | Kind::PageExec)
    }
    fn is_page_data(self) -> bool {
        matches!(self, Kind::PageWrite | Kind::PageAccess)
    }
}

struct Guard {
    page: u64,
    original: i32,
    restricted: i32,
}

struct Patch {
    addr: u64,
    original: Vec<u8>,
    current: Vec<u8>,
}

#[derive(Clone, Debug)]
struct SField {
    name: String,
    offset: u64,
    /// 1, 2, 4, or 8. Zero when `nested` is set.
    size: usize,
    count: usize,
    nested: Vec<SField>,
}

struct Inner {
    target: Option<Target>,
    blocking: bool,
    running: bool,
    /// A user `pause` is waiting to be reported. A breakpoint edit must not resume past it.
    pause_requested: bool,
    /// Threads are stopped for a breakpoint edit. Nested edits reuse that stop.
    edit_hold: bool,
    #[cfg(test)]
    fail_wait: bool,
    last: Option<StopInfo>,
    regs: Option<RegSet>,
    prev_regs: Option<RegSet>,
    bps: Vec<Bp>,
    /// Returns still waiting to be logged.
    ret_catches: Vec<RetCatch>,
    until: Option<u64>,
    rearm_after_step: Option<u64>,
    /// Instruction pointer whose page-exec guard was lifted so that instruction can run.
    page_exec_hold: Option<u64>,
    pending_raw: Option<RawStop>,
    pending_signal: Option<i32>,
    need_rf: bool,
    maps: Vec<Region>,
    modules: Vec<Module>,
    labels: HashMap<u64, String>,
    label_names: HashMap<String, u64>,
    comments: HashMap<u64, String>,
    /// User prototypes keyed by function name. Saved with labels and comments.
    prototypes: HashMap<String, String>,
    /// Jump tables found by `analyze` or `switches`. Cleared when the process changes.
    switches: Vec<disasm::Switch>,
    /// Cascaded comparisons found by `analyze` or `cascades`. Cleared when the process changes.
    cascades: Vec<disasm::Cascade>,
    /// Loops found by `analyze` or `loops`. Cleared when the process changes.
    loops: Vec<disasm::FoundLoop>,
    /// General-register predictions found by `analyze` or `predict`. Cleared when the process changes.
    preds: HashMap<u64, crate::predict::Site>,
    /// Guessed integer argument counts for unknown callees, keyed by procedure start.
    arities: HashMap<u64, usize>,
    /// Unknown callees that pass one argument as a printf-family format. The value is that argument index.
    formats: HashMap<u64, usize>,
    /// Set after a full prediction scan, including a scan that found nothing.
    preds_ready: bool,
    /// Executable mapping starts already walked for listing predictions.
    pred_maps: HashSet<u64>,
    /// Register calls whose target is an import loaded from a GOT slot.
    got_calls: HashMap<u64, String>,
    /// Executable mapping starts already walked for those register calls.
    got_maps: HashSet<u64>,
    /// Last address passed to `disasm`. `eval` of `ARG`, `LOCAL`, and `RETADDR` uses that procedure when the stop is inside it.
    last_listed: Option<u64>,
    watches: Vec<String>,
    hits: Vec<Hit>,
    scan_ty: Option<ValueType>,
    freezes: Vec<(u64, Vec<u8>)>,
    patches: Vec<Patch>,
    trace: VecDeque<String>,
    trace_saved: VecDeque<RegSet>,
    trace_left: u32,
    trace_over: bool,
    animate_left: u32,
    animate_over: bool,
    trace_cond: Option<String>,
    trace_text: Option<String>,
    trace_range: Option<(u64, u64)>,
    trace_regs: Option<RegSet>,
    /// Row whose saved registers the pane and `regs` show. The process is unchanged.
    trace_browse: Option<usize>,
    source_left: u32,
    source_from: String,
    source_over: bool,
    /// File opened with `source`. Dropped when the instruction pointer moves.
    source_focus: Option<symbols::SourceFocus>,
    /// `rtu` is stepping until the instruction pointer leaves system code.
    till_user: bool,
    till_user_left: u32,
    /// Module path or short name marked system (`true`) or user (`false`).
    module_roles: HashMap<String, bool>,
    log: VecDeque<String>,
    plugins: Vec<LoadedPlugin>,
    xrefs: HashMap<u64, Vec<u64>>,
    /// RIP-relative references to data. Kept apart from branch edges so the
    /// graph and the decompiler facts stay on control flow.
    data_xrefs: HashMap<u64, Vec<u64>>,
    dec_epoch: u64,
    dec_cache: HashMap<String, (u64, String)>,
    last_dec: String,
    last_graph: String,
    strings: Vec<FoundString>,
    funcs: HashSet<u64>,
    proven: HashMap<u64, u8>,
    exec_hits: HashMap<u64, u32>,
    exec_time: HashMap<u64, u128>,
    exec_tick: Option<std::time::Instant>,
    /// Instruction that the current single-step is executing.
    timing_from: Option<u64>,
    prev_exec: Option<u64>,
    guards: Vec<Guard>,
    pending_bps: Vec<SavedBp>,
    dead: bool,
    launched: Option<(PathBuf, Vec<String>, Option<PathBuf>)>,
    /// Working directory for the next launch. `None` keeps the debugger's directory.
    launch_cwd: Option<PathBuf>,
    bookmarks: HashSet<u64>,
    sig_act: HashMap<i32, SigAct>,
    mod_break: bool,
    /// Empty while `modbreak` is on means every new module. Otherwise only these names.
    mod_only: Vec<String>,
    known_mods: HashSet<String>,
    pending_module: Option<String>,
    pending_unload: Option<String>,
    /// Software breakpoint on the loader's `_dl_debug_state`. It is not a user breakpoint.
    loader_brk: Option<u64>,
    /// Internal breakpoints on `.init_array` functions. Not user breakpoints.
    init_brks: HashSet<u64>,
    /// New ELF paths whose constructors are not armed yet.
    init_wait: Vec<String>,
    structs: HashMap<String, Vec<SField>>,
    clip: Vec<u8>,
    show_bytes: bool,
    recursive: HashSet<u64>,
    kept_refs: Vec<u64>,
    first_pause: FirstPause,
    note: String,
    speed_factor: f64,
    speed_site: Option<u64>,
    speed_wait: Option<(u64, u64)>,
    speed_real: Option<i128>,
    speed_shown: Option<i128>,
    table: Vec<CheatEntry>,
    /// When set, launch and attach restore this program's session, and kill, detach, exit, and drop save it.
    auto_session: bool,
    session_dir: PathBuf,
    /// Program path the automatic session is keyed by. Kept after detach so a later save still finds the file.
    session_key: Option<PathBuf>,
    /// Scratch page used as the return trap for `call`. Cleared when the process changes.
    call_scratch: Option<u64>,
    /// Last `find` pattern, and the address a repeat continues after.
    last_find: Option<LastFind>,
    /// Address whose references `nref` and `pref` walk. Set by `xref`, or by the first walk.
    last_ref_target: Option<u64>,
    /// Last search or reference list. The window draws these rows as clicks.
    listed_kind: String,
    listed_text: String,
    listed_rows: Vec<ResultRow>,
    /// Up to eight earlier `find`, `findasm`, `findseq`, `findconst`, `findinter`, `xref`, or `refs` lists.
    /// Front is the most recent search, or the list last recalled.
    search_hist: Vec<SearchHist>,
}

/// One address from `find`, `findasm`, `xref`, `refs`, or `scanlist`.
#[derive(Clone, Debug)]
pub struct ResultRow {
    pub addr: u64,
    pub text: String,
}

/// One kept search list. The name is the search command and the query.
#[derive(Clone, Debug)]
pub struct SearchHist {
    pub name: String,
    pub kind: String,
    pub text: String,
    pub rows: Vec<ResultRow>,
}

/// How many earlier searches stay available.
pub const MAX_SEARCH_HIST: usize = 8;

/// One user comment. The comments list and the comments tab both use this.
#[derive(Clone, Debug)]
pub struct CommentRow {
    pub addr: u64,
    pub name: String,
    pub text: String,
}

/// One jump table. The switches list and the switches tab both use this.
#[derive(Clone, Debug)]
pub struct SwitchRow {
    pub addr: u64,
    pub name: String,
    pub cases: Vec<u64>,
    pub default_target: Option<u64>,
}

/// One cascaded comparison. The cascades list and the cascades tab both use this.
#[derive(Clone, Debug)]
pub struct CascadeRow {
    pub addr: u64,
    pub name: String,
    pub cases: Vec<(u64, u64)>,
    pub default_target: Option<u64>,
}

/// One loop. The loops list and the loops tab both use this.
#[derive(Clone, Debug)]
pub struct LoopRow {
    pub addr: u64,
    pub name: String,
    pub end: u64,
    pub depth: u32,
    pub parent: Option<u64>,
    pub var: String,
}

struct LastFind {
    pattern: Pattern,
    last: Option<u64>,
}

struct CheatEntry {
    name: String,
    loc: String,
    ty: String,
    value: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigAct {
    Stop,
    Pass,
    Ignore,
}

impl Debugger {
    pub fn new() -> Self {
        Self {
            inner: RefCell::new(Inner::new()),
        }
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.try_borrow_mut() {
            inner.save_auto_session();
        }
    }
}

impl Debugger {
    pub fn set_blocking(&self, blocking: bool) {
        self.inner.borrow_mut().blocking = blocking;
    }

    pub fn launch(&self, path: &Path, args: &[String]) -> Result<StopInfo> {
        symbols::check_elf(path)?;
        let stop = self.inner.borrow_mut().launch(path, args)?;
        if !self.is_running() {
            self.emit(plugin::EVENT_STOP, stop.rip);
        }
        Ok(stop)
    }

    /// Directory the next launch will use. `inherit` or an empty path keeps the debugger's directory.
    pub fn set_launch_cwd(&self, dir: Option<&str>) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        match dir.map(str::trim) {
            None | Some("") | Some("inherit") => inner.launch_cwd = None,
            Some(text) => inner.launch_cwd = Some(resolve_launch_cwd(Path::new(text))?),
        }
        Ok(inner.launch_cwd_text())
    }

    pub fn launch_cwd_text(&self) -> String {
        self.inner.borrow().launch_cwd_text()
    }

    pub fn attach(&self, pid: i32) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().attach(pid)?;
        self.emit(plugin::EVENT_STOP, stop.rip);
        Ok(stop)
    }

    /// Open a Linux core dump. The session is stopped and read-only.
    pub fn open_core(&self, path: &Path) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().open_core(path)?;
        self.emit(plugin::EVENT_STOP, stop.rip);
        Ok(stop)
    }

    pub fn detach(&self) -> Result<()> {
        self.inner.borrow_mut().detach()
    }

    pub fn kill(&self) -> Result<()> {
        let stop = self.inner.borrow_mut().kill()?;
        if let Some(stop) = stop {
            self.emit(plugin::EVENT_EXIT, stop.rip);
        }
        Ok(())
    }

    pub fn restart(&self) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().restart()?;
        self.emit(plugin::EVENT_EXIT, 0);
        if !self.is_running() {
            self.emit(plugin::EVENT_STOP, stop.rip);
        }
        Ok(stop)
    }

    pub fn begin(&self, how: Resume) -> Result<()> {
        self.inner.borrow_mut().begin(how)
    }

    pub fn wait(&self) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().wait_loop()?;
        self.emit(plugin::EVENT_STOP, stop.rip);
        Ok(stop)
    }

    pub fn poll(&self) -> Result<Option<StopInfo>> {
        let start = std::time::Instant::now();
        loop {
            let mut inner = self.inner.borrow_mut();
            let stop = inner.poll_once()?;
            let more = stop.is_none()
                && inner.running
                && (inner.source_left > 0 || inner.till_user);
            drop(inner);
            if let Some(stop) = stop {
                self.emit(plugin::EVENT_STOP, stop.rip);
                return Ok(Some(stop));
            }
            if !more || start.elapsed() >= std::time::Duration::from_millis(80) {
                return Ok(None);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub fn interrupt(&self) -> Result<()> {
        self.inner.borrow_mut().interrupt()
    }

    pub fn is_running(&self) -> bool {
        self.inner.borrow().running
    }
    pub fn animating(&self) -> bool {
        self.inner.borrow().animate_left > 0
    }
    pub fn stop(&self) -> Option<StopInfo> {
        self.inner.borrow().last.clone()
    }
    pub fn pid(&self) -> Option<i32> {
        self.inner.borrow().target.as_ref().map(|t| t.pid())
    }
    pub fn log(&self) -> Vec<String> {
        self.inner.borrow().log.iter().cloned().collect()
    }
    pub fn breakpoints(&self) -> Vec<BpInfo> {
        self.inner.borrow().bp_info()
    }
    pub fn modules(&self) -> Vec<Module> {
        self.inner.borrow().modules.clone()
    }
    pub fn maps(&self) -> Vec<Region> {
        self.inner.borrow().maps.clone()
    }
    pub fn refresh_maps(&self) -> Result<()> {
        self.inner.borrow_mut().refresh()
    }
    pub fn threads(&self) -> Vec<ThreadInfo> {
        self.inner.borrow().thread_info()
    }
    pub fn watches(&self) -> Vec<(String, String)> {
        let g = self.inner.borrow();
        g.watches
            .iter()
            .map(|w| {
                let shown = g
                    .eval_val(w)
                    .map(expr::show)
                    .unwrap_or_else(|e| e.to_string());
                (w.clone(), shown)
            })
            .collect()
    }
    pub fn scan_hits(&self) -> Vec<ScanHitView> {
        let g = self.inner.borrow();
        let ty = g.scan_ty.unwrap_or(ValueType::U32);
        g.hits
            .iter()
            .take(500)
            .map(|h| ScanHitView {
                addr: h.addr,
                value: scan::format_value(ty, &h.bytes),
            })
            .collect()
    }
    pub fn patches(&self) -> Vec<PatchInfo> {
        self.inner
            .borrow()
            .patches
            .iter()
            .map(|p| PatchInfo {
                addr: p.addr,
                original: p.original.clone(),
                current: p.current.clone(),
            })
            .collect()
    }
    pub fn trace_lines(&self) -> Vec<String> {
        self.inner.borrow().trace.iter().cloned().collect()
    }
    pub fn trace_find(&self, text: &str) -> String {
        let g = self.inner.borrow();
        let needle = text.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return "tracefind <text>".into();
        }
        let rows: Vec<String> = g
            .trace
            .iter()
            .enumerate()
            .filter(|(_, row)| row.to_ascii_lowercase().contains(&needle))
            .map(|(i, row)| format!("{i}  {row}"))
            .collect();
        if rows.is_empty() {
            "no trace rows".into()
        } else {
            rows.join("\n")
        }
    }
    pub fn trace_load(&self, index: usize) -> Result<()> {
        self.inner.borrow_mut().trace_load(index)
    }
    /// Show the saved registers of a recorded row. Live registers stay as they are.
    pub fn trace_view(&self, index: usize) -> Result<String> {
        self.inner.borrow_mut().trace_view(index)
    }
    pub fn trace_view_clear(&self) {
        self.inner.borrow_mut().trace_browse = None;
    }
    pub fn trace_selected(&self) -> Option<usize> {
        self.inner.borrow().trace_browse
    }
    pub fn hittrace(&self) -> String {
        self.inner.borrow().hittrace_text()
    }
    pub fn profile(&self) -> String {
        self.inner.borrow().profile_text()
    }
    pub fn profile_time(&self) -> String {
        self.inner.borrow().profile_time_text()
    }
    pub fn set_trace_limits(&self, cond: Option<String>, text: Option<String>, range: Option<(u64, u64)>) {
        let mut g = self.inner.borrow_mut();
        g.trace_cond = cond;
        g.trace_text = text;
        g.trace_range = range;
    }
    pub fn trace_save(&self, path: &Path) -> Result<String> {
        let lines = self.trace_lines();
        let n = lines.len();
        std::fs::write(path, lines.join("\n")).map_err(|e| err(format!("trace save: {e}")))?;
        Ok(format!("wrote {n} lines to {}", path.display()))
    }
    /// Step while the instruction pointer is already in the hit trace.
    /// The stop is an instruction that was not recorded when this call started.
    pub fn run_until_unhit(&self) -> Result<StopInfo> {
        let known: HashSet<u64> = self.inner.borrow().exec_hits.keys().copied().collect();
        for _ in 0..128 {
            let rip = self.inner.borrow().rip()?;
            if !known.contains(&rip) {
                return self.stop().ok_or_else(|| err("no stop"));
            }
            self.begin(Resume::StepIn)?;
            let stop = self.wait()?;
            if !known.contains(&stop.rip) {
                return Ok(stop);
            }
        }
        Err(err("no unhit instruction"))
    }
    /// Software breakpoint on every instruction that starts in `[addr, addr+len)`.
    pub fn break_range(&self, addr: u64, len: u64) -> Result<usize> {
        if len == 0 || len > 256 {
            return Err(err("range length is 1..=256"));
        }
        let end = addr.saturating_add(len);
        let starts: Vec<u64> = self
            .disasm(addr, len as usize)?
            .into_iter()
            .filter(|row| row.addr >= addr && row.addr < end)
            .map(|row| row.addr)
            .collect();
        if starts.is_empty() {
            return Err(err("no instruction in range"));
        }
        self.inner.borrow_mut().with_run_hold(|inner| {
            for start in &starts {
                inner.add_soft(*start, None, false, None, false, false)?;
            }
            Ok(starts.len())
        })
    }
    pub fn note(&self) -> String {
        self.inner.borrow().note.clone()
    }
    pub fn set_note(&self, text: &str) {
        self.inner.borrow_mut().note = text.to_string();
    }
    pub fn find_mem(&self, addr: u64, access: bool, cap: u32) -> Result<String> {
        if !(1..=64).contains(&cap) {
            return Err(err("cap is 1..=64"));
        }
        let len = if addr % 4 == 0 {
            4
        } else if addr % 2 == 0 {
            2
        } else {
            1
        };
        let kind = if access { Kind::HwAccess } else { Kind::HwWrite };
        self.inner
            .borrow_mut()
            .add_hw(addr, kind, len, cap, None, false, None)?;
        let word = if access { "access" } else { "write" };
        Ok(format!("{word} {addr:#x} cap {cap}"))
    }
    pub fn map_alloc(&self, len: u64) -> Result<u64> {
        self.inner.borrow_mut().map_alloc(len)
    }
    pub fn map_prot(&self, addr: u64, spec: &str) -> Result<()> {
        self.inner.borrow_mut().map_prot(addr, spec)
    }
    pub fn start_thread(&self, start: u64) -> Result<i32> {
        self.inner.borrow_mut().start_thread(start)
    }
    pub fn set_mod_break(&self, on: bool) -> Result<()> {
        self.inner.borrow_mut().set_mod_break(on, None)
    }
    pub fn set_mod_break_only(&self, names: &[String]) -> Result<String> {
        if names.is_empty() {
            return Err(err("modbreak only <name>..."));
        }
        self.inner.borrow_mut().set_mod_break(true, Some(names.to_vec()))?;
        Ok(self.inner.borrow().mod_break_text())
    }
    pub fn mod_break_text(&self) -> String {
        self.inner.borrow().mod_break_text()
    }
    pub fn sysmod_text(&self) -> Result<String> {
        self.inner.borrow().sysmod_text()
    }
    pub fn set_sysmod(&self, name: &str, role: Option<bool>) -> Result<String> {
        self.inner.borrow_mut().set_sysmod(name, role)
    }
    pub fn set_follow_fork(&self, on: bool) -> Result<()> {
        self.inner.borrow_mut().tgt()?.set_follow_fork(on);
        Ok(())
    }
    pub fn set_entry_pause(&self, on: bool) {
        self.inner.borrow_mut().first_pause = if on { FirstPause::Entry } else { FirstPause::Loader };
    }
    pub fn set_first_pause(&self, mode: &str) -> Result<String> {
        let mode = FirstPause::parse(mode)?;
        self.inner.borrow_mut().first_pause = mode;
        Ok(format!("entrypause {}", mode.name()))
    }
    pub fn first_pause_name(&self) -> String {
        format!("entrypause {}", self.inner.borrow().first_pause.name())
    }
    pub fn set_keep_children(&self, on: bool) -> Result<()> {
        self.inner.borrow_mut().tgt()?.set_keep_children(on);
        Ok(())
    }
    pub fn child_list(&self) -> String {
        let kids = self.inner.borrow().target.as_ref().map(|t| t.children()).unwrap_or_default();
        if kids.is_empty() {
            return "no children".into();
        }
        kids.iter()
            .enumerate()
            .map(|(i, pid)| format!("child {} {pid}", i + 1))
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn select_child(&self, index: usize) -> Result<String> {
        let mut g = self.inner.borrow_mut();
        let child = g
            .target
            .as_ref()
            .and_then(|t| t.children().get(index).copied())
            .ok_or_else(|| err("no child"))?;
        g.tgt()?.select_child(child)?;
        g.capture()?;
        Ok(format!("child {child}"))
    }
    pub fn imports_text(&self) -> String {
        self.inner.borrow().imports_text(None)
    }
    pub fn imports_named(&self, module: &str) -> String {
        self.inner.borrow().imports_text(Some(module))
    }
    pub fn exports_text(&self) -> String {
        self.inner.borrow().exports_text(None)
    }
    pub fn exports_named(&self, module: &str) -> String {
        self.inner.borrow().exports_text(Some(module))
    }
    /// Launch the library host, map `path`, and stop after `dlopen` returns.
    pub fn load_library(&self, path: &Path) -> Result<String> {
        self.inner.borrow_mut().load_library(path)
    }
    /// Call `addr` with integer arguments and restore the registers when it returns.
    pub fn call_function(&self, addr: u64, args: &[u64]) -> Result<String> {
        self.inner.borrow_mut().call_function(addr, args)
    }
    pub fn dump_map(&self, addr: u64, path: &Path) -> Result<String> {
        self.inner.borrow().dump_map(addr, path)
    }
    pub fn only_thread(&self, tid: i32) -> Result<()> {
        self.inner.borrow_mut().only_thread(tid)
    }
    pub fn suspend_thread(&self, tid: i32) -> Result<String> {
        self.inner.borrow_mut().suspend_thread(tid)
    }
    pub fn resume_thread(&self, tid: i32) -> Result<String> {
        self.inner.borrow_mut().resume_thread(tid)
    }
    pub fn kill_thread(&self, tid: i32) -> Result<String> {
        self.inner.borrow_mut().kill_thread(tid)
    }
    pub fn set_thread_priority(&self, tid: i32, nice: i32) -> Result<String> {
        self.inner.borrow_mut().set_thread_priority(tid, nice)
    }
    pub fn thread_name(&self, tid: i32, name: Option<&str>) -> Result<String> {
        self.inner.borrow_mut().thread_name(tid, name)
    }
    pub fn set_sig_act(&self, sig: i32, act: &str) -> Result<()> {
        self.inner.borrow_mut().set_sig_act(sig, act)
    }
    pub fn set_trace_cond(&self, cond: Option<String>) {
        self.inner.borrow_mut().trace_cond = cond;
    }
    pub fn last_decompile(&self) -> String {
        self.inner.borrow().last_dec.clone()
    }
    pub fn last_graph(&self) -> String {
        self.inner.borrow().last_graph.clone()
    }
    pub fn listed_kind(&self) -> String {
        self.inner.borrow().listed_kind.clone()
    }
    pub fn listed_text(&self) -> String {
        self.inner.borrow().listed_text.clone()
    }
    pub fn listed_rows(&self) -> Vec<ResultRow> {
        self.inner.borrow().listed_rows.clone()
    }
    pub fn set_listed(&self, kind: &str, text: &str, rows: Vec<ResultRow>) {
        let mut inner = self.inner.borrow_mut();
        inner.listed_kind = kind.to_string();
        inner.listed_text = text.to_string();
        inner.listed_rows = rows;
    }
    pub fn search_hist(&self) -> Vec<SearchHist> {
        self.inner.borrow().search_hist.clone()
    }
    /// Keep this search. A ninth list drops the oldest, which is the back of the list.
    pub fn remember_search(&self, name: &str, kind: &str, text: &str, rows: Vec<ResultRow>) {
        let mut inner = self.inner.borrow_mut();
        inner.search_hist.insert(
            0,
            SearchHist {
                name: name.to_string(),
                kind: kind.to_string(),
                text: text.to_string(),
                rows,
            },
        );
        if inner.search_hist.len() > MAX_SEARCH_HIST {
            inner.search_hist.pop();
        }
    }
    /// Show kept search `n` (1 is the front) and move that list to the front.
    pub fn recall_search(&self, n: usize) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        if n == 0 || n > inner.search_hist.len() {
            return Err(err(format!("no search {n}")));
        }
        let item = inner.search_hist.remove(n - 1);
        inner.listed_kind = item.kind.clone();
        inner.listed_text = item.text.clone();
        inner.listed_rows = item.rows.clone();
        let text = item.text.clone();
        inner.search_hist.insert(0, item);
        Ok(text)
    }
    pub fn define_struct(&self, name: &str, spec: Vec<(String, u64, String)>) -> Result<()> {
        self.inner.borrow_mut().define_struct(name, spec)
    }
    pub fn set_show_bytes(&self, on: bool) {
        self.inner.borrow_mut().show_bytes = on;
    }
    pub fn show_bytes(&self) -> bool {
        self.inner.borrow().show_bytes
    }
    pub fn nop_fill(&self, addr: u64, len: usize) -> Result<usize> {
        if len == 0 || len > 256 {
            return Err(err("nop fill length is 1..=256"));
        }
        self.write_mem(addr, &vec![0x90; len], true)?;
        Ok(len)
    }
    pub fn byte_copy(&self, addr: u64, len: usize) -> Result<usize> {
        if len == 0 || len > 4096 {
            return Err(err("copy length is 1..=4096"));
        }
        let bytes = self.read_mem(addr, len)?;
        self.inner.borrow_mut().clip = bytes;
        Ok(len)
    }
    pub fn byte_paste(&self, addr: u64) -> Result<usize> {
        let bytes = self.inner.borrow().clip.clone();
        if bytes.is_empty() {
            return Err(err("clipboard is empty"));
        }
        self.write_mem(addr, &bytes, true)?;
        Ok(bytes.len())
    }
    pub fn byte_fill(&self, addr: u64, len: usize, byte: u8) -> Result<usize> {
        if len == 0 || len > 4096 {
            return Err(err("fill length is 1..=4096"));
        }
        self.write_mem(addr, &vec![byte; len], true)?;
        Ok(len)
    }
    pub fn show_struct(&self, name: &str, addr: u64) -> Result<String> {
        self.inner.borrow().show_struct(name, addr)
    }
    pub fn hit_decompile(&self, addr: u64) -> Result<String> {
        self.inner.borrow().hit_decompile(addr)
    }
    pub fn limits(&self, addr: u64) -> String {
        self.inner.borrow().limits(addr)
    }
    pub fn call_tree(&self, addr: u64) -> String {
        self.inner.borrow().call_tree(addr)
    }
    pub fn keep_ref(&self, addr: u64) {
        self.inner.borrow_mut().keep_ref(addr);
    }
    pub fn refs_text(&self) -> Result<String> {
        self.inner.borrow().refs_text()
    }
    pub fn signatures(&self, filter: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        Ok(inner.signatures(filter))
    }
    pub fn library_scan(&self, paths: &[String]) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        inner.library_scan(paths)
    }
    pub fn graph(&self, addr: u64) -> Result<String> {
        let text = self.inner.borrow().graph_text(addr)?;
        self.inner.borrow_mut().last_graph = text.clone();
        Ok(text)
    }
    /// Decompile the function containing `query` (a symbol or a hex address)
    /// with Ghidra. A new cross-reference throws the cached C away.
    /// This call waits. The window uses `decompile_request` and finishes later.
    pub fn decompile(&self, query: &str) -> Result<String> {
        let req = self.decompile_request(query)?;
        if let Some(text) = &req.cached {
            return Ok(text.clone());
        }
        let dec = crate::decomp::decompile_file(Path::new(&req.path), &req.ghidra_query, req.facts.as_deref())?;
        Ok(self.finish_decompile(&req, dec))
    }
    /// Everything the window needs before Ghidra runs. A cache hit is `cached`.
    pub fn decompile_request(&self, query: &str) -> Result<DecRequest> {
        let query = query.trim();
        if query.is_empty() {
            return Err(err("dec needs a symbol or address"));
        }
        let (path, key, epoch, cached) = {
            let inner = self.inner.borrow();
            let (path, key) = inner.decompile_target(query)?;
            let cached = inner.dec_cache.get(&key).and_then(|(cached_epoch, text)| {
                (*cached_epoch == inner.dec_epoch).then(|| text.clone())
            });
            (path, key, inner.dec_epoch, cached)
        };
        if let Some(text) = cached {
            self.inner.borrow_mut().last_dec = text.clone();
            return Ok(DecRequest {
                path: PathBuf::from(path),
                key,
                epoch,
                ghidra_query: query.to_string(),
                runtime: None,
                facts: None,
                cached: Some(text),
            });
        }
        let ghidra_query = self.inner.borrow().ghidra_query(query)?;
        let facts = {
            let inner = self.inner.borrow();
            let runtime = inner.symbol_addr(&ghidra_query);
            inner.write_facts(&path, runtime)
        };
        let runtime = {
            let inner = self.inner.borrow();
            inner.symbol_addr(&ghidra_query).or_else(|| parse_user_hex(query))
        };
        Ok(DecRequest {
            path: PathBuf::from(path),
            key,
            epoch,
            ghidra_query,
            runtime,
            facts,
            cached: None,
        })
    }
    pub fn finish_decompile(&self, req: &DecRequest, dec: crate::decomp::Decompiled) -> String {
        let shift = match (req.runtime, dec.entry) {
            (Some(run), Some(file)) => run.wrapping_sub(file),
            _ => 0,
        };
        let mut text = format!(
            "{} {}\n",
            dec.name,
            dec.entry.map(|a| format!("{:#x}", a.wrapping_add(shift))).unwrap_or_default()
        );
        for (addr, line) in &dec.lines {
            match addr {
                Some(file) => text.push_str(&format!("{:#x} {line}\n", file.wrapping_add(shift))),
                None => {
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
        let mut inner = self.inner.borrow_mut();
        inner.dec_cache.insert(req.key.clone(), (req.epoch, text.clone()));
        inner.last_dec = text.clone();
        text
    }
    pub fn set_last_decompile(&self, text: &str) {
        self.inner.borrow_mut().last_dec = text.to_string();
    }
    pub fn plugins(&self) -> Vec<String> {
        self.inner
            .borrow()
            .plugins
            .iter()
            .map(|p| format!("{}{}", p.name, if p.enabled { "" } else { " (disabled)" }))
            .collect()
    }
    pub fn capabilities(&self) -> Vec<(String, String)> {
        let mut caps: Vec<(String, String)> = CORE_CAPS
            .iter()
            .map(|(n, s)| ((*n).to_string(), (*s).to_string()))
            .collect();
        for p in &self.inner.borrow().plugins {
            for name in &p.provides {
                caps.push((name.clone(), format!("plugin:{}", p.name)));
            }
        }
        let ghidra = if crate::decomp::ghidra_root().is_some() {
            "external"
        } else {
            "missing"
        };
        caps.push(("decompiler.ghidra".into(), ghidra.into()));
        caps
    }
    pub fn strings(&self) -> Vec<(u64, String)> {
        self.inner
            .borrow()
            .strings
            .iter()
            .map(|item| (item.addr, item.text.clone()))
            .collect()
    }

    pub fn names(&self, filter: &str) -> Vec<NameInfo> {
        self.inner.borrow().names(filter)
    }
    pub fn symbol(&self, name: &str) -> Result<u64> {
        self.inner.borrow().resolve_name(name).ok_or_else(|| err(format!("unknown name {name}")))
    }
    pub fn eval(&self, expr: &str) -> Result<u64> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_stack_preds();
        inner.eval(expr)
    }
    /// `module+offset` when the address sits in a loaded module, otherwise absolute.
    pub fn loc(&self, addr: u64) -> String {
        self.inner.borrow().loc(addr)
    }
    pub fn eval_val(&self, expr: &str) -> Result<Val> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_stack_preds();
        inner.eval_val(expr)
    }
    pub fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.inner.borrow().read_vec(addr, len)
    }
    pub fn write_mem(&self, addr: u64, bytes: &[u8], record: bool) -> Result<()> {
        self.inner.borrow_mut().write_bytes(addr, bytes, record)
    }
    pub fn set_reg(&self, name: &str, value: u64) -> Result<()> {
        self.inner.borrow_mut().set_reg(name, value)
    }
    pub fn toggle_flag(&self, name: &str) -> Result<String> {
        self.inner.borrow_mut().toggle_flag(name)
    }
    pub fn select_thread(&self, tid: i32) -> Result<()> {
        let mut g = self.inner.borrow_mut();
        g.tgt()?.set_current(tid)?;
        g.capture()?;
        Ok(())
    }
    pub fn set_break_on_thread(&self, enabled: bool) -> Result<()> {
        self.inner.borrow_mut().tgt()?.set_break_on_thread(enabled);
        Ok(())
    }
    pub fn break_on_thread(&self) -> bool {
        self.inner.borrow().target.as_ref().is_some_and(|t| t.break_on_thread())
    }
    pub fn set_break_on_thread_exit(&self, enabled: bool) -> Result<()> {
        self.inner.borrow_mut().tgt()?.set_break_on_thread_exit(enabled);
        Ok(())
    }
    pub fn break_on_thread_exit(&self) -> bool {
        self.inner.borrow().target.as_ref().is_some_and(|t| t.break_on_thread_exit())
    }
    pub fn registers(&self) -> Result<Vec<RegRow>> {
        self.inner.borrow().reg_rows()
    }
    pub fn disasm(&self, addr: u64, count: usize) -> Result<Vec<InsnView>> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_preds_at(addr);
        inner.ensure_got_calls_at(addr);
        inner.last_listed = Some(addr);
        inner.disasm(addr, count)
    }
    /// Branch, call, or memory-operand target of the instruction at `addr`.
    pub fn follow_target(&self, addr: u64) -> Result<Option<u64>> {
        self.inner.borrow().follow_target(addr)
    }
    /// Start of the instruction that ends at `addr`, when one decode lands there.
    pub fn prev_insn(&self, addr: u64) -> Result<Option<u64>> {
        self.inner.borrow().prev_insn(addr)
    }
    pub fn source_line(&self, addr: u64) -> Option<String> {
        symbols::source_line(&self.inner.borrow().modules, addr)
    }
    pub fn file_diff_text(&self) -> Result<String> {
        let diffs = self.inner.borrow().file_diffs()?;
        if diffs.is_empty() {
            return Ok("no file differences".into());
        }
        Ok(diffs
            .iter()
            .map(|d| format!("{:#x}  off {:#x}  file {:02x}  live {:02x}", d.addr, d.file_off, d.file_byte, d.live_byte))
            .collect::<Vec<_>>()
            .join("\n"))
    }
    pub fn write_patch_file(&self, dest: &std::path::Path) -> Result<usize> {
        self.inner.borrow().write_patch_file(dest)
    }
    pub fn fpu_text(&self) -> String {
        let g = self.inner.borrow();
        let Some(regs) = g.regs.as_ref() else {
            return "no registers".into();
        };
        (0..8)
            .map(|i| {
                let bytes = regs.st[i]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                let mm = u64::from_le_bytes(regs.st[i][..8].try_into().unwrap());
                let mut wide_bytes = [0u8; 10];
                wide_bytes.copy_from_slice(&regs.st[i][..10]);
                let wide: String = wide_bytes.iter().map(|b| format!("{b:02x}")).collect();
                let float = crate::command::format_f80(wide_bytes);
                format!("st{i} {bytes}  80bit {wide}  {float}  mm{i} {mm:#x}")
            })
            .collect::<Vec<_>>()
            .join("\n")
            + &format!("\nfcw {:#x}\nfsw {:#x}\nftw {:#x}", regs.fcw, regs.fsw, regs.ftw)
    }
    pub fn explain(&self) -> Result<String> {
        self.inner.borrow().explain_text(None)
    }
    /// Same text as `explain`, for the instruction at `addr`.
    pub fn explain_at(&self, addr: u64) -> Result<String> {
        self.inner.borrow().explain_text(Some(addr))
    }
    pub fn locals(&self) -> Result<String> {
        self.inner.borrow().locals_text()
    }
    /// True when `var` in `func` has a DWARF location list rather than one expression.
    pub fn has_location_list(&self, func: &str, var: &str) -> Result<bool> {
        self.inner.borrow().has_location_list(func, var)
    }
    pub fn heap_text(&self) -> Result<String> {
        self.inner.borrow().heap_text()
    }
    pub fn source_pane(&self) -> Option<symbols::SourcePane> {
        self.inner.borrow().source_pane()
    }
    pub fn source_files_text(&self) -> Result<String> {
        self.inner.borrow().source_files_text()
    }
    pub fn source_follow_text(&self) -> Result<String> {
        self.inner.borrow_mut().source_follow_text()
    }
    pub fn source_open_text(&self, spec: &str) -> Result<String> {
        self.inner.borrow_mut().source_open_text(spec)
    }
    pub fn source_note(&self) -> String {
        let inner = self.inner.borrow();
        let Some(rip) = inner.regs.as_ref().map(|regs| regs.rip) else {
            return "no process".into();
        };
        if symbols::module_has_lines(&inner.modules, rip) {
            "no source for this address".into()
        } else {
            "this module has no source lines".into()
        }
    }
    pub fn stack(&self, count: usize) -> Result<Vec<StackWord>> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_stack_preds();
        inner.stack(count)
    }
    /// Decoded arguments of the procedure that contains the stop.
    /// Empty when that stop has no prediction guess and no prototype.
    pub fn stack_decode(&self) -> String {
        let mut inner = self.inner.borrow_mut();
        if inner.regs.is_none() {
            return String::new();
        }
        inner.ensure_stack_preds();
        inner.paused_arg_decode().unwrap_or_default()
    }
    pub fn callstack(&self) -> Result<Vec<Frame>> {
        let mut inner = self.inner.borrow_mut();
        if inner.regs.is_some() {
            inner.ensure_stack_preds();
        }
        inner.callstack()
    }
    pub fn basic_block(&self, addr: u64) -> Result<BlockView> {
        self.inner.borrow().basic_block(addr)
    }
    pub fn xrefs(&self, addr: u64) -> Vec<u64> {
        self.inner.borrow().xrefs_to(addr)
    }
    /// Remember the address whose references the next `nref` or `pref` walks.
    pub fn note_ref_target(&self, addr: u64) {
        self.inner.borrow_mut().last_ref_target = Some(addr);
    }
    /// Next reference site after `from`, or the previous one before it.
    /// With no recorded target, `from` is the referenced address.
    pub fn neighbor_ref(&self, from: u64, forward: bool) -> Result<(u64, String)> {
        self.inner.borrow_mut().neighbor_ref(from, forward)
    }
    pub fn set_label(&self, addr: u64, name: &str) {
        self.inner.borrow_mut().set_label(addr, name);
    }
    pub fn toggle_bookmark(&self, addr: u64) -> Result<bool> {
        self.inner.borrow_mut().toggle_bookmark(addr)
    }
    pub fn remove_bookmark(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().remove_bookmark(addr)
    }
    pub fn bookmark_text(&self) -> String {
        self.inner.borrow().bookmark_text()
    }
    pub fn set_comment(&self, addr: u64, text: &str) {
        self.inner.borrow_mut().comments.insert(addr, text.to_string());
    }
    /// List, show, record, or remove a user prototype. The text is the rest of the command line.
    pub fn prototype_command(&self, rest: &str) -> Result<String> {
        self.inner.borrow_mut().prototype_command(rest)
    }
    pub fn comments_text(&self, filter: &str) -> String {
        self.inner.borrow().comments_text(filter)
    }
    pub fn comment_rows(&self) -> Vec<CommentRow> {
        self.inner.borrow().comment_rows("")
    }
    /// Rescan executable mappings and list the jump tables. `filter` keeps a row whose name or address contains that text.
    pub fn switches_text(&self, filter: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        inner.switches = inner.scan_switches();
        Ok(inner.switches_text(filter))
    }
    pub fn switch_rows(&self) -> Vec<SwitchRow> {
        self.inner.borrow().switch_rows("")
    }
    /// Rescan executable mappings and list cascaded comparisons. `filter` keeps a row whose name, value, or address contains that text.
    pub fn cascades_text(&self, filter: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        inner.cascades = inner.scan_cascades();
        Ok(inner.cascades_text(filter))
    }
    pub fn cascade_rows(&self) -> Vec<CascadeRow> {
        self.inner.borrow().cascade_rows("")
    }
    /// Rescan executable mappings and list loops. `filter` keeps a row whose name, end, depth, or variable contains that text.
    pub fn loops_text(&self, filter: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        inner.loops = inner.scan_loops();
        Ok(inner.loops_text(filter))
    }
    pub fn loop_rows(&self) -> Vec<LoopRow> {
        self.inner.borrow().loop_rows("")
    }
    /// Rescan executable mappings and store general-register predictions.
    pub fn predict_text(&self) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        let (preds, arities, formats) = inner.scan_preds();
        inner.preds = preds;
        inner.arities = arities;
        inner.formats = formats;
        inner.preds_ready = true;
        inner.pred_maps = inner.maps.iter().filter(|r| r.executable && r.readable).map(|r| r.start).collect();
        inner.got_calls = inner.scan_got_calls();
        inner.got_maps = inner
            .maps
            .iter()
            .filter(|r| r.executable && r.readable)
            .map(|r| r.start)
            .collect();
        Ok(inner.predict_text())
    }
    pub fn set_soft_bp(&self, addr: u64) -> Result<()> {
        self.inner
            .borrow_mut()
            .with_run_hold(|inner| inner.add_soft(addr, None, false, None, false, false))
    }
    pub fn remove_bp_at(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().with_run_hold(|inner| inner.remove_at(addr))
    }
    pub fn set_soft_bp_full(
        &self,
        addr: u64,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
        once: bool,
    ) -> Result<()> {
        self.inner.borrow_mut().with_run_hold(|inner| {
            inner.place_soft(addr, condition, log_only, log_text, once)
        })
    }
    /// Mark every user breakpoint at `addr` to log decoded arguments and/or the return value.
    pub fn set_call_log(&self, addr: u64, log_args: bool, log_ret: bool) -> Result<()> {
        self.inner.borrow_mut().with_run_hold(|inner| {
            let mut found = false;
            for bp in &mut inner.bps {
                if bp.addr == addr && !bp.temporary {
                    bp.log_args = log_args;
                    bp.log_ret = log_ret;
                    found = true;
                }
            }
            if found {
                Ok(())
            } else {
                Err(err(format!("no breakpoint at {addr:#x}")))
            }
        })
    }
    pub fn set_hw_bp(&self, addr: u64, kind: &str, len: u64) -> Result<()> {
        self.set_hw_bp_full(addr, kind, len, None, false, None)
    }
    /// Hardware breakpoint with the same condition and log action as `bp`.
    pub fn set_hw_bp_full(
        &self,
        addr: u64,
        kind: &str,
        len: u64,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
    ) -> Result<()> {
        let kind = match kind {
            "x" | "exec" => Kind::HwExec,
            "w" | "write" => Kind::HwWrite,
            "rw" | "access" => Kind::HwAccess,
            other => return Err(err(format!("unknown hardware breakpoint kind {other}"))),
        };
        let len = if matches!(kind, Kind::HwExec) { 1 } else { len.max(1) };
        self.inner.borrow_mut().with_run_hold(|inner| {
            inner.add_hw(addr, kind, len, 0, condition, log_only, log_text)
        })
    }
    /// Hardware watch when the length is 1, 2, 4, or 8 and aligned. Otherwise a page guard
    /// that stops only when the access overlaps `[addr, addr+len)`.
    pub fn set_memory_bp(&self, addr: u64, access: &str, len: u64) -> Result<String> {
        self.set_memory_bp_full(addr, access, len, None, false, None)
    }
    /// Memory breakpoint with the same condition and log action as `bp`.
    pub fn set_memory_bp_full(
        &self,
        addr: u64,
        access: &str,
        len: u64,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
    ) -> Result<String> {
        if len == 0 || len > MAX_MEM_RANGE {
            return Err(err("memory breakpoint length is 1..=1048576"));
        }
        if matches!(access, "x" | "exec") {
            if len == 1 {
                self.set_hw_bp_full(addr, "x", 1, condition, log_only, log_text)?;
                return Ok(format!("hw exec at {addr:#x}"));
            }
            self.inner.borrow_mut().with_run_hold(|inner| {
                inner.add_page(addr, len, Kind::PageExec, condition, log_only, log_text)
            })?;
            return Ok(format!("page exec {len} at {addr:#x}"));
        }
        let write = matches!(access, "w" | "write");
        if !write && !matches!(access, "rw" | "access") {
            return Err(err("memory breakpoint access is w, rw, or x"));
        }
        let aligned = matches!(len, 1 | 2 | 4 | 8) && addr % len == 0;
        if aligned {
            let kind = if write { "w" } else { "rw" };
            self.set_hw_bp_full(addr, kind, len, condition, log_only, log_text)?;
            return Ok(format!("hw {kind} {len} at {addr:#x}"));
        }
        let kind = if write { Kind::PageWrite } else { Kind::PageAccess };
        self.inner.borrow_mut().with_run_hold(|inner| {
            inner.add_page(addr, len, kind, condition, log_only, log_text)
        })?;
        Ok(format!(
            "page {} {len} at {addr:#x}",
            if write { "write" } else { "access" }
        ))
    }
    pub fn set_bp_enabled(&self, addr: u64, enabled: bool) -> Result<()> {
        self.inner
            .borrow_mut()
            .with_run_hold(|inner| inner.set_enabled(addr, enabled))
    }
    pub fn set_all_bp_enabled(&self, enabled: bool) -> Result<usize> {
        self.inner
            .borrow_mut()
            .with_run_hold(|inner| inner.set_all_enabled(enabled))
    }
    pub fn clear_breakpoints(&self) -> Result<usize> {
        self.inner
            .borrow_mut()
            .with_run_hold(|inner| inner.clear_user_bps())
    }
    pub fn blocking(&self) -> bool {
        self.inner.borrow().blocking
    }
    pub fn add_watch(&self, expr: &str) -> Result<()> {
        let expr = expr.trim();
        if expr.is_empty() {
            return Err(err("watch needs an expression"));
        }
        self.inner.borrow_mut().watches.push(expr.to_string());
        Ok(())
    }
    pub fn remove_watch(&self, expr: &str) -> Result<()> {
        let mut g = self.inner.borrow_mut();
        let before = g.watches.len();
        g.watches.retain(|w| w != expr);
        if g.watches.len() == before {
            return Err(err("no such watch"));
        }
        Ok(())
    }
    pub fn freeze_at(&self, addr: u64, len: usize) -> Result<()> {
        if len == 0 || len > 64 {
            return Err(err("freeze length must be 1..=64"));
        }
        let bytes = self.read_mem(addr, len)?;
        self.inner.borrow_mut().freezes_set(addr, bytes);
        Ok(())
    }
    pub fn unfreeze_at(&self, addr: u64) {
        self.inner.borrow_mut().freezes.retain(|f| f.0 != addr);
    }
    pub fn freeze_list(&self) -> Vec<(u64, Vec<u8>)> {
        self.inner.borrow().freezes.clone()
    }
    pub fn elf_dump(&self) -> Result<String> {
        self.inner.borrow().elf_text(None)
    }
    pub fn elf_named(&self, module: &str) -> Result<String> {
        self.inner.borrow().elf_text(Some(module))
    }
    pub fn mark_proc(&self, addr: u64) -> String {
        self.inner.borrow_mut().funcs.insert(addr);
        format!("marked {addr:#x}")
    }
    pub fn unmark_proc(&self, addr: u64) -> Result<String> {
        if self.inner.borrow_mut().funcs.remove(&addr) {
            Ok(format!("cleared {addr:#x}"))
        } else {
            Err(err(format!("no marked procedure at {addr:#x}")))
        }
    }
    pub fn procedures(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self.inner.borrow().funcs.iter().copied().collect();
        addrs.sort_unstable();
        addrs
    }
    /// Next procedure start after `addr`, or the previous one before it.
    pub fn neighbor_proc(&self, addr: u64, forward: bool) -> Result<(u64, String)> {
        self.inner.borrow().neighbor_proc(addr, forward)
    }
    pub fn reanalyze(&self, addr: u64, len: u64) -> Result<String> {
        self.inner.borrow_mut().reanalyze(addr, len)
    }
    pub fn assemble_at(&self, addr: u64, text: &str) -> Result<usize> {
        let mut ip = addr;
        let mut total = 0usize;
        for part in text.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let bytes = assemble_line(part, ip)?;
            self.write_mem(ip, &bytes, true)?;
            ip = ip.saturating_add(bytes.len() as u64);
            total += bytes.len();
        }
        if total == 0 {
            return Err(err("asm needs an instruction"));
        }
        Ok(total)
    }
    pub fn restore_patches(&self) -> Result<usize> {
        self.inner.borrow_mut().restore_patches()
    }
    pub fn restore_patch(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().restore_patch(addr)
    }
    pub fn signal_policy(&self, swallow: bool) -> Result<String> {
        self.inner.borrow_mut().signal_policy(swallow)
    }
    pub fn search_bytes(&self, needle: &[u8], limit: usize) -> Result<Vec<u64>> {
        self.inner.borrow().search_mem(needle, limit.min(64))
    }
    /// Search readable mappings, including executable ones. A new search starts at the first mapping.
    /// `resume` continues after the last hit of the previous `find`.
    pub fn find_pattern(&self, pattern: Pattern, limit: usize, resume: bool) -> Result<Vec<u64>> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        inner.find_pattern(pattern, limit.min(64), resume)
    }
    pub fn find_again(&self, limit: usize) -> Result<Vec<u64>> {
        let mut inner = self.inner.borrow_mut();
        inner.refresh()?;
        let pattern = inner
            .last_find
            .as_ref()
            .map(|prev| prev.pattern.clone())
            .ok_or_else(|| err("no previous find"))?;
        inner.find_pattern(pattern, limit.min(64), true)
    }
    pub fn find_asm(&self, query: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_got_calls();
        inner.find_asm(query)
    }
    pub fn find_seq(&self, query: &str) -> Result<String> {
        self.inner.borrow_mut().refresh()?;
        self.inner.borrow().find_seq(query)
    }
    pub fn find_const(&self, query: &str) -> Result<String> {
        self.inner.borrow().find_const(query)
    }
    pub fn find_inter(&self, query: &str) -> Result<String> {
        let mut inner = self.inner.borrow_mut();
        inner.ensure_got_calls();
        inner.find_inter(query)
    }
    pub fn apply_freezes(&self) -> Result<()> {
        self.inner.borrow_mut().apply_freezes()
    }
    pub fn analyze(&self) -> Result<String> {
        self.inner.borrow_mut().analyze()
    }
    pub fn scan_first(&self, ty: ValueType, mode: ScanMode, sample: Option<Vec<u8>>, hi: Option<Vec<u8>>, pattern: Option<Pattern>) -> Result<usize> {
        self.inner.borrow_mut().scan_first(ty, mode, sample, hi, pattern)
    }
    pub fn scan_next(&self, mode: ScanMode, sample: Option<Vec<u8>>, hi: Option<Vec<u8>>) -> Result<usize> {
        self.inner.borrow_mut().scan_next(mode, sample, hi)
    }
    pub fn scan_type(&self) -> Option<ValueType> {
        self.inner.borrow().scan_ty
    }
    pub fn pointer_scan(&self, addr: u64, depth: u8) -> Result<Vec<(u64, u64)>> {
        self.inner.borrow().pointer_scan(addr, depth)
    }
    pub fn pointer_chains(&self, addr: u64, depth: u8) -> Result<Vec<Vec<u64>>> {
        self.inner.borrow().pointer_chains(addr, depth)
    }
    pub fn speed(&self) -> f64 {
        self.inner.borrow().speed_factor
    }
    pub fn set_speed(&self, factor: f64) -> Result<String> {
        self.inner.borrow_mut().set_speed(factor)
    }
    pub fn table_add(&self, name: &str, addr: u64, ty: &str, value: u64) -> Result<String> {
        self.inner.borrow_mut().table_add(name, addr, ty, value)
    }
    pub fn table_save(&self, path: &Path) -> Result<()> {
        self.inner.borrow().table_save(path)
    }
    pub fn table_load(&self, path: &Path) -> Result<usize> {
        self.inner.borrow_mut().table_load(path)
    }
    pub fn table_apply(&self, name: &str) -> Result<u64> {
        self.inner.borrow_mut().table_apply(name)
    }
    pub fn save_session(&self, path: &Path) -> Result<()> {
        self.inner.borrow().save_session(path)
    }
    pub fn load_session(&self, path: &Path) -> Result<()> {
        self.inner.borrow_mut().load_session(path)
    }
    /// Automatic sessions are on unless `OLIVERDBG_SESSIONS=off`. Tests turn them off so fixtures do not share state.
    pub fn set_auto_session(&self, on: bool) {
        self.inner.borrow_mut().auto_session = on;
    }
    /// Use this directory for automatic sessions and turn them on.
    pub fn set_session_dir(&self, dir: &Path) {
        let mut inner = self.inner.borrow_mut();
        inner.session_dir = dir.to_path_buf();
        inner.auto_session = true;
    }
    pub fn load_plugin(&self, path: &Path) -> Result<String> {
        let opened = plugin::open(path)?;
        let name = opened.plugin.name.clone();
        let init = opened.init;
        self.inner.borrow_mut().plugins.push(opened.plugin);
        if let Some(init) = init {
            let host = host_for(self);
            let rc = std::panic::catch_unwind(AssertUnwindSafe(|| init(&host)));
            if rc.is_err() || rc.ok() == Some(-1) {
                self.inner.borrow_mut().plugins.pop();
                return Err(err("plugin init failed"));
            }
        }
        self.log_line(format!("plugin {name} loaded"));
        Ok(name)
    }
    pub fn command(&self, line: &str) -> Result<String> {
        crate::command::execute(self, line)
    }
    pub fn plugin_command(&self, line: &str) -> Option<String> {
        let cbs: Vec<_> = self
            .inner
            .borrow()
            .plugins
            .iter()
            .filter(|p| p.enabled)
            .filter_map(|p| p.command)
            .collect();
        if cbs.is_empty() {
            return None;
        }
        let host = host_for(self);
        let Ok(c_line) = std::ffi::CString::new(line) else {
            return None;
        };
        for cb in cbs {
            let mut buf = vec![0u8; 1024];
            let rc = std::panic::catch_unwind(AssertUnwindSafe(|| {
                cb(&host, c_line.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len())
            }));
            if let Ok(1) = rc {
                // SAFETY: `buf` is 1024 zeroed bytes. The plugin writes a
                // NUL-terminated reply into it, or leaves the first byte zero.
                return unsafe { plugin::read_cstr(buf.as_ptr() as *const c_char) }
                    .or(Some(String::new()));
            }
        }
        None
    }

    fn emit(&self, event: i32, addr: u64) {
        let cbs: Vec<_> = self
            .inner
            .borrow()
            .plugins
            .iter()
            .filter(|p| p.enabled)
            .filter_map(|p| p.on_event)
            .collect();
        if cbs.is_empty() {
            return;
        }
        let host = host_for(self);
        for cb in cbs {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| cb(&host, event, addr)));
        }
    }
    fn log_line(&self, text: String) {
        self.inner.borrow_mut().log_line(text);
    }
}

impl Default for Debugger {
    fn default() -> Self {
        Self::new()
    }
}

fn host_for(dbg: &Debugger) -> GbdHost {
    GbdHost {
        abi: plugin::ABI,
        ctx: dbg as *const Debugger as *mut c_void,
        log: host_log,
        read_mem: host_read,
        write_mem: host_write,
        get_reg: host_get_reg,
        set_reg: host_set_reg,
        set_soft_bp: host_bp,
        remove_bp: host_bc,
        eval: host_eval,
        set_comment: host_comment,
        set_label: host_label,
    }
}

fn debugger_from<'a>(ctx: *mut c_void) -> Option<&'a Debugger> {
    if ctx.is_null() {
        return None;
    }
    // SAFETY: ctx is the Debugger pointer written into GbdHost for this call.
    // The Debugger outlives the callback. Plugins are not given a way to free it.
    Some(unsafe { &*(ctx as *const Debugger) })
}

extern "C" fn host_log(ctx: *mut c_void, msg: *const c_char) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(text) = (unsafe { plugin::read_cstr(msg) }) else { return -1 };
    dbg.log_line(text);
    0
}
extern "C" fn host_read(ctx: *mut c_void, addr: u64, buf: *mut u8, len: usize) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    if buf.is_null() || len > crate::error::MAX_READ {
        return -1;
    }
    let Ok(bytes) = dbg.read_mem(addr, len) else { return -1 };
    // SAFETY: buf is a plugin buffer of `len` bytes. We copy at most `len`.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len().min(len)) };
    0
}
extern "C" fn host_write(ctx: *mut c_void, addr: u64, buf: *const u8, len: usize) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    if buf.is_null() || len > crate::error::MAX_READ {
        return -1;
    }
    // SAFETY: buf is a plugin buffer of `len` readable bytes for this call.
    let bytes = unsafe { std::slice::from_raw_parts(buf, len) };
    if dbg.write_mem(addr, bytes, true).is_err() { -1 } else { 0 }
}
extern "C" fn host_get_reg(ctx: *mut c_void, name: *const c_char, out: *mut u64) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(name) = (unsafe { plugin::read_cstr(name) }) else { return -1 };
    let Ok(v) = dbg.eval(&name) else { return -1 };
    if out.is_null() { return -1; }
    unsafe { *out = v };
    0
}
extern "C" fn host_set_reg(ctx: *mut c_void, name: *const c_char, value: u64) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(name) = (unsafe { plugin::read_cstr(name) }) else { return -1 };
    if dbg.set_reg(&name, value).is_err() { -1 } else { 0 }
}
extern "C" fn host_bp(ctx: *mut c_void, addr: u64) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    if dbg.set_soft_bp(addr).is_err() { -1 } else { 0 }
}
extern "C" fn host_bc(ctx: *mut c_void, addr: u64) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    if dbg.remove_bp_at(addr).is_err() { -1 } else { 0 }
}
extern "C" fn host_eval(ctx: *mut c_void, expr: *const c_char, out: *mut u64) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(expr) = (unsafe { plugin::read_cstr(expr) }) else { return -1 };
    let Ok(v) = dbg.eval(&expr) else { return -1 };
    if out.is_null() { return -1; }
    unsafe { *out = v };
    0
}
extern "C" fn host_comment(ctx: *mut c_void, addr: u64, text: *const c_char) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(text) = (unsafe { plugin::read_cstr(text) }) else { return -1 };
    dbg.set_comment(addr, &text);
    0
}
extern "C" fn host_label(ctx: *mut c_void, addr: u64, name: *const c_char) -> i32 {
    let Some(dbg) = debugger_from(ctx) else { return -1 };
    let Some(name) = (unsafe { plugin::read_cstr(name) }) else { return -1 };
    dbg.set_label(addr, &name);
    0
}

impl Inner {
    fn new() -> Self {
        Self {
            target: None,
            blocking: false,
            running: false,
            pause_requested: false,
            edit_hold: false,
            #[cfg(test)]
            fail_wait: false,
            last: None,
            regs: None,
            prev_regs: None,
            bps: Vec::new(),
            ret_catches: Vec::new(),
            until: None,
            rearm_after_step: None,
            page_exec_hold: None,
            pending_raw: None,
            pending_signal: None,
            need_rf: false,
            maps: Vec::new(),
            modules: Vec::new(),
            labels: HashMap::new(),
            label_names: HashMap::new(),
            comments: HashMap::new(),
            prototypes: HashMap::new(),
            switches: Vec::new(),
            cascades: Vec::new(),
            loops: Vec::new(),
            preds: HashMap::new(),
            arities: HashMap::new(),
            formats: HashMap::new(),
            preds_ready: false,
            pred_maps: HashSet::new(),
            got_calls: HashMap::new(),
            got_maps: HashSet::new(),
            last_listed: None,
            watches: Vec::new(),
            hits: Vec::new(),
            scan_ty: None,
            freezes: Vec::new(),
            patches: Vec::new(),
            trace: VecDeque::new(),
            trace_saved: VecDeque::new(),
            trace_left: 0,
            trace_over: false,
            animate_left: 0,
            animate_over: false,
            trace_cond: None,
            trace_text: None,
            trace_range: None,
            trace_regs: None,
            trace_browse: None,
            source_left: 0,
            source_from: String::new(),
            source_over: false,
            source_focus: None,
            till_user: false,
            till_user_left: 0,
            module_roles: HashMap::new(),
            log: VecDeque::new(),
            plugins: Vec::new(),
            xrefs: HashMap::new(),
            data_xrefs: HashMap::new(),
            dec_epoch: 0,
            dec_cache: HashMap::new(),
            last_dec: String::new(),
            last_graph: String::new(),
            strings: Vec::new(),
            funcs: HashSet::new(),
            proven: HashMap::new(),
            exec_hits: HashMap::new(),
            exec_time: HashMap::new(),
            exec_tick: None,
            timing_from: None,
            prev_exec: None,
            guards: Vec::new(),
            pending_bps: Vec::new(),
            dead: false,
            launched: None,
            bookmarks: HashSet::new(),
            sig_act: HashMap::new(),
            mod_break: false,
            mod_only: Vec::new(),
            known_mods: HashSet::new(),
            pending_module: None,
            pending_unload: None,
            loader_brk: None,
            init_brks: HashSet::new(),
            init_wait: Vec::new(),
            structs: HashMap::new(),
            clip: Vec::new(),
            show_bytes: true,
            recursive: HashSet::new(),
            kept_refs: Vec::new(),
            first_pause: FirstPause::Loader,
            launch_cwd: None,
            note: String::new(),
            speed_factor: 1.0,
            speed_site: None,
            speed_wait: None,
            speed_real: None,
            speed_shown: None,
            table: Vec::new(),
            auto_session: crate::session::sessions_dir().is_some(),
            session_dir: crate::session::sessions_dir().unwrap_or_else(|| PathBuf::from(".")),
            session_key: None,
            call_scratch: None,
            last_find: None,
            last_ref_target: None,
            listed_kind: String::new(),
            listed_text: String::new(),
            listed_rows: Vec::new(),
            search_hist: Vec::new(),
        }
    }

    fn log_line(&mut self, text: String) {
        if self.log.len() >= MAX_LOG {
            self.log.pop_front();
        }
        self.log.push_back(text);
    }

    fn tgt(&mut self) -> Result<&mut Target> {
        if self.dead {
            return Err(err("process has exited"));
        }
        self.target.as_mut().ok_or_else(|| err("no process"))
    }

    fn launch(&mut self, path: &Path, args: &[String]) -> Result<StopInfo> {
        self.launch_program(path, args, true)
    }

    fn launch_cwd_text(&self) -> String {
        match &self.launch_cwd {
            Some(dir) => format!("cwd {}", dir.display()),
            None => "cwd inherit".into(),
        }
    }

    fn launch_program(&mut self, path: &Path, args: &[String], restore: bool) -> Result<StopInfo> {
        if restore {
            self.begin_auto_session();
        }
        let cwd = self.launch_cwd.clone();
        let target = Target::launch(path, args, cwd.as_deref())?;
        self.launched = Some((path.to_path_buf(), args.to_vec(), cwd));
        self.target = Some(target);
        self.dead = false;
        self.running = false;
        let stop = self.after_attach(StopReason::Entry)?;
        self.remember_session_key();
        if restore {
            self.restore_auto_session();
        }
        self.apply_first_pause(stop)
    }

    fn apply_first_pause(&mut self, stop: StopInfo) -> Result<StopInfo> {
        match self.first_pause {
            FirstPause::Loader => Ok(stop),
            FirstPause::Entry => {
                let entry = self.program_elf_entry()?;
                self.stop_at_address(stop, entry)
            }
            FirstPause::Main => {
                let main = self.program_main()?;
                self.stop_at_address(stop, main)
            }
            FirstPause::Run => self.run_after_launch(stop),
        }
    }

    fn stop_at_address(&mut self, stop: StopInfo, addr: u64) -> Result<StopInfo> {
        if stop.rip == addr {
            return Ok(stop);
        }
        self.add_soft(addr, None, false, None, false, true)?;
        self.start_run()?;
        self.running = true;
        self.wait_loop()
    }

    fn run_after_launch(&mut self, stop: StopInfo) -> Result<StopInfo> {
        self.start_run()?;
        self.running = true;
        if self.blocking {
            self.wait_loop()
        } else {
            Ok(stop)
        }
    }

    fn program_elf_entry(&self) -> Result<u64> {
        let module = self.program_module().ok_or_else(|| err("no program module"))?;
        let path = self.program_elf_path()?;
        let bias = module.bias;
        let facts = symbols::module_facts(&path.to_string_lossy()).ok_or_else(|| err("no executable entry"))?;
        Ok(facts.entry.wrapping_add(bias))
    }

    /// `main` in the launched executable. Another module's `main` is ignored.
    fn program_main(&self) -> Result<u64> {
        let module = self.program_module().ok_or_else(|| err("no program module"))?;
        module
            .symbols
            .iter()
            .find(|sym| sym.name == "main" || sym.name.starts_with("main@"))
            .map(|sym| sym.addr)
            .ok_or_else(|| err("no main symbol"))
    }

    fn restart(&mut self) -> Result<StopInfo> {
        let (path, args, cwd) = self
            .launched
            .clone()
            .ok_or_else(|| err("no program to restart"))?;
        if self.running {
            // Debug-register and page restores need stopped threads. The kill follows either way.
            let _ = self.stop_for_edit();
            self.running = false;
            self.pause_requested = false;
            self.pending_raw = None;
        }
        self.launch_cwd = cwd;
        let session = self.user_session();
        let kept_patches: Vec<(String, Vec<u8>)> = self
            .patches
            .iter()
            .map(|patch| (self.loc(patch.addr), patch.current.clone()))
            .collect();
        if self.target.is_some() {
            self.kill()?;
        }
        self.reset_run();
        self.pending_bps = session.breakpoints;
        self.watches = session.watches;
        // Restart already holds the session in memory, including patches the session file does not store.
        let stop = self.launch_program(&path, &args, false)?;
        for (loc, name) in session.labels {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.set_label(addr, &name);
            }
        }
        for (loc, text) in session.comments {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.comments.insert(addr, text);
            }
        }
        self.apply_prototypes(&session.prototypes);
        self.apply_bookmarks(&session.bookmarks);
        self.note = session.note;
        for (loc, bytes) in &kept_patches {
            if let Some(addr) = symbols::resolve_loc(&self.modules, loc) {
                let _ = self.write_bytes(addr, bytes, true);
            }
        }
        self.log_line(format!("restarted {}", path.display()));
        Ok(stop)
    }

    fn reset_run(&mut self) {
        self.running = false;
        self.pause_requested = false;
        self.edit_hold = false;
        self.last = None;
        self.regs = None;
        self.prev_regs = None;
        self.bps.clear();
        self.ret_catches.clear();
        self.until = None;
        self.rearm_after_step = None;
        self.page_exec_hold = None;
        self.pending_raw = None;
        self.pending_signal = None;
        self.need_rf = false;
        self.maps.clear();
        self.modules.clear();
        self.labels.clear();
        self.label_names.clear();
        self.comments.clear();
        self.prototypes.clear();
        self.switches.clear();
        self.cascades.clear();
        self.loops.clear();
        self.preds.clear();
        self.arities.clear();
        self.formats.clear();
        self.preds_ready = false;
        self.pred_maps.clear();
        self.got_calls.clear();
        self.got_maps.clear();
        self.hits.clear();
        self.scan_ty = None;
        self.freezes.clear();
        self.patches.clear();
        self.trace.clear();
        self.trace_saved.clear();
        self.trace_left = 0;
        self.trace_over = false;
        self.animate_left = 0;
        self.animate_over = false;
        self.clear_trace_filter();
        self.trace_regs = None;
        self.trace_browse = None;
        self.source_left = 0;
        self.source_from.clear();
        self.source_over = false;
        self.till_user = false;
        self.till_user_left = 0;
        self.xrefs.clear();
        self.data_xrefs.clear();
        self.last_ref_target = None;
        self.dec_epoch = self.dec_epoch.saturating_add(1);
        self.dec_cache.clear();
        self.last_dec.clear();
        self.last_graph.clear();
        self.strings.clear();
        self.funcs.clear();
        self.proven.clear();
        self.exec_hits.clear();
        self.exec_time.clear();
        self.exec_tick = None;
        self.timing_from = None;
        self.prev_exec = None;
        self.guards.clear();
        self.pending_bps.clear();
        self.bookmarks.clear();
        self.speed_factor = 1.0;
        self.loader_brk = None;
        self.init_brks.clear();
        self.init_wait.clear();
        self.known_mods.clear();
        self.pending_module = None;
        self.pending_unload = None;
        self.speed_site = None;
        self.speed_wait = None;
        self.speed_real = None;
        self.speed_shown = None;
        self.call_scratch = None;
        self.last_find = None;
        self.last_ref_target = None;
        self.listed_kind.clear();
        self.listed_text.clear();
        self.listed_rows.clear();
        self.search_hist.clear();
        self.dead = false;
    }

    fn attach(&mut self, pid: i32) -> Result<StopInfo> {
        self.begin_auto_session();
        self.target = Some(Target::attach(pid)?);
        self.dead = false;
        self.running = false;
        let stop = self.after_attach(StopReason::Entry)?;
        self.remember_session_key();
        self.restore_auto_session();
        Ok(stop)
    }

    fn open_core(&mut self, path: &Path) -> Result<StopInfo> {
        if self.target.is_some() && !self.dead {
            return Err(err("kill or detach before opening a core"));
        }
        if self.dead {
            self.target = None;
            self.reset_run();
        }
        let target = Target::open_core(path)?;
        let signal = target.core_signal().unwrap_or(0);
        if let Some(program) = target.core_program() {
            self.launched = Some((program, Vec::new(), None));
        } else {
            self.launched = None;
        }
        self.target = Some(target);
        self.dead = false;
        self.running = false;
        let reason = if signal > 0 {
            StopReason::Signal {
                signo: signal,
                name: sig_name(signal).to_string(),
            }
        } else {
            StopReason::Entry
        };
        let stop = self.after_attach(reason)?;
        self.remember_session_key();
        Ok(stop)
    }

    fn after_attach(&mut self, reason: StopReason) -> Result<StopInfo> {
        self.capture()?;
        self.refresh()?;
        if self.mod_break {
            // A restart clears the snapshot. Modules already mapped are not new.
            if self.known_mods.is_empty() {
                self.known_mods = self.modules.iter().map(|module| module.name.clone()).collect();
            }
            let _ = self.arm_loader_hook();
        }
        let rip = self.regs.as_ref().map(|r| r.rip).unwrap_or(0);
        let info = self.make_stop(reason, rip);
        self.last = Some(info.clone());
        self.log_line(format!("stopped at {} ({})", self.place(rip), reason_text(&info.reason)));
        Ok(info)
    }

    /// The image was replaced. Old breakpoint addresses are not in the new
    /// maps, so save them as module offsets from the maps of the last stop,
    /// drop the armed bytes without writing them back, then apply what the
    /// new image still contains.
    fn rebase_after_exec(&mut self) -> Result<()> {
        let session = self.user_session();
        self.bps.clear();
        self.ret_catches.clear();
        self.until = None;
        self.rearm_after_step = None;
        self.page_exec_hold = None;
        self.loader_brk = None;
        self.init_brks.clear();
        self.init_wait.clear();
        self.guards.clear();
        self.patches.clear();
        self.freezes.clear();
        self.pending_module = None;
        self.pending_unload = None;
        self.known_mods.clear();
        self.labels.clear();
        self.label_names.clear();
        self.comments.clear();
        self.prototypes.clear();
        self.switches.clear();
        self.cascades.clear();
        self.loops.clear();
        self.preds.clear();
        self.arities.clear();
        self.formats.clear();
        self.preds_ready = false;
        self.pred_maps.clear();
        self.got_calls.clear();
        self.got_maps.clear();
        self.bookmarks.clear();
        self.last_ref_target = None;
        self.pending_bps = session.breakpoints;
        self.maps.clear();
        self.modules.clear();
        self.capture()?;
        self.refresh()?;
        for (loc, name) in session.labels {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.set_label(addr, &name);
            }
        }
        for (loc, text) in session.comments {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.comments.insert(addr, text);
            }
        }
        self.apply_prototypes(&session.prototypes);
        self.apply_bookmarks(&session.bookmarks);
        self.sync_hw()?;
        self.sync_pages()?;
        if self.mod_break {
            self.known_mods = self.modules.iter().map(|module| module.name.clone()).collect();
            let _ = self.arm_loader_hook();
        }
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        let maps = self.tgt()?.maps()?;
        if maps == self.maps {
            return Ok(());
        }
        self.maps = maps;
        self.preds.clear();
        self.arities.clear();
        self.formats.clear();
        self.preds_ready = false;
        self.pred_maps.clear();
        self.got_calls.clear();
        self.got_maps.clear();
        self.modules = symbols::modules_from_maps(&self.maps);
        if self.mod_break {
            let found: Vec<(String, String, u64)> = self
                .modules
                .iter()
                .map(|module| (module.name.clone(), module.short(), module.base))
                .collect();
            let mut born = Vec::new();
            for (name, short, base) in &found {
                let fresh = !self.known_mods.is_empty() && !self.known_mods.contains(name);
                // Heap, stack, and the loader cache are mappings, not loaded modules.
                let elf = self.read_vec(*base, 4).ok().is_some_and(|bytes| elf_bytes(&bytes));
                if fresh && elf && self.module_is_chosen(name) {
                    if self.pending_module.is_none() {
                        self.pending_module = Some(short.clone());
                    }
                    born.push(name.clone());
                }
                self.known_mods.insert(name.clone());
            }
            self.init_wait.extend(born);
            let waiting = std::mem::take(&mut self.init_wait);
            for path in waiting {
                if !self.arm_inits(&path) {
                    self.init_wait.push(path);
                }
            }
            let still: HashSet<String> = found.iter().map(|(name, _, _)| name.clone()).collect();
            if self.pending_unload.is_none() {
                for name in &self.known_mods {
                    if name.starts_with('[') || still.contains(name) {
                        continue;
                    }
                    let short = std::path::Path::new(name)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| name.clone());
                    if !is_shared_object(&short) || !self.module_is_chosen(name) {
                        continue;
                    }
                    self.pending_unload = Some(short);
                    break;
                }
            }
        }
        self.apply_pending();
        Ok(())
    }

    fn capture(&mut self) -> Result<()> {
        let regs = self.tgt()?.regs()?;
        self.prev_regs = self.regs.clone();
        self.regs = Some(regs);
        Ok(())
    }

    fn make_stop(&self, reason: StopReason, rip: u64) -> StopInfo {
        let (pid, tid) = self
            .target
            .as_ref()
            .map(|t| (t.pid(), t.current()))
            .unwrap_or((0, 0));
        StopInfo { pid, tid, rip, reason }
    }

    fn rip(&self) -> Result<u64> {
        self.regs.as_ref().map(|r| r.rip).ok_or_else(|| err("no registers"))
    }

    fn detach(&mut self) -> Result<()> {
        self.save_auto_session();
        self.restore_all()?;
        if let Some(target) = self.target.take() {
            target.detach()?;
        }
        self.running = false;
        self.dead = true;
        self.log_line("detached".into());
        Ok(())
    }

    fn kill(&mut self) -> Result<Option<StopInfo>> {
        self.save_auto_session();
        self.restore_all()?;
        self.running = false;
        self.dead = true;
        self.target.take();
        self.log_line("killed".into());
        Ok(None)
    }

    fn restore_all(&mut self) -> Result<()> {
        let addrs: Vec<(u64, u8, bool)> = self
            .bps
            .iter()
            .filter(|b| b.kind == Kind::Soft && b.armed)
            .map(|b| (b.addr, b.original, b.armed))
            .collect();
        for (addr, byte, _) in addrs {
            let _ = self.write_raw(addr, &[byte]);
        }
        for bp in &mut self.bps {
            bp.armed = false;
        }
        if let Some(target) = self.target.as_mut() {
            let _ = target.set_hw(&[]);
        }
        let guards = std::mem::take(&mut self.guards);
        for g in guards {
            if let Some(target) = self.target.as_mut() {
                let _ = target.remote_mprotect(g.page, PAGE, g.original);
            }
        }
        Ok(())
    }

    fn begin(&mut self, how: Resume) -> Result<()> {
        if self.target.is_none() {
            return Err(err("no process"));
        }
        if self.target.as_ref().is_some_and(|target| target.is_core()) {
            return Err(err("core dump is read-only"));
        }
        if self.running {
            return Err(err("already running"));
        }
        self.check_thread_hold(how)?;
        self.apply_rf()?;
        self.sync_hw()?;
        self.sync_pages()?;
        self.source_left = 0;
        self.source_over = false;
        self.till_user = false;
        self.till_user_left = 0;
        if !matches!(how, Resume::AnimateIn(_) | Resume::AnimateOver(_)) {
            self.animate_left = 0;
            self.animate_over = false;
        }
        if !matches!(how, Resume::Trace(_) | Resume::TraceOver(_)) {
            self.clear_trace_filter();
        }
        self.trace_browse = None;
        if matches!(how, Resume::Source | Resume::SourceOver)
            && !symbols::module_has_lines(&self.modules, self.rip()?)
        {
            return Err(err("this module has no source lines"));
        }
        match how {
            Resume::Continue => self.start_run()?,
            Resume::RunTo(addr) => {
                self.arm_until(addr)?;
                self.start_run()?;
            }
            Resume::StepIn => self.start_step()?,
            Resume::StepOver => self.start_over()?,
            Resume::StepOut => self.start_out()?,
            Resume::Trace(n) => {
                self.trace.clear();
                self.trace_saved.clear();
                self.trace_browse = None;
                self.trace_over = false;
                self.trace_left = n.max(1);
                self.trace_regs = self.regs.clone().or_else(|| self.target.as_ref().and_then(|t| t.regs().ok()));
                self.trace_step()?;
            }
            Resume::TraceOver(n) => {
                self.trace.clear();
                self.trace_saved.clear();
                self.trace_browse = None;
                self.trace_over = true;
                self.trace_left = n.max(1);
                self.trace_regs = self.regs.clone().or_else(|| self.target.as_ref().and_then(|t| t.regs().ok()));
                self.trace_step()?;
            }
            Resume::AnimateIn(n) => {
                self.animate_over = false;
                self.animate_left = n.max(1);
                self.animate_step()?;
            }
            Resume::AnimateOver(n) => {
                self.animate_over = true;
                self.animate_left = n.max(1);
                self.animate_step()?;
            }
            Resume::Source => {
                self.source_from = self.source_key();
                self.source_left = 4000;
                self.start_step()?;
            }
            Resume::SourceOver => {
                self.source_from = self.source_key();
                self.source_left = 4000;
                self.source_over = true;
                self.start_over()?;
            }
            Resume::TillUser => self.start_till_user()?,
        }
        if self.pending_raw.is_none() {
            self.running = true;
        }
        Ok(())
    }

    fn apply_rf(&mut self) -> Result<()> {
        if !self.need_rf {
            return Ok(());
        }
        self.need_rf = false;
        if let Some(regs) = self.regs.as_mut() {
            regs.eflags |= 1 << 16;
            let copy = regs.clone();
            self.tgt()?.set_regs(&copy)?;
        }
        Ok(())
    }

    fn check_thread_hold(&self, how: Resume) -> Result<()> {
        let target = self.target.as_ref().ok_or_else(|| err("no process"))?;
        let current = target.current();
        if target.is_held(current)
            && !matches!(how, Resume::Continue | Resume::RunTo(_))
        {
            return Err(err(format!("thread {current} is suspended")));
        }
        if matches!(how, Resume::Continue | Resume::RunTo(_) | Resume::StepOver | Resume::StepOut)
            && target.thread_ids().iter().all(|tid| target.is_held(*tid))
        {
            return Err(err("every thread is suspended"));
        }
        Ok(())
    }

    fn start_run(&mut self) -> Result<()> {
        self.prepare_page_exec()?;
        if self.on_soft() {
            let addr = self.rip()?;
            self.disarm(addr)?;
            let stop = self.step_sync()?;
            self.arm_soft(addr)?;
            self.rearm_page_exec()?;
            if !self.is_plain_step(&stop)? {
                self.pending_raw = Some(stop);
                return Ok(());
            }
            let _ = self.tgt()?.clear_dr6(stop.tid);
        } else if self.page_exec_hold.is_some() {
            let stop = self.step_sync()?;
            self.rearm_page_exec()?;
            if !self.is_plain_step(&stop)? {
                self.pending_raw = Some(stop);
                return Ok(());
            }
            let _ = self.tgt()?.clear_dr6(stop.tid);
        }
        let sig = self.pending_signal.take();
        self.tgt()?.cont_all(sig)?;
        Ok(())
    }

    fn animate_step(&mut self) -> Result<()> {
        if self.animate_over {
            self.start_over()
        } else {
            self.start_step()
        }
    }

    fn trace_step(&mut self) -> Result<()> {
        let rip = self.rip()?;
        if self.trace_over && (self.call_leaves_module(rip) || self.repeated_string(rip)) {
            self.start_over()
        } else {
            self.start_step()
        }
    }

    fn repeated_string(&self, rip: u64) -> bool {
        self.decode_one(rip)
            .ok()
            .is_some_and(|insn| disasm::repeated_string(&insn.bytes, rip, 64))
    }

    /// A direct call into another module, or into a PLT import, leaves this module.
    fn call_leaves_module(&self, rip: u64) -> bool {
        let Ok(insn) = self.decode_one(rip) else {
            return false;
        };
        if insn.flow != Flow::Call {
            return false;
        }
        let Some(target) = insn.target else {
            return false;
        };
        if self.plt_symbol(target).is_some() {
            return true;
        }
        match (self.module_base(rip), self.module_base(target)) {
            (Some(here), Some(there)) => here != there,
            _ => true,
        }
    }

    /// The executable, from the launch path and `/proc/<pid>/maps`.
    /// A stripped binary has no `main` symbol, so the module is the mapping
    /// whose path is that file, including a PIE load.
    fn program_module(&self) -> Option<&symbols::Module> {
        let wanted = self.program_wanted_paths();
        if wanted.is_empty() {
            return None;
        }
        self.modules.iter().find(|module| {
            wanted.iter().any(|path| symbols::path_matches_map(&module.name, path))
        })
    }

    fn program_wanted_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(target) = self.target.as_ref() {
            if let Ok(link) = std::fs::read_link(format!("/proc/{}/exe", target.pid())) {
                let text = link.to_string_lossy();
                out.push(PathBuf::from(symbols::mapped_path(&text)));
            }
        }
        if let Some((path, _, _)) = &self.launched {
            out.push(path.clone());
            if let Ok(canonical) = std::fs::canonicalize(path) {
                out.push(canonical);
            }
        }
        out
    }

    fn program_elf_path(&self) -> Result<PathBuf> {
        if let Some(module) = self.program_module() {
            let mapped = PathBuf::from(symbols::mapped_path(&module.name));
            if mapped.is_file() {
                return Ok(mapped);
            }
        }
        if let Some((path, _, _)) = &self.launched {
            if path.is_file() {
                return Ok(path.clone());
            }
        }
        for path in self.program_wanted_paths() {
            if path.is_file() {
                return Ok(path);
            }
        }
        Err(err("no program module"))
    }

    fn file_diffs(&self) -> Result<Vec<symbols::FileDiff>> {
        let module = self.program_module().ok_or_else(|| err("no program module"))?;
        let path = self.program_elf_path()?;
        let bias = module.bias;
        let start = module.base;
        let end = module.end;
        symbols::diff_file(&path, bias, start, end, |addr| {
            let mut buf = [0u8; 1];
            self.read_raw(addr, &mut buf).ok()?;
            Some(buf[0])
        })
    }

    fn write_patch_file(&self, dest: &std::path::Path) -> Result<usize> {
        let src = self.program_elf_path()?;
        let diffs = self.file_diffs()?;
        let edits: Vec<(u64, u8)> = diffs.iter().map(|d| (d.file_off, d.live_byte)).collect();
        let n = edits.len();
        symbols::write_patched_elf(&src, dest, &edits)?;
        Ok(n)
    }

    fn module_base(&self, addr: u64) -> Option<u64> {
        self.modules.iter().find(|module| module.contains(addr)).map(|module| module.base)
    }

    fn names(&self, filter: &str) -> Vec<NameInfo> {
        const CAP: usize = 200;
        let filter = filter.trim().to_ascii_lowercase();
        let mut rows = Vec::new();
        let home = self.regs.as_ref().and_then(|regs| self.module_base(regs.rip));
        for module in &self.modules {
            if filter.is_empty() && Some(module.base) != home {
                continue;
            }
            let short = module.short();
            for sym in &module.symbols {
                if sym.name.is_empty() {
                    continue;
                }
                if !filter.is_empty()
                    && !sym.name.to_ascii_lowercase().contains(&filter)
                    && (sym.raw.is_empty() || !sym.raw.to_ascii_lowercase().contains(&filter))
                {
                    continue;
                }
                rows.push(NameInfo {
                    addr: sym.addr,
                    module: short.clone(),
                    name: sym.name.clone(),
                });
            }
        }
        for (addr, name) in &self.labels {
            if name.is_empty() {
                continue;
            }
            if filter.is_empty() {
                if self.module_base(*addr) != home {
                    continue;
                }
            } else if !name.to_ascii_lowercase().contains(&filter) {
                continue;
            }
            let module = self
                .modules
                .iter()
                .find(|module| module.contains(*addr))
                .map(|module| module.short())
                .unwrap_or_default();
            rows.push(NameInfo {
                addr: *addr,
                module,
                name: name.clone(),
            });
        }
        rows.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.name.cmp(&b.name)));
        rows.dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
        rows.truncate(CAP);
        rows
    }

    fn start_step(&mut self) -> Result<()> {
        self.prepare_page_exec()?;
        if self.on_soft() {
            let addr = self.rip()?;
            self.disarm(addr)?;
            self.rearm_after_step = Some(addr);
        }
        self.timing_from = self.rip().ok();
        self.exec_tick = Some(std::time::Instant::now());
        let tid = self.tgt()?.current();
        // A pending signal is delivered with the step, so the stop is the
        // first instruction of the handler. Without that, the step would
        // discard the signal and run the interrupted instruction.
        let sig = self.pending_signal.take();
        self.tgt()?.step_with(tid, sig)?;
        Ok(())
    }

    fn start_over(&mut self) -> Result<()> {
        // The interrupted instruction has not run. Deliver the signal and
        // land in the handler, the same stop as step into.
        if self.pending_signal.is_some() {
            return self.start_step();
        }
        let rip = self.rip()?;
        let insn = self.decode_one(rip)?;
        // A call returns to the next instruction. A repeated string instruction
        // stays on itself across single steps, so step over runs it to the next
        // instruction as well.
        if insn.flow == Flow::Call || disasm::repeated_string(&insn.bytes, rip, 64) {
            self.prepare_page_exec()?;
            if self.on_soft() {
                self.disarm(rip)?;
                self.rearm_after_step = Some(rip);
            }
            self.arm_until(insn.next)?;
            let sig = self.pending_signal.take();
            self.tgt()?.cont_all(sig)?;
        } else {
            self.start_step()?;
        }
        Ok(())
    }

    fn start_out(&mut self) -> Result<()> {
        let rip = self.rip()?;
        let insn = self.decode_one(rip)?;
        if insn.flow == Flow::Return {
            return self.start_step();
        }
        let target = self.return_address()?;
        self.prepare_page_exec()?;
        if self.on_soft() {
            self.disarm(rip)?;
            self.rearm_after_step = Some(rip);
        }
        self.arm_until(target)?;
        let sig = self.pending_signal.take();
        self.tgt()?.cont_all(sig)?;
        Ok(())
    }

    /// Address the current function returns to. `.eh_frame` is used first so a
    /// function with no frame pointer still finds the caller. `[rsp]` and
    /// `[rbp+8]` are the fallback when that unwind row is missing.
    fn return_address(&self) -> Result<u64> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?;
        if let Some((ra, _, _)) = self.unwind_step(regs.rip, regs.rsp, regs.rbp) {
            if ra != regs.rip && self.is_exec(ra) {
                return Ok(ra);
            }
        }
        let at_rsp = self.read_u64(regs.rsp).unwrap_or(0);
        if self.is_exec(at_rsp) {
            return Ok(at_rsp);
        }
        let at_frame = self.read_u64(regs.rbp.wrapping_add(8)).unwrap_or(0);
        if self.is_exec(at_frame) {
            return Ok(at_frame);
        }
        Err(err("could not find a return address on the stack"))
    }

    /// Step until the instruction pointer is not in a system module.
    fn start_till_user(&mut self) -> Result<()> {
        let _ = self.refresh();
        let rip = self.rip()?;
        if !self.addr_is_system(rip) {
            return Err(err("already in user code"));
        }
        self.till_user = true;
        self.till_user_left = TILL_USER_CAP;
        self.start_step()
    }

    /// Keep stepping while `rtu` is still in system code. Returns true when
    /// another step was started.
    fn continue_till_user(&mut self) -> Result<bool> {
        if !self.till_user {
            return Ok(false);
        }
        let _ = self.refresh();
        let rip = self.rip()?;
        if !self.addr_is_system(rip) {
            self.till_user = false;
            self.till_user_left = 0;
            return Ok(false);
        }
        if self.till_user_left == 0 {
            self.till_user = false;
            self.log_line("execute till user code stopped after 2000000 instructions still in system code".into());
            return Ok(false);
        }
        self.till_user_left -= 1;
        self.start_step()?;
        self.running = true;
        Ok(true)
    }

    fn resume_passed(&mut self) -> Result<()> {
        // A failed condition continues without going through `begin`, so a
        // hardware execute breakpoint still needs the resume flag.
        self.apply_rf()?;
        if self.till_user {
            self.start_step()
        } else {
            self.start_run()
        }
    }

    fn addr_is_system(&self, addr: u64) -> bool {
        if let Some(module) = self.modules.iter().find(|module| module.contains(addr)) {
            return self.module_is_system(module);
        }
        let Some(region) = self.maps.iter().find(|region| region.contains(addr)) else {
            return false;
        };
        if self.in_program(addr) {
            return false;
        }
        system_library_path(&region.path)
    }

    fn module_is_system(&self, module: &Module) -> bool {
        if self.is_program_module(module) {
            return false;
        }
        if let Some(role) = self.role_override(module) {
            return role;
        }
        system_library_path(&module.name)
    }

    fn is_program_module(&self, module: &Module) -> bool {
        self.program_module().is_some_and(|program| program.name == module.name && program.base == module.base)
    }

    fn role_override(&self, module: &Module) -> Option<bool> {
        if let Some(role) = self.module_roles.get(&module.name) {
            return Some(*role);
        }
        let short = module.short();
        if let Some(role) = self.module_roles.get(&short) {
            return Some(*role);
        }
        self.module_roles.iter().find_map(|(name, role)| {
            if name.eq_ignore_ascii_case(&short) || name.eq_ignore_ascii_case(&module.name) {
                Some(*role)
            } else {
                None
            }
        })
    }

    fn sysmod_text(&self) -> Result<String> {
        if self.modules.is_empty() {
            return Ok("no modules".into());
        }
        let mut out = String::new();
        for module in &self.modules {
            let role = if self.module_is_system(module) { "system" } else { "user" };
            out.push_str(&format!("{role}  {}\n", module.short()));
        }
        Ok(out)
    }

    fn set_sysmod(&mut self, name: &str, role: Option<bool>) -> Result<String> {
        let key = self.sysmod_key(name)?;
        match role {
            Some(system) => {
                self.module_roles.insert(key.clone(), system);
                let word = if system { "system" } else { "user" };
                Ok(format!("{key} {word}"))
            }
            None => {
                self.module_roles.remove(&key);
                self.module_roles.remove(name);
                Ok(format!("{key} auto"))
            }
        }
    }

    fn sysmod_key(&self, name: &str) -> Result<String> {
        let mut hits: Vec<&Module> = self
            .modules
            .iter()
            .filter(|module| {
                module.name == name
                    || module.short() == name
                    || module.short().eq_ignore_ascii_case(name)
                    || module.name.ends_with(&format!("/{name}"))
            })
            .collect();
        hits.sort_by(|a, b| a.name.cmp(&b.name));
        hits.dedup_by(|a, b| a.name == b.name);
        match hits.as_slice() {
            [module] => Ok(module.name.clone()),
            [] => Ok(name.to_string()),
            _ => Err(err(format!("{name} matches more than one module"))),
        }
    }

    fn step_sync(&mut self) -> Result<RawStop> {
        let tid = self.tgt()?.current();
        self.tgt()?.step_one(tid)?;
        loop {
            if let Some(stop) = self.tgt()?.wait(false)? {
                return Ok(stop);
            }
        }
    }

    fn is_plain_step(&self, stop: &RawStop) -> Result<bool> {
        let RawKind::Signal(sig) = stop.kind else {
            return Ok(false);
        };
        if sig != libc::SIGTRAP {
            return Ok(false);
        }
        let dr6 = self.target.as_ref().unwrap().dr6(stop.tid).unwrap_or(0);
        Ok(dr6 & 0xF == 0 && self.finished_step(stop.tid, dr6))
    }

    fn trap_code(&self, tid: i32) -> i32 {
        self.target.as_ref().and_then(|t| t.sig_code(tid).ok()).unwrap_or(0)
    }

    /// True when this SIGTRAP ends a single step.
    /// Stepping a `syscall` can stop on the following instruction with DR6 clear
    /// and a stale `si_code` left from an earlier breakpoint.
    fn finished_step(&self, tid: i32, dr6: u64) -> bool {
        if dr6 & (1 << 14) != 0 || self.trap_code(tid) == TRAP_TRACE {
            return true;
        }
        let stepped = self.target.as_ref().is_some_and(|target| target.step_requested(tid));
        stepped && self.stepped_syscall()
    }

    fn stepped_syscall(&self) -> bool {
        let Some(at) = self.timing_from else {
            return false;
        };
        self.decode_one(at)
            .map(|insn| insn.text == "syscall" || insn.text.starts_with("syscall "))
            .unwrap_or(false)
    }

    /// True when this SIGTRAP came from the int3 of a software breakpoint at
    /// `rip - 1`. A single step off a one-byte instruction under a breakpoint
    /// leaves `rip` at that same place, so the trap's cause decides.
    fn hit_int3(&self, tid: i32, dr6: u64, rip: u64, stepped_off: Option<u64>) -> bool {
        let at = rip.wrapping_sub(1);
        if !self.soft_enabled_at(at) {
            return false;
        }
        match self.trap_code(tid) {
            TRAP_TRACE => false,
            // int3 wins over a stale single-step bit left in DR6.
            TRAP_BRKPT | SI_KERNEL => true,
            _ => !(dr6 & (1 << 14) != 0 && stepped_off == Some(at)),
        }
    }

    fn wait_loop(&mut self) -> Result<StopInfo> {
        let result = self.wait_events();
        if let Err(e) = &result {
            self.recover(e);
        }
        result
    }

    fn poll_once(&mut self) -> Result<Option<StopInfo>> {
        let result = self.poll_event();
        if let Err(e) = &result {
            self.recover(e);
        }
        result
    }

    fn next_event(&mut self, nonblock: bool) -> Result<Option<RawStop>> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_wait) {
            return Err(err("injected wait failure"));
        }
        self.tgt()?.wait(nonblock)
    }

    /// Bring every thread to a stop after waiting failed, so the session can
    /// be resumed. `running` stays set when the threads cannot be stopped.
    fn recover(&mut self, cause: &crate::error::Error) {
        self.animate_left = 0;
        self.animate_over = false;
        self.trace_left = 0;
        self.trace_over = false;
        self.clear_trace_filter();
        self.trace_browse = None;
        self.source_left = 0;
        self.source_over = false;
        self.till_user = false;
        self.till_user_left = 0;
        if !self.running || self.dead {
            return;
        }
        self.log_line(format!("waiting failed: {cause}"));
        let Some(target) = self.target.as_mut() else { return };
        let current = target.current();
        if let Some(raw) = self.pending_raw.take() {
            self.abandon(&raw);
        }
        for round in 0..200 {
            let target = self.target.as_mut().unwrap();
            if target.all_stopped() {
                break;
            }
            for tid in target.traced_ids() {
                // A single step ends by itself. Interrupt one only when it
                // looks blocked, as in a syscall that waits.
                if !target.is_stepping(tid) || round >= 100 {
                    let _ = target.interrupt_one(tid);
                }
            }
            match target.wait(true) {
                Ok(Some(raw)) => {
                    if matches!(raw.kind, RawKind::Exited(_) | RawKind::Signaled(_)) {
                        let _ = self.finish_stop(raw);
                        return;
                    }
                    self.abandon(&raw);
                }
                Ok(None) | Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        let target = self.target.as_mut().unwrap();
        let tids = target.traced_ids();
        if tids.is_empty() || !target.all_stopped() {
            return;
        }
        for &tid in &tids {
            let _ = target.clear_dr6(tid);
            // An interrupted single step can leave the trap flag set.
            if target.set_current(tid).is_ok() {
                if let Ok(mut regs) = target.regs() {
                    if regs.eflags & 0x100 != 0 {
                        regs.eflags &= !0x100;
                        let _ = target.set_regs(&regs);
                    }
                }
            }
        }
        let tid = if tids.contains(&current) { current } else { tids[0] };
        let _ = target.set_current(tid);
        if let Err(e) = self.finish_stop(RawStop { tid, kind: RawKind::Interrupt }) {
            self.drop_until();
            self.log_line(format!("could not read the stopped process: {e}"));
        }
    }

    /// Drop a stop that will not be handled. A thread that hit a software
    /// breakpoint goes back onto it, so the next resume hits it again.
    fn abandon(&mut self, raw: &RawStop) {
        let RawKind::Signal(sig) = raw.kind else { return };
        if sig != libc::SIGTRAP {
            if sig != libc::SIGSTOP {
                self.log_line(format!("dropped {} on thread {}", sig_name(sig), raw.tid));
            }
            return;
        }
        let Some(target) = self.target.as_mut() else { return };
        let dr6 = target.dr6(raw.tid).unwrap_or(0);
        if dr6 & 0xF != 0 || target.set_current(raw.tid).is_err() {
            return;
        }
        let Ok(mut regs) = target.regs() else { return };
        let at = regs.rip.wrapping_sub(1);
        if self.trap_code(raw.tid) != TRAP_TRACE
            && self.bps.iter().any(|b| b.kind == Kind::Soft && b.armed && b.addr == at)
        {
            regs.rip = at;
            let _ = self.target.as_ref().unwrap().set_regs(&regs);
        }
    }

    fn wait_events(&mut self) -> Result<StopInfo> {
        loop {
            // A step that already finished is handled like one waited for below.
            if let Some(stop) = self.poll_event()? {
                if self.animate_left > 0 && matches!(stop.reason, StopReason::Step) {
                    continue;
                }
                return Ok(stop);
            }
            if !self.running {
                if self.animate_left > 0 {
                    self.animate_step()?;
                    self.running = true;
                    continue;
                }
                return self.last.clone().ok_or_else(|| err("not running"));
            }
            let raw = loop {
                match self.next_event(false)? {
                    Some(raw) => break raw,
                    None => continue,
                }
            };
            self.settle_or_abandon(&raw)?;
            if let Some(stop) = self.finish_stop(raw)? {
                if self.animate_left > 0 && matches!(stop.reason, StopReason::Step) {
                    self.animate_step()?;
                    self.running = true;
                    continue;
                }
                return Ok(stop);
            }
        }
    }

    fn poll_event(&mut self) -> Result<Option<StopInfo>> {
        if let Some(raw) = self.pending_raw.take() {
            self.settle_or_abandon(&raw)?;
            return self.finish_stop(raw);
        }
        if !self.running {
            if self.animate_left > 0 {
                self.animate_step()?;
                self.running = true;
            } else if self.trace_left > 0 {
                self.trace_step()?;
                self.running = true;
            }
            return Ok(None);
        }
        let Some(raw) = self.next_event(true)? else {
            return Ok(None);
        };
        self.settle_or_abandon(&raw)?;
        self.finish_stop(raw)
    }

    fn settle_or_abandon(&mut self, raw: &RawStop) -> Result<()> {
        let result = self.settle(raw.tid);
        if result.is_err() {
            if matches!(raw.kind, RawKind::Exited(_) | RawKind::Signaled(_)) {
                let _ = self.finish_stop(raw.clone());
            } else {
                self.abandon(raw);
            }
        }
        result
    }

    fn settle(&mut self, primary: i32) -> Result<()> {
        let tids = self.tgt()?.traced_ids();
        for tid in tids {
            if tid != primary && self.target.as_ref().unwrap().is_running(tid) {
                let _ = self.tgt()?.interrupt_one(tid);
            }
        }
        for _ in 0..200 {
            if self.target.as_ref().unwrap().all_stopped() {
                break;
            }
            match self.tgt()?.wait(true)? {
                Some(stop) => {
                    let injected_stop = matches!(stop.kind, RawKind::Signal(libc::SIGSTOP));
                    if !injected_stop && stop.tid != primary && self.pending_raw.is_none() {
                        self.pending_raw = Some(stop);
                    }
                }
                None => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        Ok(())
    }

    fn finish_stop(&mut self, raw: RawStop) -> Result<Option<StopInfo>> {
        for note in self.tgt()?.take_notes() {
            self.log_line(note);
        }
        self.running = false;
        self.pause_requested = false;
        if self.target.as_ref().is_some() {
            let _ = self.tgt()?.set_current(raw.tid);
        }
        let stepped_off = self.rearm_after_step.take();
        if let Some(addr) = stepped_off {
            let _ = self.arm_soft(addr);
        }
        let _ = self.rearm_page_exec();
        match raw.kind {
            RawKind::Exited(code) => {
                self.source_left = 0;
                self.dead = true;
                self.save_auto_session();
                let info = self.make_stop(StopReason::Exit { code }, 0);
                self.last = Some(info.clone());
                self.log_line(format!("exited {code}"));
                return Ok(Some(info));
            }
            RawKind::Signaled(sig) => {
                self.source_left = 0;
                self.dead = true;
                self.save_auto_session();
                let info = self.make_stop(
                    StopReason::Signal { signo: sig, name: sig_name(sig).into() },
                    0,
                );
                self.last = Some(info.clone());
                return Ok(Some(info));
            }
            RawKind::Exec => {
                self.source_left = 0;
                if self.tgt()?.is_foreign(raw.tid) || raw.tid != self.tgt()?.pid() {
                    self.tgt()?.focus_child(raw.tid)?;
                }
                self.tgt()?.note_exec(raw.tid)?;
                self.rebase_after_exec()?;
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::Exec, rip);
                self.last = Some(info.clone());
                self.log_line(format!("exec at {rip:#x}"));
                return Ok(Some(info));
            }
            RawKind::Interrupt => {
                self.source_left = 0;
                self.capture()?;
                self.refresh_stop();
                let rip = self.rip().unwrap_or(0);
                self.drop_until();
                let info = self.make_stop(StopReason::Interrupt, rip);
                self.last = Some(info.clone());
                self.log_line(format!("interrupted at {rip:#x}"));
                return Ok(Some(info));
            }
            RawKind::Signal(sig) => return self.on_signal(raw.tid, sig, stepped_off),
            RawKind::NewThread => {
                self.source_left = 0;
                self.capture()?;
                self.refresh_stop();
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::NewThread { tid: raw.tid }, rip);
                self.last = Some(info.clone());
                self.log_line(format!("new thread {} at {rip:#x}", raw.tid));
                return Ok(Some(info));
            }
            RawKind::ThreadExit { code } => {
                self.source_left = 0;
                self.capture()?;
                self.refresh_stop();
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::ThreadExit { tid: raw.tid, code }, rip);
                self.last = Some(info.clone());
                self.log_line(format!("thread exit {} ({code}) at {rip:#x}", raw.tid));
                return Ok(Some(info));
            }
            RawKind::Fork => {
                self.source_left = 0;
                self.tgt()?.focus_child(raw.tid)?;
                self.capture()?;
                let _ = self.refresh();
                let rip = self.rip().unwrap_or(0);
                return self.show(StopReason::Fork, rip);
            }
            RawKind::Child(child) => {
                self.source_left = 0;
                self.capture()?;
                let rip = self.rip().unwrap_or(0);
                self.log_line(format!("child {child}"));
                return self.show(StopReason::Fork, rip);
            }
        }
    }

    fn on_signal(&mut self, tid: i32, sig: i32, stepped_off: Option<u64>) -> Result<Option<StopInfo>> {
        self.capture()?;
        let rip = self.rip()?;
        if sig == libc::SIGSEGV {
            let fault = self.target.as_ref().unwrap().fault_addr(tid).unwrap_or(0);
            if self.page_exec_guarded(rip) {
                if let Some(addr) = self.page_exec_at(rip) {
                    self.capture()?;
                    self.refresh_stop();
                    let stop = self.consider(addr, 0)?;
                    if stop.is_some() {
                        self.source_left = 0;
                        self.record_trace_row();
                        self.log_line(format!("page breakpoint at {rip:#x}"));
                    }
                    return Ok(stop);
                }
                return self.pass_exec_miss(rip);
            }
            if self.page_data_guarded(fault) {
                let hit = self.page_data_at(fault, rip);
                return self.pass_page_fault(fault, hit);
            }
        }
        if sig == libc::SIGTRAP {
            let dr6 = self.target.as_ref().unwrap().dr6(tid).unwrap_or(0);
            let _ = self.target.as_ref().unwrap().clear_dr6(tid);
            if dr6 & 0xF != 0 {
                let index = (dr6 & 0xF).trailing_zeros() as usize;
                let slots = self.hw_slots();
                let addr = slots.get(index).map(|s| s.addr).unwrap_or(rip);
                if slots.get(index).map(|s| s.cond).unwrap_or(1) == 0 {
                    self.need_rf = true;
                }
                return self.consider(addr, slots.get(index).map(|s| s.cond).unwrap_or(1));
            }
            let bp_addr = rip.wrapping_sub(1);
            if self.hit_int3(tid, dr6, rip, stepped_off) {
                self.rewind(bp_addr)?;
                return self.consider(bp_addr, 0);
            }
            if self.finished_step(tid, dr6) {
                self.record_trace_row();
                if self.until == Some(rip) {
                    self.drop_until();
                    return self.show(StopReason::Step, rip);
                }
                if self.trace_left > 0 {
                    self.trace_left -= 1;
                    if self.trace_should_stop() {
                        self.trace_left = 0;
                        self.trace_over = false;
                        self.clear_trace_filter();
                    } else if self.trace_left > 0 {
                        self.trace_step()?;
                        self.running = true;
                        return Ok(None);
                    } else {
                        self.trace_over = false;
                        self.clear_trace_filter();
                    }
                }
                if self.animate_left > 0 {
                    self.animate_left -= 1;
                    if self.animate_left == 0 {
                        self.animate_over = false;
                    }
                }
                if self.continue_till_user()? {
                    return Ok(None);
                }
                if self.continue_source()? {
                    return Ok(None);
                }
                return self.show(StopReason::Step, rip);
            }
        }
        self.drop_until();
        match self.sig_act.get(&sig).copied().unwrap_or(SigAct::Stop) {
            SigAct::Pass => {
                self.pending_signal = Some(sig);
                self.resume_passed()?;
                self.running = true;
                Ok(None)
            }
            SigAct::Ignore => {
                self.resume_passed()?;
                self.running = true;
                Ok(None)
            }
            SigAct::Stop => {
                self.pending_signal = Some(sig);
                self.show(
                    StopReason::Signal { signo: sig, name: sig_name(sig).into() },
                    rip,
                )
            }
        }
    }

    fn consider(&mut self, addr: u64, _cond_bits: u8) -> Result<Option<StopInfo>> {
        if self.speed_factor != 1.0 {
            if self.speed_site == Some(addr) {
                return self.enter_speed();
            }
            if self.speed_wait.as_ref().is_some_and(|(ret, _)| *ret == addr) {
                return self.leave_speed();
            }
        }
        if self.mod_break && self.loader_brk == Some(addr) {
            return self.on_loader_hook();
        }
        if self.init_brks.contains(&addr) {
            return self.on_init(addr);
        }
        let rip = self.rip()?;
        if self.take_ret_catch(addr)? {
            let user = self
                .bps
                .iter()
                .any(|b| b.enabled && b.addr == addr && !b.temporary);
            if self.until != Some(addr) && !user {
                self.source_left = 0;
                self.resume_passed()?;
                self.running = true;
                return Ok(None);
            }
        }
        if self.until == Some(addr) {
            let temporary = self
                .bps
                .iter()
                .any(|b| b.temporary && b.addr == addr);
            self.drop_until();
            if temporary {
                if self.trace_left > 0 {
                    self.record_trace_row();
                    self.trace_left -= 1;
                    if self.trace_should_stop() {
                        self.trace_left = 0;
                        self.trace_over = false;
                        self.clear_trace_filter();
                    } else if self.trace_left > 0 {
                        self.trace_step()?;
                        self.running = true;
                        return Ok(None);
                    } else {
                        self.trace_over = false;
                        self.clear_trace_filter();
                    }
                    return self.show(StopReason::Step, rip);
                }
                if self.animate_left > 0 {
                    self.animate_left -= 1;
                    if self.animate_left == 0 {
                        self.animate_over = false;
                    }
                }
                if self.continue_till_user()? {
                    return Ok(None);
                }
                if self.continue_source()? {
                    return Ok(None);
                }
                return self.show(StopReason::Step, rip);
            }
        }
        if let Some(bp) = self
            .bps
            .iter_mut()
            .find(|b| b.enabled && b.addr == addr && !b.temporary)
        {
            bp.hits = bp.hits.saturating_add(1);
        }
        let condition = self
            .bps
            .iter()
            .find(|b| b.enabled && b.addr == addr && !b.temporary)
            .map(|b| {
                (
                    b.condition.clone(),
                    b.log_only,
                    b.log_text.clone(),
                    b.log_args,
                    b.log_ret,
                    b.kind.name(),
                    b.once,
                    b.hits,
                    b.cap,
                )
            });
        if let Some((condition, log_only, log_text, log_args, log_ret, kind, once, hits, cap)) = condition {
            if let Some(expr) = condition {
                let pass = self.eval_named(&expr, &[("hits", u64::from(hits))]).unwrap_or(0) != 0;
                if !pass {
                    self.source_left = 0;
                    self.resume_passed()?;
                    self.running = true;
                    return Ok(None);
                }
            }
            if once {
                self.remove_at(addr)?;
            }
            if cap > 0 {
                let rip = self.rip()?;
                let (at, text) = self.insn_ending_at(rip).unwrap_or((rip, String::new()));
                let word = if kind.contains("access") { "access" } else { "write" };
                self.log_line(format!("{word} {addr:#x} by {at:#x} {text}"));
                if hits < cap {
                    self.source_left = 0;
                    self.resume_passed()?;
                    self.running = true;
                    return Ok(None);
                }
            }
            if log_args {
                let logged = self.logged_call_args();
                self.log_line(logged);
            }
            if log_ret {
                self.arm_ret_catch();
            }
            if log_only || log_text.is_some() {
                let text = match log_text {
                    Some(template) if !template.is_empty() => self.expand_log(&template, hits),
                    _ => format!("breakpoint {addr:#x}"),
                };
                self.log_line(text);
            }
            if log_only {
                self.source_left = 0;
                self.resume_passed()?;
                self.running = true;
                return Ok(None);
            }
            return self.show(
                StopReason::Breakpoint { addr, kind: kind.into() },
                rip,
            );
        }
        self.show(StopReason::Step, rip)
    }

    /// Replace `{expr}` in a log breakpoint. `hits` is that breakpoint's count.
    fn expand_log(&self, template: &str, hits: u32) -> String {
        let mut out = String::new();
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else {
                out.push_str(&rest[start..]);
                return out;
            };
            let expr = after[..end].trim();
            match self.eval_named_val(expr, &[("hits", u64::from(hits))]) {
                Ok(value) => out.push_str(&expr::show(value)),
                Err(err) => out.push_str(&format!("{{{expr}}} ({err})")),
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }

    fn mark_call_log(&mut self, addr: u64, log_args: bool, log_ret: bool) -> Result<()> {
        let mut found = false;
        for bp in &mut self.bps {
            if bp.addr == addr && !bp.temporary {
                bp.log_args = log_args;
                bp.log_ret = log_ret;
                found = true;
            }
        }
        if found {
            Ok(())
        } else {
            Err(err(format!("no breakpoint at {addr:#x}")))
        }
    }

    fn insn_here(&self, addr: u64) -> Option<disasm::Decoded> {
        let bytes = self.read_vec(addr, 16).ok()?;
        decode_at(&bytes, addr, addr)
    }

    /// Log the pending return at `addr` for this thread. Returns true when one matched.
    fn take_ret_catch(&mut self, addr: u64) -> Result<bool> {
        let tid = self.target.as_ref().map(|t| t.current()).unwrap_or(0);
        let Some(index) = self
            .ret_catches
            .iter()
            .rposition(|catch| catch.ret == addr && catch.tid == tid)
        else {
            return Ok(false);
        };
        let catch = self.ret_catches.remove(index);
        let rax = self.regs.as_ref().map(|regs| regs.rax).unwrap_or(0);
        let name = if catch.name.is_empty() {
            format!("{addr:#x}")
        } else {
            catch.name
        };
        self.log_line(format!("{name} returned {rax:#x}"));
        let still = self.ret_catches.iter().any(|other| other.ret == addr);
        let user = self.bps.iter().any(|b| b.addr == addr && !b.temporary);
        let held = self.until == Some(addr)
            || self.loader_brk == Some(addr)
            || self.init_brks.contains(&addr);
        if catch.planted && !still && !user && !held {
            let original = self
                .bps
                .iter()
                .find(|b| b.temporary && b.addr == addr && b.kind == Kind::Soft)
                .map(|b| b.original);
            if let Some(byte) = original {
                let _ = self.write_raw(addr, &[byte]);
            }
            self.bps.retain(|b| !(b.temporary && b.addr == addr));
        }
        Ok(true)
    }

    fn arm_ret_catch(&mut self) {
        let Some((ret, name)) = self.return_site() else {
            self.log_line("return address unknown".into());
            return;
        };
        if self.ret_catches.len() >= 256 {
            let old = self.ret_catches.remove(0);
            let still = self.ret_catches.iter().any(|other| other.ret == old.ret);
            if old.planted && !still {
                let user = self.bps.iter().any(|b| b.addr == old.ret && !b.temporary);
                if !user && self.until != Some(old.ret) {
                    let original = self
                        .bps
                        .iter()
                        .find(|b| b.temporary && b.addr == old.ret && b.kind == Kind::Soft)
                        .map(|b| b.original);
                    if let Some(byte) = original {
                        let _ = self.write_raw(old.ret, &[byte]);
                    }
                    self.bps.retain(|b| !(b.temporary && b.addr == old.ret));
                }
            }
        }
        let already = self.bps.iter().any(|b| b.addr == ret && b.kind == Kind::Soft);
        let planted = if already {
            false
        } else {
            self.add_soft(ret, None, false, None, true, false).is_ok()
        };
        if !planted && !already {
            self.log_line(format!("could not catch return at {ret:#x}"));
            return;
        }
        let tid = self.target.as_ref().map(|t| t.current()).unwrap_or(0);
        self.ret_catches.push(RetCatch {
            tid,
            ret,
            name,
            planted,
        });
    }

    /// Call site: the instruction after the call. Function entry: the address at `[rsp]`.
    fn return_site(&self) -> Option<(u64, String)> {
        let rip = self.regs.as_ref()?.rip;
        if let Some(insn) = self.insn_here(rip) {
            if insn.flow == Flow::Call {
                let name = self
                    .resolved_call_target(&insn)
                    .map(|target| self.call_name(target))
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| format!("{rip:#x}"));
                return Some((insn.next, name));
            }
        }
        let rsp = self.regs.as_ref()?.rsp;
        let ret = self.read_u64(rsp).ok()?;
        if ret == 0 {
            return None;
        }
        let name = self.name_of(rip);
        let name = if name.is_empty() {
            format!("{rip:#x}")
        } else {
            name
        };
        Some((ret, name))
    }

    fn logged_call_args(&mut self) -> String {
        let Some(rip) = self.regs.as_ref().map(|regs| regs.rip) else {
            return "arguments unavailable".into();
        };
        // A maps refresh, including the scratch page `call` allocates, drops
        // the stored guesses. Refill the mapping that holds this stop so the
        // log can show the same guessed call as the listing.
        self.ensure_preds_at(rip);
        let insn = self.insn_here(rip);
        let at_call = insn.as_ref().is_some_and(|insn| insn.flow == Flow::Call);
        let name = if at_call {
            insn.as_ref()
                .and_then(|insn| self.resolved_call_target(insn))
                .map(|target| self.call_name(target))
                .unwrap_or_default()
        } else {
            self.name_of(rip)
        };
        // A function-entry log prints the same paused decode as stack and k:
        // every name at the procedure start, then the guessed SysV registers
        // and ARG.n slots. A call keeps the call-site log below.
        if !at_call {
            if let Some(decode) = self.paused_arg_decode() {
                return decode;
            }
        }
        let proto = if at_call {
            insn.as_ref().and_then(|insn| self.call_prototype(insn, &name))
        } else {
            self.known_prototype(&name)
        };
        if let Some(proto) = proto {
            let Some((args, variadic)) = crate::apilib::named_args(&proto) else {
                return format!("{name} arguments unavailable");
            };
            let api = proto.split('(').next().unwrap_or(&proto);
            let mut parts = Vec::new();
            for (index, arg) in args.iter().enumerate() {
                let Some(value) = self.sysv_arg_frame(index, !at_call) else {
                    return format!("{name} arguments unavailable");
                };
                parts.push(self.show_live_arg(api, arg, value));
            }
            if variadic {
                parts.push("...".into());
            }
            return crate::apilib::format_call(&proto, &parts, false)
                .unwrap_or_else(|| format!("{api}({})", parts.join(", ")));
        }
        // Same guessed call the listing shows. A known or described call
        // already returned above. No stored guess leaves the six registers.
        if at_call {
            if let Some(insn) = insn.as_ref() {
                let shown = self.call_symbol(insn);
                let shown = if shown.is_empty() {
                    if name.is_empty() {
                        format!("{rip:#x}")
                    } else {
                        name.clone()
                    }
                } else {
                    shown
                };
                if let Some(guess) = self.guessed_call(insn, &shown, self.preds.get(&rip), true) {
                    return guess;
                }
            }
        }
        const REGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut parts = Vec::new();
        for reg in REGS {
            if let Some(value) = self.regs.as_ref().and_then(|regs| regs.get(reg)) {
                parts.push(format!("{reg}={value:#x}"));
            }
        }
        let label = if name.is_empty() {
            format!("{rip:#x}")
        } else {
            name
        };
        format!("{label} {}", parts.join(" "))
    }

    /// Stack arguments sit at `[rsp]` before a call and at `[rsp+8]` after the return address is pushed.
    fn sysv_arg_frame(&self, index: usize, entered: bool) -> Option<u64> {
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let regs = self.regs.as_ref()?;
        if index < 6 {
            regs.get(NAMES[index])
        } else {
            let slot = if entered { 8 } else { 0 };
            self.read_u64(regs.rsp.wrapping_add(slot + (index - 6) as u64 * 8)).ok()
        }
    }

    fn preview_cstr(&self, addr: u64) -> Option<String> {
        if addr < 0x1000 {
            return None;
        }
        let bytes = self.read_vec(addr, 64).ok()?;
        let end = bytes.iter().position(|&b| b == 0)?;
        if end == 0 {
            return None;
        }
        let text = std::str::from_utf8(&bytes[..end]).ok()?;
        if text.chars().any(|ch| ch.is_control() && ch != '\t') {
            return None;
        }
        Some(text.to_string())
    }

    /// Keep going while the source line is unchanged. Returns true when another
    /// step was started.
    fn continue_source(&mut self) -> Result<bool> {
        if self.source_left == 0 {
            return Ok(false);
        }
        self.source_left -= 1;
        let now = self.source_key();
        if now == self.source_from && self.source_left > 0 {
            if self.source_over {
                self.start_over()?;
            } else {
                self.start_step()?;
            }
            self.running = true;
            return Ok(true);
        }
        if now == self.source_from {
            self.log_line("source step stopped after 4000 instructions on the same line".into());
        }
        Ok(false)
    }

    fn source_key(&self) -> String {
        let rip = self.regs.as_ref().map(|r| r.rip).unwrap_or(0);
        symbols::source_line(&self.modules, rip).unwrap_or_default()
    }

    fn place(&self, rip: u64) -> String {
        match symbols::source_line(&self.modules, rip) {
            Some(line) => format!("{rip:#x} {line}"),
            None => format!("{rip:#x}"),
        }
    }

    fn mod_break_text(&self) -> String {
        if !self.mod_break {
            "modbreak off".into()
        } else if self.mod_only.is_empty() {
            "modbreak on".into()
        } else {
            format!("modbreak only {}", self.mod_only.join(" "))
        }
    }

    /// A chosen name matches the module path, its file name, or that file name ignoring case.
    fn module_is_chosen(&self, path: &str) -> bool {
        if self.mod_only.is_empty() {
            return true;
        }
        let short = Path::new(path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string());
        self.mod_only.iter().any(|want| {
            let want_short = Path::new(want)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| want.clone());
            want.eq_ignore_ascii_case(path)
                || want.eq_ignore_ascii_case(&short)
                || want_short.eq_ignore_ascii_case(&short)
        })
    }

    fn set_mod_break(&mut self, on: bool, only: Option<Vec<String>>) -> Result<()> {
        self.pending_module = None;
        self.pending_unload = None;
        if !on {
            self.mod_break = false;
            self.drop_loader_hook();
            self.drop_init_hooks();
            return Ok(());
        }
        match only {
            Some(names) => self.mod_only = names,
            None => self.mod_only.clear(),
        }
        // Snapshot the modules already mapped so they are not reported as new.
        self.mod_break = false;
        let _ = self.refresh();
        self.known_mods = self.modules.iter().map(|module| module.name.clone()).collect();
        self.drop_init_hooks();
        self.mod_break = true;
        self.arm_loader_hook()
    }

    fn loader_hook_addr(&self) -> Option<u64> {
        self.modules.iter().flat_map(|module| module.symbols.iter()).find_map(|sym| {
            if sym.name == "_dl_debug_state" || sym.name.starts_with("_dl_debug_state@") {
                Some(sym.addr)
            } else {
                None
            }
        })
    }

    /// Break on the dynamic loader's `_dl_debug_state`. The loader calls it
    /// before and after it changes the link map, which is what stops a running
    /// target when a library is mapped.
    fn arm_loader_hook(&mut self) -> Result<()> {
        let addr = self.loader_hook_addr().ok_or_else(|| err("the dynamic loader has no _dl_debug_state"))?;
        if self.loader_brk == Some(addr) && self.bps.iter().any(|bp| bp.addr == addr && bp.kind == Kind::Soft) {
            return Ok(());
        }
        self.drop_loader_hook();
        // temporary: `bc *` does not remove the loader hook, and it is not a user breakpoint.
        self.add_soft(addr, None, false, None, true, false)?;
        self.loader_brk = Some(addr);
        Ok(())
    }

    fn drop_loader_hook(&mut self) {
        if let Some(addr) = self.loader_brk.take() {
            let _ = self.remove_at(addr);
        }
    }

    /// Arm internal breakpoints on this module's `.init_array`. Returns true
    /// when every slot is armed, or when the module has none.
    fn arm_inits(&mut self, path: &str) -> bool {
        let Some(bias) = self.modules.iter().find(|module| module.name == path).map(|module| module.bias) else {
            return false;
        };
        let addrs = symbols::init_array_addrs(Path::new(path), bias);
        if addrs.is_empty() {
            return true;
        }
        let mut pending = false;
        for addr in addrs {
            if addr == 0 || self.loader_brk == Some(addr) || self.init_brks.contains(&addr) {
                continue;
            }
            if self.add_soft(addr, None, false, None, true, false).is_err() {
                pending = true;
                continue;
            }
            self.init_brks.insert(addr);
        }
        !pending
    }

    fn drop_init_hooks(&mut self) {
        self.init_wait.clear();
        let addrs: Vec<u64> = self.init_brks.drain().collect();
        for addr in addrs {
            let _ = self.remove_at(addr);
        }
    }

    fn on_init(&mut self, addr: u64) -> Result<Option<StopInfo>> {
        self.init_brks.remove(&addr);
        let _ = self.remove_at(addr);
        let rip = self.rip().unwrap_or(addr);
        self.show(StopReason::Init { addr }, rip)
    }

    fn on_loader_hook(&mut self) -> Result<Option<StopInfo>> {
        let _ = self.refresh();
        let rip = self.rip().unwrap_or(0);
        if let Some(name) = self.pending_unload.take() {
            return self.show(StopReason::Unload { name }, rip);
        }
        if let Some(name) = self.pending_module.take() {
            return self.show(StopReason::NewModule { name }, rip);
        }
        // The loader calls this both before the mapping exists and after it is consistent.
        self.start_run()?;
        self.running = true;
        Ok(None)
    }

    fn refresh_stop(&mut self) {
        if self.target.is_some() && !self.dead {
            let _ = self.refresh();
        }
    }

    fn show(&mut self, reason: StopReason, rip: u64) -> Result<Option<StopInfo>> {
        self.refresh_stop();
        if !matches!(reason, StopReason::Step) {
            self.animate_left = 0;
            self.animate_over = false;
        }
        self.source_left = 0;
        self.source_over = false;
        self.till_user = false;
        self.till_user_left = 0;
        let _ = self.apply_freezes();
        let info = self.make_stop(reason.clone(), rip);
        self.last = Some(info.clone());
        self.log_line(format!("{} {}", self.place(rip), reason_text(&reason)));
        let link = matches!(reason, StopReason::Step);
        self.note_rip(rip, link);
        Ok(Some(info))
    }

    fn rewind(&mut self, addr: u64) -> Result<()> {
        let mut regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
        regs.rip = addr;
        self.tgt()?.set_regs(&regs)?;
        self.regs = Some(regs);
        self.disarm(addr)?;
        Ok(())
    }

    fn on_soft(&self) -> bool {
        let Ok(rip) = self.rip() else { return false };
        self.soft_enabled_at(rip)
    }

    fn soft_enabled_at(&self, addr: u64) -> bool {
        self.bps.iter().any(|b| b.kind == Kind::Soft && b.enabled && b.addr == addr)
    }

    fn interrupt(&mut self) -> Result<()> {
        self.animate_left = 0;
        self.animate_over = false;
        self.till_user = false;
        self.till_user_left = 0;
        if !self.running {
            return Err(err("process is not running"));
        }
        self.pause_requested = true;
        let tids = self.tgt()?.traced_ids();
        for tid in tids {
            let _ = self.tgt()?.interrupt_one(tid);
        }
        Ok(())
    }

    /// Change a breakpoint while the process may be running.
    /// Hardware registers and page guards need stopped threads. The threads that
    /// were running are continued again unless a real stop or a user pause arrived.
    fn with_run_hold<T>(&mut self, edit: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.edit_hold || !self.running || self.dead || self.target.is_none() {
            return edit(self);
        }
        self.edit_hold = true;
        let stopped = self.stop_for_edit();
        let (resume, held) = match stopped {
            Ok(pair) => pair,
            Err(e) => {
                self.edit_hold = false;
                return Err(e);
            }
        };
        let edited = edit(self);
        if held.is_some() || self.pause_requested {
            if let Some(raw) = held {
                self.pending_raw = Some(raw);
            } else if self.pending_raw.is_none() {
                let tid = self.target.as_ref().map(|t| t.current()).unwrap_or(0);
                self.pending_raw = Some(RawStop {
                    tid,
                    kind: RawKind::Signal(libc::SIGSTOP),
                });
            }
        } else if let Err(e) = self.resume_after_edit(&resume) {
            self.edit_hold = false;
            return if edited.is_ok() { Err(e) } else { edited };
        }
        self.edit_hold = false;
        edited
    }

    /// Stop every running thread. Clone events that the backend continues are
    /// interrupted again. A breakpoint, signal, or thread event is kept for the next poll.
    fn stop_for_edit(&mut self) -> Result<(Vec<i32>, Option<RawStop>)> {
        let resume: Vec<i32> = self
            .tgt()?
            .traced_ids()
            .into_iter()
            .filter(|tid| self.target.as_ref().is_some_and(|t| t.is_running(*tid)))
            .collect();
        let mut held = self.pending_raw.take();
        for _ in 0..500 {
            if self.target.as_ref().is_some_and(|t| t.all_stopped()) {
                break;
            }
            let tids = self.tgt()?.traced_ids();
            for tid in tids {
                if self.target.as_ref().is_some_and(|t| t.is_running(tid)) {
                    let _ = self.tgt()?.interrupt_one(tid);
                }
            }
            match self.next_event(true)? {
                Some(raw) if matches!(raw.kind, RawKind::Exited(_) | RawKind::Signaled(_)) => {
                    let _ = self.finish_stop(raw);
                    return Err(err("process exited"));
                }
                Some(raw) if matches!(raw.kind, RawKind::Signal(libc::SIGSTOP)) => {}
                Some(raw) => {
                    if held.is_none() {
                        held = Some(raw);
                    }
                }
                None => std::thread::sleep(std::time::Duration::from_millis(2)),
            }
        }
        if !self.target.as_ref().is_some_and(|t| t.all_stopped()) {
            return Err(err("could not stop the process to change a breakpoint"));
        }
        if let Some(raw) = held.as_ref() {
            let _ = self.tgt()?.set_current(raw.tid);
        } else if let Some(tid) = resume.first().copied() {
            let _ = self.tgt()?.set_current(tid);
        }
        let _ = self.capture();
        let _ = self.refresh();
        Ok((resume, held))
    }

    fn resume_after_edit(&mut self, tids: &[i32]) -> Result<()> {
        if let Ok(rip) = self.rip() {
            if self
                .bps
                .iter()
                .any(|bp| bp.enabled && bp.kind == Kind::HwExec && bp.addr == rip)
            {
                self.need_rf = true;
            }
        }
        self.apply_rf()?;
        for tid in tids {
            let known = self
                .target
                .as_ref()
                .is_some_and(|t| t.traced_ids().contains(tid) && !t.is_running(*tid));
            if known {
                self.tgt()?.cont_only(*tid)?;
            }
        }
        self.running = true;
        Ok(())
    }

    fn record_trace_row(&mut self) {
        let Ok(rip) = self.rip() else { return };
        self.note_rip(rip, true);
        let text = self
            .decode_one(rip)
            .map(|d| d.text)
            .unwrap_or_else(|_| "?".into());
        let mut delta = String::new();
        if let Some(target) = self.target.as_ref() {
            if let Ok(now) = target.regs() {
                if let Some(prev) = self.trace_regs.as_ref() {
                    delta = reg_delta(prev, &now);
                }
                self.trace_regs = Some(now);
            }
        }
        if self.trace.len() >= MAX_TRACE {
            self.trace.pop_front();
            self.trace_saved.pop_front();
            self.trace_browse = self.trace_browse.and_then(|index| index.checked_sub(1));
        }
        self.trace.push_back(format!("{rip:#x}  {text}{delta}"));
        self.trace_saved.push_back(self.trace_regs.clone().unwrap_or_default());
    }

    fn trace_load(&mut self, index: usize) -> Result<()> {
        let saved = self
            .trace_saved
            .get(index)
            .cloned()
            .ok_or_else(|| err(format!("no trace row {index}")))?;
        let mut regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
        regs.rax = saved.rax;
        regs.rbx = saved.rbx;
        regs.rcx = saved.rcx;
        regs.rdx = saved.rdx;
        regs.rsi = saved.rsi;
        regs.rdi = saved.rdi;
        regs.rbp = saved.rbp;
        regs.rsp = saved.rsp;
        regs.r8 = saved.r8;
        regs.r9 = saved.r9;
        regs.r10 = saved.r10;
        regs.r11 = saved.r11;
        regs.r12 = saved.r12;
        regs.r13 = saved.r13;
        regs.r14 = saved.r14;
        regs.r15 = saved.r15;
        regs.rip = saved.rip;
        regs.eflags = saved.eflags;
        self.tgt()?.set_regs(&regs)?;
        self.regs = Some(regs);
        self.trace_browse = None;
        Ok(())
    }

    fn trace_view(&mut self, index: usize) -> Result<String> {
        let saved = self
            .trace_saved
            .get(index)
            .cloned()
            .ok_or_else(|| err(format!("no trace row {index}")))?;
        self.trace_browse = Some(index);
        Ok(format!(
            "trace row {index}  rip {:#x}  rax {:#x}  rbx {:#x}  rcx {:#x}  rdx {:#x}  rsi {:#x}  rdi {:#x}  rbp {:#x}  rsp {:#x}",
            saved.rip, saved.rax, saved.rbx, saved.rcx, saved.rdx, saved.rsi, saved.rdi, saved.rbp, saved.rsp
        ))
    }

    /// User `bp` / `bplog` / `bpo`. An existing software breakpoint at this
    /// address keeps its hit count and takes the new condition and log action.
    fn place_soft(
        &mut self,
        addr: u64,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
        once: bool,
    ) -> Result<()> {
        if let Some(bp) = self
            .bps
            .iter_mut()
            .find(|b| b.addr == addr && b.kind == Kind::Soft && !b.temporary)
        {
            bp.condition = condition;
            bp.log_only = log_only;
            bp.log_text = log_text;
            bp.log_args = false;
            bp.log_ret = false;
            bp.once = once;
            return Ok(());
        }
        self.add_soft(addr, condition, log_only, log_text, false, once)
    }

    fn add_soft(&mut self, addr: u64, condition: Option<String>, log_only: bool, log_text: Option<String>, temporary: bool, once: bool) -> Result<()> {
        if self.bps.iter().any(|b| b.addr == addr && b.kind == Kind::Soft) {
            return Ok(());
        }
        let mut original = [0u8; 1];
        self.read_raw(addr, &mut original)?;
        self.bps.push(Bp {
            addr,
            kind: Kind::Soft,
            len: 1,
            enabled: true,
            armed: false,
            original: original[0],
            condition,
            log_only,
            log_text,
            log_args: false,
            log_ret: false,
            temporary,
            once,
            hits: 0,
            cap: 0,
        });
        self.arm_soft(addr)?;
        Ok(())
    }

    fn arm_soft(&mut self, addr: u64) -> Result<()> {
        let Some(bp) = self.bps.iter_mut().find(|b| b.kind == Kind::Soft && b.addr == addr && b.enabled) else {
            return Ok(());
        };
        if bp.armed {
            return Ok(());
        }
        let original = bp.original;
        bp.armed = true;
        let _ = original;
        self.write_raw(addr, &[0xcc])?;
        Ok(())
    }

    fn disarm(&mut self, addr: u64) -> Result<()> {
        let Some(bp) = self.bps.iter_mut().find(|b| b.kind == Kind::Soft && b.addr == addr) else {
            return Ok(());
        };
        let byte = bp.original;
        bp.armed = false;
        self.write_raw(addr, &[byte])?;
        Ok(())
    }

    fn arm_until(&mut self, addr: u64) -> Result<()> {
        self.until = Some(addr);
        if !self.bps.iter().any(|b| b.addr == addr && b.kind == Kind::Soft) {
            self.add_soft(addr, None, false, None, true, false)?;
        }
        Ok(())
    }

    fn drop_until(&mut self) {
        let Some(addr) = self.until.take() else { return };
        let restore: Vec<(u64, u8)> = self
            .bps
            .iter()
            .filter(|b| b.temporary && b.addr == addr && b.armed)
            .map(|b| (b.addr, b.original))
            .collect();
        for (a, byte) in restore {
            let _ = self.write_raw(a, &[byte]);
        }
        self.bps.retain(|b| !(b.temporary && b.addr == addr));
    }

    fn remove_at(&mut self, addr: u64) -> Result<()> {
        let doomed: Vec<Bp> = self.bps.iter().filter(|b| b.addr == addr).cloned().collect();
        for bp in &doomed {
            if bp.kind == Kind::Soft && bp.armed {
                let _ = self.write_raw(bp.addr, &[bp.original]);
            }
        }
        self.bps.retain(|b| b.addr != addr);
        self.sync_hw()?;
        self.sync_pages()?;
        Ok(())
    }

    fn set_enabled(&mut self, addr: u64, enabled: bool) -> Result<()> {
        let any = self.bps.iter().any(|b| b.addr == addr && !b.temporary);
        if !any {
            return Err(err(format!("no breakpoint at {addr:#x}")));
        }
        if !enabled {
            let bytes: Vec<(u64, u8)> = self
                .bps
                .iter()
                .filter(|b| b.addr == addr && b.kind == Kind::Soft && b.armed)
                .map(|b| (b.addr, b.original))
                .collect();
            for (a, byte) in bytes {
                let _ = self.write_raw(a, &[byte]);
            }
        }
        for bp in &mut self.bps {
            if bp.addr == addr && !bp.temporary {
                bp.enabled = enabled;
                if !enabled && bp.kind == Kind::Soft {
                    bp.armed = false;
                }
            }
        }
        if enabled {
            self.arm_soft(addr)?;
        }
        self.sync_hw()?;
        self.sync_pages()?;
        Ok(())
    }

    fn user_bp_addrs(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self
            .bps
            .iter()
            .filter(|bp| !bp.temporary)
            .map(|bp| bp.addr)
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
    }

    fn set_all_enabled(&mut self, enabled: bool) -> Result<usize> {
        let addrs = self.user_bp_addrs();
        for addr in &addrs {
            self.set_enabled(*addr, enabled)?;
        }
        Ok(addrs.len())
    }

    fn clear_user_bps(&mut self) -> Result<usize> {
        let addrs = self.user_bp_addrs();
        for addr in &addrs {
            self.remove_at(*addr)?;
        }
        Ok(addrs.len())
    }

    fn freezes_set(&mut self, addr: u64, bytes: Vec<u8>) {
        if let Some(slot) = self.freezes.iter_mut().find(|f| f.0 == addr) {
            slot.1 = bytes;
        } else {
            self.freezes.push((addr, bytes));
        }
    }

    fn restore_patches(&mut self) -> Result<usize> {
        let patches = std::mem::take(&mut self.patches);
        let n = patches.len();
        for patch in patches.into_iter().rev() {
            self.write_bytes(patch.addr, &patch.original, false)?;
        }
        Ok(n)
    }

    fn restore_patch(&mut self, addr: u64) -> Result<()> {
        let Some(index) = self.patches.iter().rposition(|patch| patch.addr == addr) else {
            return Err(err(format!("no patch at {addr:#x}")));
        };
        // Later patches stored the bytes that were live after this one. Peel
        // them and this patch, then write the later patches again.
        let peel: Vec<(u64, Vec<u8>)> = self.patches[index..]
            .iter()
            .rev()
            .map(|patch| (patch.addr, patch.original.clone()))
            .collect();
        for (at, original) in peel {
            self.write_bytes(at, &original, false)?;
        }
        self.patches.remove(index);
        for i in index..self.patches.len() {
            let at = self.patches[i].addr;
            let len = self.patches[i].current.len();
            let original = self.read_vec(at, len)?;
            let current = self.patches[i].current.clone();
            self.patches[i].original = original;
            self.write_bytes(at, &current, false)?;
        }
        Ok(())
    }

    fn only_thread(&mut self, tid: i32) -> Result<()> {
        self.tgt()?.cont_only(tid)?;
        self.log_line(format!("only thread {tid} is running"));
        Ok(())
    }

    fn need_stopped(&self) -> Result<()> {
        if self.target.is_none() {
            return Err(err("no process"));
        }
        if self.running {
            return Err(err("pause before changing a thread"));
        }
        Ok(())
    }

    fn suspend_thread(&mut self, tid: i32) -> Result<String> {
        self.need_stopped()?;
        self.tgt()?.set_held(tid, true)?;
        Ok(format!("suspended {tid}"))
    }

    fn resume_thread(&mut self, tid: i32) -> Result<String> {
        self.need_stopped()?;
        if !self.tgt()?.is_held(tid) {
            return Err(err(format!("thread {tid} is not suspended")));
        }
        self.tgt()?.set_held(tid, false)?;
        Ok(format!("resumed {tid}"))
    }

    fn kill_thread(&mut self, tid: i32) -> Result<String> {
        self.need_stopped()?;
        self.tgt()?.exit_thread(tid)?;
        let current = self.tgt()?.current();
        let _ = self.tgt()?.set_current(current);
        self.capture()?;
        Ok(format!("ended thread {tid}"))
    }

    fn set_thread_priority(&mut self, tid: i32, nice: i32) -> Result<String> {
        if !(-20..=19).contains(&nice) {
            return Err(err("priority is a nice value from -20 to 19"));
        }
        let pid = self.tgt()?.pid();
        if !self.tgt()?.thread_ids().contains(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        // On Linux the tid is the id setpriority uses for one thread.
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, tid as u32, nice) };
        if rc != 0 {
            return Err(err(format!(
                "setpriority {tid}: {}",
                std::io::Error::last_os_error()
            )));
        }
        let now = task_nice(pid, tid);
        Ok(format!("thread {tid} nice {now}"))
    }

    fn thread_name(&mut self, tid: i32, name: Option<&str>) -> Result<String> {
        let pid = self.tgt()?.pid();
        if !self.tgt()?.thread_ids().contains(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        if let Some(name) = name {
            self.need_stopped()?;
            let name = name.trim();
            if name.is_empty() || name.len() > 15 || name.contains('\0') {
                return Err(err("thread name is 1 to 15 bytes"));
            }
            self.tgt()?.set_comm(tid, name)?;
        }
        Ok(task_name(pid, tid))
    }

    fn set_sig_act(&mut self, sig: i32, act: &str) -> Result<()> {
        let act = match act {
            "stop" => SigAct::Stop,
            "pass" => SigAct::Pass,
            "ignore" => SigAct::Ignore,
            _ => return Err(err("signal <number> stop|pass|ignore")),
        };
        self.sig_act.insert(sig, act);
        Ok(())
    }

    fn signal_policy(&mut self, swallow: bool) -> Result<String> {
        if swallow {
            return Ok(match self.pending_signal.take() {
                Some(sig) => format!("will swallow {}", sig_name(sig)),
                None => "no pending signal".into(),
            });
        }
        if self.pending_signal.is_none() {
            let signo = match &self.last {
                Some(StopInfo {
                    reason: StopReason::Signal { signo, .. },
                    ..
                }) => *signo,
                _ => return Err(err("no signal to pass")),
            };
            self.pending_signal = Some(signo);
        }
        let sig = self.pending_signal.ok_or_else(|| err("no signal to pass"))?;
        Ok(format!("will deliver {}", sig_name(sig)))
    }

    /// Read up to `want` bytes, in pieces that stay under `MAX_READ`.
    /// A failed piece ends the read; the bytes already collected are kept.
    fn read_mapping_bytes(&self, start: u64, want: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut addr = start;
        while buf.len() < want {
            let n = (want - buf.len()).min(crate::error::MAX_READ);
            let mut chunk = vec![0u8; n];
            if self.read_raw(addr, &mut chunk).is_err() {
                break;
            }
            buf.extend_from_slice(&chunk);
            addr += n as u64;
        }
        buf
    }

    /// One mapping for a code search. The whole mapping is read unless the
    /// search-wide byte budget is exhausted.
    fn read_search_mapping(&self, region: &Region, scanned: &mut usize) -> Option<Vec<u8>> {
        if *scanned >= MAX_SEARCH_BYTES {
            return None;
        }
        let room = MAX_SEARCH_BYTES - *scanned;
        let want = ((region.end - region.start) as usize).min(room);
        if want == 0 {
            return None;
        }
        let buf = self.read_mapping_bytes(region.start, want);
        *scanned = scanned.saturating_add(buf.len());
        if buf.is_empty() {
            None
        } else {
            Some(buf)
        }
    }

    fn find_asm(&self, query: &str) -> Result<String> {
        let query = query.trim().to_ascii_lowercase();
        if query.is_empty() {
            return Err(err("findasm needs a mnemonic"));
        }
        let mut hits = Vec::new();
        let mut seen = 0usize;
        let mut scanned = 0usize;
        for region in &self.maps {
            if !code_region(region) {
                continue;
            }
            let Some(buf) = self.read_search_mapping(region, &mut scanned) else {
                continue;
            };
            if buf.is_empty() {
                continue;
            }
            let cap = buf.len().max(1);
            for insn in disasm::disassemble(&buf, region.start, cap, 64) {
                seen += 1;
                if seen > MAX_SEARCH_INSNS {
                    break;
                }
                if insn.text.starts_with("db ") {
                    continue;
                }
                let (hay, extra) = self.insn_hay(&insn);
                if asm_match(&hay, &query) {
                    let line = if extra.is_empty() {
                        format!("{:#x}  {}", insn.addr, insn.text)
                    } else {
                        format!("{:#x}  {}  {extra}", insn.addr, insn.text)
                    };
                    hits.push(line);
                    if hits.len() >= MAX_SEARCH_HITS {
                        break;
                    }
                }
            }
            if hits.len() >= MAX_SEARCH_HITS || seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                break;
            }
        }
        if hits.is_empty() {
            Ok(format!("no instruction matches {query}"))
        } else {
            Ok(hits.join("\n"))
        }
    }

    fn find_seq(&self, query: &str) -> Result<String> {
        let tokens: Vec<&str> = query.split_whitespace().collect();
        let mut index = 0;
        let mut last_only = false;
        let mut upward: Option<u64> = None;
        let mut ignore = false;
        let mut nojumps = false;
        loop {
            if tokens.get(index) == Some(&"last") {
                last_only = true;
                index += 1;
                continue;
            }
            if tokens.get(index) == Some(&"up") {
                let addr = tokens.get(index + 1).ok_or_else(|| err("findseq up <addr> <insn> ; <insn>"))?;
                upward = Some(self.eval(addr)?);
                index += 2;
                continue;
            }
            if tokens.get(index) == Some(&"ignore") {
                ignore = true;
                index += 1;
                continue;
            }
            if tokens.get(index) == Some(&"nojumps") {
                nojumps = true;
                index += 1;
                continue;
            }
            break;
        }
        let query = tokens.get(index..).unwrap_or(&[]).join(" ");
        let parts: Vec<String> = query
            .split(';')
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() < 2 {
            return Err(err("findseq needs at least two instructions separated by ;"));
        }
        if parts.len() > 8 {
            return Err(err("findseq accepts at most 8 instructions"));
        }
        let jumps = if nojumps {
            self.jump_sources()
        } else {
            HashMap::new()
        };
        let mut hits = Vec::new();
        let mut chosen: Option<(u64, String)> = None;
        let mut seen = 0usize;
        let mut scanned = 0usize;
        for region in &self.maps {
            if !code_region(region) {
                continue;
            }
            let Some(buf) = self.read_search_mapping(region, &mut scanned) else {
                continue;
            };
            if buf.is_empty() {
                continue;
            }
            let cap = buf.len().max(1);
            for insn in disasm::disassemble(&buf, region.start, cap, 64) {
                seen += 1;
                if seen > MAX_SEARCH_INSNS {
                    break;
                }
                if insn.text.starts_with("db ") {
                    continue;
                }
                if let Some((row, end)) = self.match_seq(&buf, region.start, &insn, &parts, ignore) {
                    if nojumps && outside_jump_lands(&jumps, insn.addr, end) {
                        continue;
                    }
                    if let Some(addr) = row_addr(&row) {
                        let take = if last_only {
                            chosen.as_ref().is_none_or(|(prev, _)| addr > *prev)
                        } else if let Some(start) = upward {
                            addr <= start && chosen.as_ref().is_none_or(|(prev, _)| addr > *prev)
                        } else {
                            false
                        };
                        if last_only || upward.is_some() {
                            if take {
                                chosen = Some((addr, row));
                            }
                            continue;
                        }
                    }
                    hits.push(row);
                    if hits.len() >= MAX_SEARCH_HITS {
                        break;
                    }
                }
            }
            // `last` and `up` still walk every mapping so a later prologue can win.
            if last_only || upward.is_some() {
                if seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                    break;
                }
                continue;
            }
            if hits.len() >= MAX_SEARCH_HITS || seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                break;
            }
        }
        if let Some((_, row)) = chosen {
            hits.clear();
            hits.push(row);
        }
        if hits.is_empty() {
            Ok(format!("no sequence matches {}", parts.join(" ; ")))
        } else {
            Ok(hits.join("\n"))
        }
    }

    /// Match `parts` from `first`. Adjacent instructions match as before. If the
    /// next decode is not the next part, one byte is skipped and decoding tries again.
    /// `ignore` also skips whole intervening instructions that leave the sequence's
    /// bound or named registers and flags alone, up to `MAX_SEQ_SKIP` in one gap.
    /// The second value is the address after the last matched instruction.
    fn match_seq(
        &self,
        buf: &[u8],
        base: u64,
        first: &disasm::Decoded,
        parts: &[String],
        ignore: bool,
    ) -> Option<(String, u64)> {
        let (hay, extra) = self.insn_hay(first);
        let mut binds = DepBind::new();
        if !asm_match_bind(&hay, &parts[0], &mut binds) {
            return None;
        }
        let mut pieces = vec![seq_text(&first.text, &extra)];
        let mut cursor = first.next;
        let mut skipped = false;
        for (offset, part) in parts[1..].iter().enumerate() {
            let mut gap = 0usize;
            loop {
                let insn = decode_at(buf, base, cursor)?;
                let (hay, extra) = self.insn_hay(&insn);
                let before = binds.clone();
                if asm_match_bind(&hay, part, &mut binds) {
                    pieces.push(seq_text(&insn.text, &extra));
                    cursor = insn.next;
                    break;
                }
                binds = before;
                if ignore && gap < MAX_SEQ_SKIP && seq_can_skip(&insn, parts, offset + 1, &binds) {
                    pieces.push(format!("skip {}", seq_text(&insn.text, &extra)));
                    cursor = insn.next;
                    gap += 1;
                    continue;
                }
                if skipped {
                    return None;
                }
                let off = (cursor - base) as usize;
                let byte = *buf.get(off)?;
                let insn = decode_at(buf, base, cursor.wrapping_add(1))?;
                let (hay, extra) = self.insn_hay(&insn);
                if !asm_match_bind(&hay, part, &mut binds) {
                    return None;
                }
                skipped = true;
                pieces.push(format!("skip {byte:02x}"));
                pieces.push(seq_text(&insn.text, &extra));
                cursor = insn.next;
                break;
            }
        }
        Some((format!("{:#x}  {}", first.addr, pieces.join(" ; ")), cursor))
    }

    /// Direct jump and conditional-jump sources, keyed by target.
    fn jump_sources(&self) -> HashMap<u64, Vec<u64>> {
        let mut jumps: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut seen = 0usize;
        let mut scanned = 0usize;
        for region in &self.maps {
            if !code_region(region) {
                continue;
            }
            let Some(buf) = self.read_search_mapping(region, &mut scanned) else {
                continue;
            };
            if buf.is_empty() {
                continue;
            }
            let cap = buf.len().max(1);
            for insn in disasm::disassemble(&buf, region.start, cap, 64) {
                seen += 1;
                if seen > MAX_SEARCH_INSNS {
                    return jumps;
                }
                if insn.text.starts_with("db ") {
                    continue;
                }
                if !matches!(insn.flow, Flow::Branch | Flow::Cond) {
                    continue;
                }
                let Some(target) = insn.target else {
                    continue;
                };
                jumps.entry(target).or_default().push(insn.addr);
            }
            if seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                break;
            }
        }
        jumps
    }

    fn find_const(&self, query: &str) -> Result<String> {
        let query = query.trim();
        if query.is_empty() {
            return Err(err("findconst needs a number"));
        }
        let want = self.eval(query)?;
        let mut hits = Vec::new();
        let mut seen = 0usize;
        let mut scanned = 0usize;
        for region in &self.maps {
            if !code_region(region) {
                continue;
            }
            let Some(buf) = self.read_search_mapping(region, &mut scanned) else {
                continue;
            };
            if buf.is_empty() {
                continue;
            }
            let cap = buf.len().max(1);
            for insn in disasm::disassemble(&buf, region.start, cap, 64) {
                seen += 1;
                if seen > MAX_SEARCH_INSNS {
                    break;
                }
                if insn.text.starts_with("db ") {
                    continue;
                }
                if disasm::constants(&insn.bytes, insn.addr).contains(&want) {
                    hits.push(format!("{:#x}  {}", insn.addr, insn.text));
                    if hits.len() >= MAX_SEARCH_HITS {
                        break;
                    }
                }
            }
            if hits.len() >= MAX_SEARCH_HITS || seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                break;
            }
        }
        if hits.is_empty() {
            Ok(format!("no instruction contains {want:#x}"))
        } else {
            Ok(hits.join("\n"))
        }
    }

    fn find_inter(&self, query: &str) -> Result<String> {
        let query = query.trim().to_ascii_lowercase();
        let main = self.program_module();
        let mut hits = Vec::new();
        let mut seen = 0usize;
        let mut scanned = 0usize;
        for region in &self.maps {
            if !code_region(region) {
                continue;
            }
            let Some(buf) = self.read_search_mapping(region, &mut scanned) else {
                continue;
            };
            if buf.is_empty() {
                continue;
            }
            let cap = buf.len().max(1);
            for insn in disasm::disassemble(&buf, region.start, cap, 64) {
                seen += 1;
                if seen > MAX_SEARCH_INSNS {
                    break;
                }
                if insn.flow != Flow::Call {
                    continue;
                }
                if let Some(module) = main {
                    if !module.contains(insn.addr) {
                        continue;
                    }
                }
                let Some(name) = self.call_import(&insn) else { continue };
                if !query.is_empty() && !name.to_ascii_lowercase().contains(&query) {
                    continue;
                }
                hits.push(format!("{:#x}  {}  {name}", insn.addr, insn.text));
                if hits.len() >= MAX_SEARCH_HITS {
                    break;
                }
            }
            if hits.len() >= MAX_SEARCH_HITS || seen > MAX_SEARCH_INSNS || scanned >= MAX_SEARCH_BYTES {
                break;
            }
        }
        if hits.is_empty() {
            Ok(if query.is_empty() {
                "no intermodular calls".into()
            } else {
                format!("no intermodular call matches {query}")
            })
        } else {
            Ok(hits.join("\n"))
        }
    }

    fn insn_hay(&self, insn: &disasm::Decoded) -> (String, String) {
        let mut hay = insn.text.to_ascii_lowercase();
        let mut extra = String::new();
        if insn.flow == Flow::Call {
            let name = self.call_import(insn).unwrap_or_else(|| {
                insn.target
                    .map(|target| self.name_of(target))
                    .unwrap_or_default()
            });
            if !name.is_empty() {
                hay.push(' ');
                hay.push_str(&name.to_ascii_lowercase());
                if !insn.text.to_ascii_lowercase().contains(&name.to_ascii_lowercase()) {
                    extra = name;
                }
            }
        }
        (hay, extra)
    }

    fn search_mem(&self, needle: &[u8], limit: usize) -> Result<Vec<u64>> {
        let pattern = Pattern {
            bytes: needle.iter().copied().map(Some).collect(),
        };
        self.search_pattern(&pattern, limit, None)
    }

    fn find_pattern(&mut self, pattern: Pattern, limit: usize, resume: bool) -> Result<Vec<u64>> {
        let after = if resume {
            self.last_find.as_ref().and_then(|prev| prev.last)
        } else {
            None
        };
        let found = self.search_pattern(&pattern, limit, after)?;
        let last = found.last().copied().or(after);
        self.last_find = Some(LastFind { pattern, last });
        Ok(found)
    }

    fn search_pattern(&self, pattern: &Pattern, limit: usize, after: Option<u64>) -> Result<Vec<u64>> {
        if pattern.bytes.is_empty() {
            return Err(err("empty search"));
        }
        if pattern.bytes.len() > 256 {
            return Err(err("search pattern is longer than 256 bytes"));
        }
        let limit = limit.max(1);
        let needle_len = pattern.bytes.len();
        let overlap = needle_len - 1;
        let mut found = Vec::new();
        for region in &self.maps {
            if !region.readable {
                continue;
            }
            if region.path.contains("[vvar]")
                || region.path.contains("[vdso]")
                || region.path.contains("[vsyscall]")
            {
                continue;
            }
            if after.is_some_and(|prev| region.end <= prev.saturating_add(1)) {
                continue;
            }
            let mut addr = region.start;
            let mut carry = Vec::new();
            while addr < region.end && found.len() < limit {
                let chunk = ((region.end - addr) as usize).min(64 * 1024);
                let mut buf = vec![0u8; chunk];
                if self.read_raw(addr, &mut buf).is_err() {
                    carry.clear();
                    addr += chunk as u64;
                    continue;
                }
                let mut window = std::mem::take(&mut carry);
                let carry_len = window.len();
                window.extend_from_slice(&buf);
                let base = addr - carry_len as u64;
                let mut i = 0;
                while i + needle_len <= window.len() {
                    let hit = base + i as u64;
                    if after.is_none_or(|prev| hit > prev) && pattern.hits_at(&window, i) {
                        found.push(hit);
                        if found.len() >= limit {
                            break;
                        }
                    }
                    i += 1;
                }
                carry = if window.len() > overlap {
                    window[window.len() - overlap..].to_vec()
                } else {
                    window
                };
                addr += chunk as u64;
            }
            if found.len() >= limit {
                break;
            }
        }
        Ok(found)
    }

    fn sync_hw(&mut self) -> Result<()> {
        let slots = self.hw_slots();
        if let Some(target) = self.target.as_mut() {
            target.set_hw(&slots)?;
        }
        Ok(())
    }

    fn hw_slots(&self) -> Vec<HwSlot> {
        self.bps
            .iter()
            .filter(|b| b.enabled && b.kind.is_hw())
            .map(|b| HwSlot {
                addr: b.addr,
                cond: match b.kind {
                    Kind::HwExec => 0,
                    Kind::HwWrite => 1,
                    _ => 3,
                },
                len: b.len as u8,
            })
            .collect()
    }

    fn add_hw(
        &mut self,
        addr: u64,
        kind: Kind,
        len: u64,
        cap: u32,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
    ) -> Result<()> {
        if let Some(bp) = self
            .bps
            .iter_mut()
            .find(|b| b.addr == addr && b.kind == kind && b.cap == cap)
        {
            bp.len = len;
            bp.enabled = true;
            bp.condition = condition;
            bp.log_only = log_only;
            bp.log_text = log_text;
            bp.log_args = false;
            bp.log_ret = false;
            return self.sync_hw();
        }
        if self.hw_slots().len() >= 4 && !self.bps.iter().any(|b| b.addr == addr && b.kind == kind) {
            return Err(err("only 4 hardware breakpoints fit in DR0-DR3"));
        }
        self.bps.retain(|b| !(b.addr == addr && b.kind == kind));
        self.bps.push(Bp {
            addr,
            kind,
            len,
            enabled: true,
            armed: true,
            original: 0,
            condition,
            log_only,
            log_text,
            log_args: false,
            log_ret: false,
            temporary: false,
            once: false,
            hits: 0,
            cap,
        });
        self.sync_hw()
    }

    fn insn_ending_at(&self, rip: u64) -> Option<(u64, String)> {
        let back = 15u64.min(rip);
        if back == 0 {
            return None;
        }
        let start = rip - back;
        let bytes = self.read_vec(start, back as usize).ok()?;
        let mut best: Option<(u64, String, usize)> = None;
        for off in 0..bytes.len() {
            let addr = start + off as u64;
            let decoded = disasm::disassemble(&bytes[off..], addr, 1, 64);
            let Some(insn) = decoded.first() else { continue };
            if insn.next == rip && insn.len > 0 {
                let replace = best.as_ref().is_none_or(|(_, _, len)| insn.len > *len);
                if replace {
                    best = Some((addr, insn.text.clone(), insn.len));
                }
            }
        }
        best.map(|(addr, text, _)| (addr, text))
    }

    fn map_alloc(&mut self, len: u64) -> Result<u64> {
        let len = (len.max(0x1000).min(1 << 20) + 0xfff) & !0xfff;
        let prot = 1 | 2;
        let flags = 0x22u64;
        let addr = self.tgt()?.remote_syscall(9, [0, len, prot, flags, u64::MAX, 0])?;
        let _ = self.refresh();
        Ok(addr)
    }

    fn map_prot(&mut self, addr: u64, spec: &str) -> Result<()> {
        let prot = prot_bits(spec)?;
        let _ = self.refresh();
        let (page, len) = if let Some(region) = self.maps.iter().find(|r| r.contains(addr)) {
            (region.start, region.end - region.start)
        } else {
            (addr & !0xfff, 0x1000)
        };
        self.tgt()?.remote_mprotect(page, len, prot)?;
        let _ = self.refresh();
        Ok(())
    }

    fn start_thread(&mut self, start: u64) -> Result<i32> {
        let _ = self.refresh();
        let func = self
            .modules
            .iter()
            .flat_map(|module| module.symbols.iter())
            .find(|sym| sym.name == "pthread_create" || sym.name.starts_with("pthread_create@"))
            .map(|sym| sym.addr)
            .ok_or_else(|| err("pthread_create is not loaded"))?;
        let page = start & !0xfff;
        let pad = page + 0x20;
        if pad == start {
            return Err(err("leave 0x20 bytes at the start of the page for the call return"));
        }
        self.write_bytes(pad, &[0x90], false)?;
        let saved = self.regs.clone().ok_or_else(|| err("no registers"))?;
        let before: HashSet<i32> = self.tgt()?.thread_ids().into_iter().collect();
        self.add_soft(pad, None, false, None, false, false)?;
        // Function entry wants [rsp] to be the return address and rsp == 8 (mod 16).
        let mut rsp = saved.rsp.saturating_sub(256) & !0xf;
        rsp = rsp.saturating_sub(8);
        self.write_bytes(rsp, &pad.to_le_bytes(), false)?;
        let mut next = saved.clone();
        next.rip = func;
        next.rsp = rsp;
        next.rdi = page + 0x40;
        next.rsi = 0;
        next.rdx = start;
        next.rcx = 0;
        next.r8 = 0;
        next.r9 = 0;
        self.tgt()?.set_regs(&next)?;
        self.regs = Some(next);
        self.start_run()?;
        self.running = true;
        let stop = self.wait_loop()?;
        let result = self.regs.as_ref().map(|regs| regs.rax).unwrap_or(1);
        self.tgt()?.set_regs(&saved)?;
        self.regs = Some(saved);
        let _ = self.remove_at(pad);
        if stop.rip != pad {
            return Err(err(format!(
                "pthread_create stopped at {:#x} {}",
                stop.rip,
                reason_text(&stop.reason)
            )));
        }
        if result != 0 {
            return Err(err(format!("pthread_create returned {result}")));
        }
        let new_tid = self
            .tgt()?
            .thread_ids()
            .into_iter()
            .find(|tid| !before.contains(tid))
            .ok_or_else(|| err("pthread_create returned 0 but no new thread is listed"))?;
        self.add_soft(start, None, false, None, false, false)?;
        self.tgt()?.cont_only(new_tid)?;
        let mut reached = false;
        for _ in 0..10000 {
            if let Some(stop) = self.tgt()?.wait(false)? {
                if stop.tid == new_tid {
                    reached = true;
                    break;
                }
            }
        }
        self.tgt()?.set_current(new_tid)?;
        self.capture()?;
        let rip = self.rip().unwrap_or(0);
        if rip == start.wrapping_add(1) {
            let mut regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
            regs.rip = start;
            self.tgt()?.set_regs(&regs)?;
            self.regs = Some(regs);
        }
        let _ = self.remove_at(start);
        self.running = false;
        if !reached || (rip != start && rip != start.wrapping_add(1)) {
            return Err(err(format!("new thread stopped at {rip:#x}, not the stub {start:#x}")));
        }
        Ok(new_tid)
    }

    /// Start the library host with `path`, run until the library is mapped, and list its exports.
    fn load_library(&mut self, path: &Path) -> Result<String> {
        if self.target.is_some() && !self.dead {
            return Err(err("kill or detach before loading a library"));
        }
        if self.dead {
            self.target = None;
            self.reset_run();
        }
        let lib = resolve_library(path)?;
        symbols::check_elf(&lib)?;
        let host = loadlib_host()?;
        let saved_pause = self.first_pause;
        self.first_pause = FirstPause::Loader;
        let launched = self.launch_program(&host, &[lib.display().to_string()], true);
        self.first_pause = saved_pause;
        let stop = launched?;
        let ready = symbols::find_name(&self.modules, "oliver_loadlib_ready")
            .ok_or_else(|| err("library loader has no ready symbol"))?;
        let stop = self.stop_at_address(stop, ready)?;
        if matches!(stop.reason, StopReason::Exit { .. } | StopReason::Signal { .. })
            || self.dead
        {
            return Err(err(format!(
                "library did not load ({})",
                reason_text(&stop.reason)
            )));
        }
        let rip = self.rip().unwrap_or(stop.rip);
        if rip != ready {
            return Err(err(format!(
                "library load stopped at {rip:#x} ({})",
                reason_text(&stop.reason)
            )));
        }
        let _ = self.refresh();
        let module = self
            .modules
            .iter()
            .find(|module| symbols::path_matches_map(&module.name, &lib))
            .ok_or_else(|| err(format!("{} is not mapped", lib.display())))?;
        let short = module.short();
        let name = module.name.clone();
        let exports = self.exports_text(Some(&name));
        Ok(format!("loaded {short}\n{exports}"))
    }

    /// Run `addr` on the current thread. Integer arguments follow the SysV AMD64 convention.
    fn call_function(&mut self, addr: u64, args: &[u64]) -> Result<String> {
        if self.running {
            return Err(err("already running"));
        }
        if args.len() > 16 {
            return Err(err("call takes at most 16 arguments"));
        }
        let saved = self.regs.clone().ok_or_else(|| err("no registers"))?;
        let pad = self.call_return_pad()?;
        self.add_soft(pad, None, false, None, true, false)?;
        let prepared = self.prepare_call(addr, args, pad, &saved);
        if let Err(e) = prepared {
            let _ = self.drop_call_pad(pad);
            let _ = self.restore_regs(&saved);
            return Err(e);
        }
        if let Err(e) = self.start_run() {
            let _ = self.drop_call_pad(pad);
            let _ = self.restore_regs(&saved);
            return Err(e);
        }
        self.running = true;
        let stop = self.wait_loop()?;
        let rip = self.rip().unwrap_or(stop.rip);
        let returned = !self.dead && (rip == pad || rip == pad.wrapping_add(1));
        let rax = self.regs.as_ref().map(|regs| regs.rax).unwrap_or(0);
        let _ = self.drop_call_pad(pad);
        if !returned {
            return Err(err(format!(
                "call stopped at {rip:#x} ({})",
                reason_text(&stop.reason)
            )));
        }
        self.restore_regs(&saved)?;
        self.running = false;
        Ok(format!("returned {rax:#x}"))
    }

    fn prepare_call(&mut self, addr: u64, args: &[u64], pad: u64, saved: &crate::model::RegSet) -> Result<()> {
        let extra = args.len().saturating_sub(6) as u64;
        let mut rsp = saved.rsp.saturating_sub(256 + extra.saturating_mul(8)) & !0xf;
        // Function entry wants [rsp] as the return address and rsp ≡ 8 (mod 16).
        if rsp % 16 == 0 {
            rsp = rsp.saturating_sub(8);
        }
        self.write_bytes(rsp, &pad.to_le_bytes(), false)?;
        for (i, arg) in args.iter().skip(6).enumerate() {
            let slot = rsp + 8 + (i as u64) * 8;
            self.write_bytes(slot, &arg.to_le_bytes(), false)?;
        }
        let mut next = saved.clone();
        next.rip = addr;
        next.rsp = rsp;
        next.rdi = args.first().copied().unwrap_or(0);
        next.rsi = args.get(1).copied().unwrap_or(0);
        next.rdx = args.get(2).copied().unwrap_or(0);
        next.rcx = args.get(3).copied().unwrap_or(0);
        next.r8 = args.get(4).copied().unwrap_or(0);
        next.r9 = args.get(5).copied().unwrap_or(0);
        self.tgt()?.set_regs(&next)?;
        self.regs = Some(next);
        Ok(())
    }

    fn call_return_pad(&mut self) -> Result<u64> {
        if let Some(page) = self.call_scratch {
            if self.maps.iter().any(|region| region.contains(page)) {
                return Ok(page + 0x20);
            }
        }
        let page = self.map_alloc(0x1000)?;
        self.map_prot(page, "rwx")?;
        self.call_scratch = Some(page);
        Ok(page + 0x20)
    }

    fn drop_call_pad(&mut self, pad: u64) -> Result<()> {
        self.bps.retain(|bp| !(bp.temporary && bp.addr == pad));
        if let Ok(mut original) = self.read_vec(pad, 1) {
            if original.first() == Some(&0xcc) {
                original[0] = 0x90;
                let _ = self.write_raw(pad, &original);
            }
        }
        Ok(())
    }

    fn restore_regs(&mut self, saved: &crate::model::RegSet) -> Result<()> {
        self.tgt()?.set_regs(saved)?;
        self.regs = Some(saved.clone());
        Ok(())
    }

    fn set_speed(&mut self, factor: f64) -> Result<String> {
        if !(0.1..=100.0).contains(&factor) {
            return Err(err("speed factor is between 0.1 and 100"));
        }
        if let Some(site) = self.speed_site.take() {
            let _ = self.remove_at(site);
        }
        self.speed_wait = None;
        self.speed_real = None;
        self.speed_shown = None;
        self.speed_factor = factor;
        if factor == 1.0 {
            return Ok("speed 1".into());
        }
        let _ = self.refresh();
        let site = self
            .modules
            .iter()
            .flat_map(|module| module.symbols.iter())
            .find(|sym| sym.name == "clock_gettime" || sym.name.starts_with("clock_gettime@"))
            .map(|sym| sym.addr)
            .ok_or_else(|| err("clock_gettime is not loaded"))?;
        self.speed_site = Some(site);
        self.add_soft(site, None, false, None, false, false)?;
        Ok(format!("speed {factor}"))
    }

    fn enter_speed(&mut self) -> Result<Option<StopInfo>> {
        if self.speed_wait.is_some() {
            self.start_run()?;
            self.running = true;
            return Ok(None);
        }
        let regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
        // CLOCK_REALTIME is 0. CLOCK_MONOTONIC is 1. Other clocks stay as the kernel wrote them.
        if regs.rdi > 1 {
            self.start_run()?;
            self.running = true;
            return Ok(None);
        }
        let mut buf = [0u8; 8];
        self.read_raw(regs.rsp, &mut buf)?;
        let ret = u64::from_le_bytes(buf);
        self.speed_wait = Some((ret, regs.rsi));
        self.add_soft(ret, None, false, None, true, false)?;
        self.start_run()?;
        self.running = true;
        Ok(None)
    }

    fn leave_speed(&mut self) -> Result<Option<StopInfo>> {
        let Some((ret, ts)) = self.speed_wait.take() else {
            self.start_run()?;
            self.running = true;
            return Ok(None);
        };
        let mut buf = [0u8; 16];
        if self.read_raw(ts, &mut buf).is_ok() {
            let sec = i64::from_le_bytes(buf[0..8].try_into().unwrap());
            let nsec = i64::from_le_bytes(buf[8..16].try_into().unwrap());
            let real = sec as i128 * 1_000_000_000 + nsec as i128;
            let shown = if let (Some(base_real), Some(base_shown)) = (self.speed_real, self.speed_shown) {
                let delta = (real - base_real) as f64 * self.speed_factor;
                base_shown + delta as i128
            } else {
                self.speed_real = Some(real);
                self.speed_shown = Some(real);
                real
            };
            let mut sec = (shown / 1_000_000_000) as i64;
            let mut nsec = (shown % 1_000_000_000) as i64;
            if nsec < 0 {
                sec -= 1;
                nsec += 1_000_000_000;
            }
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&sec.to_le_bytes());
            out[8..].copy_from_slice(&nsec.to_le_bytes());
            let _ = self.write_raw(ts, &out);
        }
        let _ = self.disarm(ret);
        self.bps.retain(|bp| !(bp.temporary && bp.addr == ret));
        self.start_run()?;
        self.running = true;
        Ok(None)
    }

    fn table_add(&mut self, name: &str, addr: u64, ty: &str, value: u64) -> Result<String> {
        let ty = ty.to_ascii_lowercase();
        if !matches!(ty.as_str(), "u8" | "u16" | "u32" | "u64") {
            return Err(err("type is u8, u16, u32, or u64"));
        }
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(err("table name is one word"));
        }
        let _ = self.refresh();
        let loc = self.loc(addr);
        self.table.retain(|row| row.name != name);
        self.table.push(CheatEntry { name: name.to_string(), loc: loc.clone(), ty: ty.clone(), value });
        Ok(format!("{name} {loc} {ty} {value:#x}"))
    }

    fn table_save(&self, path: &Path) -> Result<()> {
        let mut text = String::new();
        for row in &self.table {
            text.push_str(&format!("{} {} {} {:#x}\n", row.name, row.loc, row.ty, row.value));
        }
        std::fs::write(path, text).map_err(|e| err(e.to_string()))
    }

    fn table_load(&mut self, path: &Path) -> Result<usize> {
        let text = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
        let mut rows = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let name = parts.next().ok_or_else(|| err("table line"))?.to_string();
            let loc = parts.next().ok_or_else(|| err("table line"))?.to_string();
            let ty = parts.next().ok_or_else(|| err("table line"))?.to_ascii_lowercase();
            let value = parse_table_value(parts.next().ok_or_else(|| err("table line"))?)?;
            if !matches!(ty.as_str(), "u8" | "u16" | "u32" | "u64") {
                return Err(err("type is u8, u16, u32, or u64"));
            }
            rows.push(CheatEntry { name, loc, ty, value });
        }
        self.table = rows;
        Ok(self.table.len())
    }

    fn table_apply(&mut self, name: &str) -> Result<u64> {
        let Some(row) = self.table.iter().find(|row| row.name == name) else {
            return Err(err(format!("no table entry {name}")));
        };
        let loc = row.loc.clone();
        let ty = row.ty.clone();
        let value = row.value;
        let _ = self.refresh();
        let addr = symbols::resolve_loc(&self.modules, &loc).ok_or_else(|| err(format!("cannot resolve {loc}")))?;
        let bytes = match ty.as_str() {
            "u8" => (value as u8).to_le_bytes().to_vec(),
            "u16" => (value as u16).to_le_bytes().to_vec(),
            "u32" => (value as u32).to_le_bytes().to_vec(),
            "u64" => value.to_le_bytes().to_vec(),
            _ => return Err(err("type is u8, u16, u32, or u64")),
        };
        self.write_bytes(addr, &bytes, true)?;
        Ok(addr)
    }

    fn add_page(
        &mut self,
        addr: u64,
        len: u64,
        kind: Kind,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
    ) -> Result<()> {
        if len == 0 || len > MAX_MEM_RANGE {
            return Err(err("memory breakpoint length is 1..=1048576"));
        }
        self.refresh()?;
        self.check_page_range(addr, len, kind)?;
        if let Some(bp) = self
            .bps
            .iter_mut()
            .find(|b| b.addr == addr && b.kind == kind)
        {
            bp.len = len;
            bp.enabled = true;
            bp.condition = condition;
            bp.log_only = log_only;
            bp.log_text = log_text;
            bp.log_args = false;
            bp.log_ret = false;
        } else {
            self.bps.push(Bp {
                addr,
                kind,
                len,
                enabled: true,
                armed: true,
                original: 0,
                condition,
                log_only,
                log_text,
                log_args: false,
                log_ret: false,
                temporary: false,
                once: false,
                hits: 0,
                cap: 0,
            });
        }
        self.sync_pages()
    }

    fn check_page_range(&self, addr: u64, len: u64, kind: Kind) -> Result<()> {
        let end = addr
            .checked_add(len - 1)
            .ok_or_else(|| err("memory breakpoint range wraps"))?;
        let mut page = addr & !(PAGE - 1);
        let last = end & !(PAGE - 1);
        loop {
            let region = self
                .maps
                .iter()
                .find(|r| r.start < page + PAGE && r.end > page)
                .ok_or_else(|| err("address is not mapped"))?;
            if kind == Kind::PageExec && !region.executable {
                return Err(err("that page is not executable"));
            }
            if kind.is_page_data() && region.executable {
                return Err(err(
                    "that page is executable. Use a hardware execute breakpoint instead of a page guard.",
                ));
            }
            if page == last {
                break;
            }
            page += PAGE;
        }
        Ok(())
    }

    fn page_exec_at(&self, rip: u64) -> Option<u64> {
        self.bps.iter().find_map(|bp| {
            (bp.enabled && bp.kind == Kind::PageExec && rip >= bp.addr && rip < bp.addr.saturating_add(bp.len))
                .then_some(bp.addr)
        })
    }

    fn page_exec_guarded(&self, rip: u64) -> bool {
        let page = rip & !(PAGE - 1);
        self.guards.iter().any(|g| g.page == page)
            && self.bps.iter().any(|bp| bp.enabled && bp.kind == Kind::PageExec && Self::covers_page(bp, page))
    }

    fn page_data_guarded(&self, fault: u64) -> bool {
        let page = fault & !(PAGE - 1);
        self.guards.iter().any(|g| g.page == page)
            && self
                .bps
                .iter()
                .any(|bp| bp.enabled && bp.kind.is_page_data() && Self::covers_page(bp, page))
    }

    fn page_data_at(&self, fault: u64, rip: u64) -> Option<u64> {
        let spans = self.access_spans(rip, fault);
        self.bps.iter().find_map(|bp| {
            if !(bp.enabled && bp.kind.is_page_data()) {
                return None;
            }
            spans
                .iter()
                .any(|&(at, len)| disasm::ranges_overlap(at, len, bp.addr, bp.len))
                .then_some(bp.addr)
        })
    }

    fn access_spans(&self, rip: u64, fault: u64) -> Vec<(u64, u64)> {
        let mut spans = vec![(fault, 1)];
        let Ok(bytes) = self.read_vec(rip, 15) else {
            return spans;
        };
        let regs = self.regs.clone().unwrap_or_default();
        for span in disasm::memory_accesses(&bytes, rip, |name| regs.get(name)) {
            if !spans.contains(&span) {
                spans.push(span);
            }
        }
        spans
    }

    fn covers_page(bp: &Bp, page: u64) -> bool {
        let end = bp.addr.saturating_add(bp.len.max(1));
        bp.addr < page + PAGE && end > page
    }

    /// Step an instruction that faulted on a guarded code page outside the watched range.
    /// If that step lands inside the range, stop there.
    fn pass_exec_miss(&mut self, at: u64) -> Result<Option<StopInfo>> {
        self.relax_guard(at)?;
        let stepped = self.step_sync();
        self.restrict_guard(at)?;
        let raw = stepped?;
        let stepped_ok = self.stepped_through(&raw)?;
        self.clear_step_state(raw.tid)?;
        self.capture()?;
        self.refresh_stop();
        let rip = self.rip()?;
        if let Some(addr) = self.page_exec_at(rip) {
            let stop = self.consider(addr, 0)?;
            if stop.is_some() {
                self.source_left = 0;
                self.record_trace_row();
                self.log_line(format!("page breakpoint at {rip:#x}"));
            }
            return Ok(stop);
        }
        if !stepped_ok {
            self.pending_raw = Some(raw);
        }
        self.resume_passed()?;
        self.running = true;
        Ok(None)
    }

    fn clear_step_state(&mut self, tid: i32) -> Result<()> {
        let _ = self.tgt()?.clear_dr6(tid);
        if let Ok(mut regs) = self.tgt()?.regs() {
            if regs.eflags & 0x100 != 0 {
                regs.eflags &= !0x100;
                let _ = self.tgt()?.set_regs(&regs);
            }
        }
        Ok(())
    }

    /// Finish a guarded access. `hit` is the breakpoint address when the access
    /// overlaps a watched range. A miss steps the access and keeps running.
    fn pass_page_fault(&mut self, at: u64, hit: Option<u64>) -> Result<Option<StopInfo>> {
        self.relax_guard(at)?;
        let stepped = self.step_sync();
        self.restrict_guard(at)?;
        let raw = stepped?;
        let stepped_ok = self.stepped_through(&raw)?;
        self.clear_step_state(raw.tid)?;
        self.capture()?;
        self.refresh_stop();
        if let Some(addr) = hit {
            let stop = self.consider(addr, 0)?;
            if stop.is_some() {
                self.source_left = 0;
                self.record_trace_row();
                self.log_line(format!("page breakpoint at {at:#x}"));
            }
            return Ok(stop);
        }
        if !stepped_ok {
            self.pending_raw = Some(raw);
        }
        self.resume_passed()?;
        self.running = true;
        Ok(None)
    }

    /// True when `raw` is the single step that finished a guarded access.
    /// Relaxing the page runs an injected `mprotect` syscall first. That step
    /// can leave DR6 clear and `si_code` at `TRAP_BRKPT`, so a later user step
    /// is still the finished access unless it is an int3 or a hardware hit.
    fn stepped_through(&self, raw: &RawStop) -> Result<bool> {
        if self.is_plain_step(raw)? {
            return Ok(true);
        }
        let RawKind::Signal(sig) = raw.kind else {
            return Ok(false);
        };
        if sig != libc::SIGTRAP {
            return Ok(false);
        }
        if !self
            .target
            .as_ref()
            .is_some_and(|target| target.step_requested(raw.tid))
        {
            return Ok(false);
        }
        let dr6 = self.target.as_ref().unwrap().dr6(raw.tid).unwrap_or(0);
        if dr6 & 0xF != 0 {
            return Ok(false);
        }
        let rip = self
            .target
            .as_ref()
            .and_then(|target| target.regs().ok())
            .map(|regs| regs.rip)
            .unwrap_or(0);
        Ok(!self.hit_int3(raw.tid, dr6, rip, None))
    }

    fn prepare_page_exec(&mut self) -> Result<()> {
        let rip = self.rip()?;
        if self.page_exec_at(rip).is_some() {
            self.relax_guard(rip)?;
            self.page_exec_hold = Some(rip);
        }
        Ok(())
    }

    fn rearm_page_exec(&mut self) -> Result<()> {
        if let Some(rip) = self.page_exec_hold.take() {
            self.restrict_guard(rip)?;
        }
        Ok(())
    }

    fn relax_guard(&mut self, addr: u64) -> Result<()> {
        let page = addr & !(PAGE - 1);
        if let Some(g) = self.guards.iter().find(|g| g.page == page).map(|g| g.original) {
            self.tgt()?.remote_mprotect(page, PAGE, g)?;
        }
        Ok(())
    }

    fn restrict_guard(&mut self, addr: u64) -> Result<()> {
        let page = addr & !(PAGE - 1);
        if let Some(g) = self.guards.iter().find(|g| g.page == page).map(|g| g.restricted) {
            self.tgt()?.remote_mprotect(page, PAGE, g)?;
        }
        Ok(())
    }

    fn sync_pages(&mut self) -> Result<()> {
        // Read maps for the protection to restore. Do not store them on the
        // session: `refresh` rebuilds the module list only when the cached
        // maps change, and a one-shot breakpoint removes itself before that.
        let maps = self.tgt()?.maps().unwrap_or_else(|_| self.maps.clone());
        let mut wanted: Vec<u64> = Vec::new();
        for bp in self.bps.iter().filter(|b| b.enabled && b.kind.is_page()) {
            let end = bp.addr.saturating_add(bp.len.max(1)).saturating_sub(1);
            let mut page = bp.addr & !(PAGE - 1);
            let last = end & !(PAGE - 1);
            loop {
                if !wanted.contains(&page) {
                    wanted.push(page);
                }
                if page == last {
                    break;
                }
                page += PAGE;
            }
        }
        let old = std::mem::take(&mut self.guards);
        for g in &old {
            if !wanted.contains(&g.page) {
                if let Some(target) = self.target.as_mut() {
                    let _ = target.remote_mprotect(g.page, PAGE, g.original);
                }
            }
        }
        for page in wanted {
            let Some(region) = maps
                .iter()
                .find(|r| r.start < page + PAGE && r.end > page)
                .cloned()
            else {
                continue;
            };
            // A second sync sees the restricted mapping. Keep the protection
            // recorded when the guard was first armed.
            let original = old
                .iter()
                .find(|g| g.page == page)
                .map(|g| g.original)
                .unwrap_or_else(|| region.prot());
            let restricted = self.restrict_prot(page, original);
            self.tgt()?.remote_mprotect(page, PAGE, restricted)?;
            self.guards.push(Guard {
                page,
                original,
                restricted,
            });
        }
        Ok(())
    }

    fn restrict_prot(&self, page: u64, original: i32) -> i32 {
        let mut access = false;
        let mut write = false;
        let mut exec = false;
        for bp in self.bps.iter().filter(|b| b.enabled && b.kind.is_page() && Self::covers_page(b, page)) {
            match bp.kind {
                Kind::PageAccess => access = true,
                Kind::PageWrite => write = true,
                Kind::PageExec => exec = true,
                _ => {}
            }
        }
        if access {
            return 0;
        }
        let mut prot = original;
        if write {
            prot &= !2;
        }
        if exec {
            prot &= !4;
        }
        prot
    }

    fn read_raw(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        self.target.as_ref().ok_or_else(|| err("no process"))?.read_mem(addr, buf)
    }
    fn write_raw(&mut self, addr: u64, buf: &[u8]) -> Result<()> {
        // Keep armed breakpoint bytes intact when a write covers them, then
        // the caller that is planting 0xCC goes through here too. Callers that
        // disarm pass the original byte explicitly.
        self.tgt()?.write_mem(addr, buf)
    }
    fn read_vec(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        if len > crate::error::MAX_READ {
            return Err(err(format!(
                "refusing to read {len} bytes (cap is {})",
                crate::error::MAX_READ
            )));
        }
        let mut buf = vec![0u8; len];
        self.read_raw(addr, &mut buf)?;
        for bp in &self.bps {
            if bp.kind == Kind::Soft && bp.armed && bp.addr >= addr && bp.addr < addr + len as u64 {
                let i = (bp.addr - addr) as usize;
                buf[i] = bp.original;
            }
        }
        Ok(buf)
    }
    fn read_u64(&self, addr: u64) -> Result<u64> {
        let buf = self.read_vec(addr, 8)?;
        Ok(u64::from_le_bytes(buf.try_into().unwrap()))
    }
    fn write_bytes(&mut self, addr: u64, bytes: &[u8], record: bool) -> Result<()> {
        if record {
            if let Ok(old) = self.read_vec(addr, bytes.len()) {
                if let Some(patch) = self.patches.iter_mut().find(|p| p.addr == addr && p.original.len() == bytes.len()) {
                    patch.current = bytes.to_vec();
                } else {
                    self.patches.push(Patch {
                        addr,
                        original: old,
                        current: bytes.to_vec(),
                    });
                }
            }
        }
        self.write_raw(addr, bytes)?;
        for (i, byte) in bytes.iter().enumerate() {
            if let Some(bp) = self.bps.iter_mut().find(|b| b.kind == Kind::Soft && b.addr == addr + i as u64) {
                bp.original = *byte;
                bp.armed = false;
            }
        }
        for bp_addr in self
            .bps
            .iter()
            .filter(|b| b.kind == Kind::Soft && b.enabled && b.addr >= addr && b.addr < addr + bytes.len() as u64)
            .map(|b| b.addr)
            .collect::<Vec<_>>()
        {
            self.arm_soft(bp_addr)?;
        }
        Ok(())
    }

    fn decode_one(&self, addr: u64) -> Result<disasm::Decoded> {
        let bytes = self.read_vec(addr, 15)?;
        disasm::disassemble(&bytes, addr, 1, 64)
            .into_iter()
            .next()
            .ok_or_else(|| err("could not decode"))
    }

    fn follow_target(&self, addr: u64) -> Result<Option<u64>> {
        let insn = self.decode_one(addr)?;
        if let Some(target) = insn.target {
            return Ok(Some(target));
        }
        let reg = |name: &str| self.regs.as_ref().and_then(|regs| regs.get(name));
        if let Some(name) = disasm::register_target(&insn.bytes, addr) {
            if let Some(value) = reg(&name) {
                if value != 0 {
                    return Ok(Some(value));
                }
            }
        }
        let mem = insn
            .mem
            .or_else(|| disasm::memory_address(&insn.bytes, addr, &reg));
        let Some(mem) = mem else {
            return Ok(None);
        };
        if disasm::indirect_memory_branch(&insn.bytes, addr) {
            if let Ok(raw) = self.read_vec(mem, 8) {
                if raw.len() == 8 {
                    let dest = u64::from_le_bytes(raw.try_into().unwrap());
                    if dest != 0 {
                        return Ok(Some(dest));
                    }
                }
            }
        }
        Ok(Some(mem))
    }

    fn prev_insn(&self, addr: u64) -> Result<Option<u64>> {
        if addr == 0 {
            return Ok(None);
        }
        if let Some(start) = self.proven.iter().find_map(|(start, len)| {
            (*start < addr && start.wrapping_add(*len as u64) == addr).then_some(*start)
        }) {
            return Ok(Some(start));
        }
        let back = 15u64.min(addr);
        let base = addr - back;
        let bytes = match self.read_vec(base, back as usize) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        };
        Ok(disasm::previous_start(&bytes, base, addr))
    }

    /// Record an instruction the program actually reached. `link` is set only
    /// when `rip` is the instruction immediately after `prev_exec` (a step or a
    /// trace row). A later breakpoint is not that edge.
    fn note_rip(&mut self, rip: u64, link: bool) {
        if let Some(start) = self.exec_tick.take() {
            if let Some(from) = self.timing_from.take() {
                let spent = start.elapsed().as_nanos();
                let slot = self.exec_time.entry(from).or_insert(0);
                *slot = slot.saturating_add(spent);
            }
        }
        let Ok(decoded) = self.decode_one(rip) else {
            return;
        };
        let len = decoded.len.min(15) as u8;
        if len == 0 {
            return;
        }
        let same = self.prev_exec == Some(rip);
        if self.proven.get(&rip).copied() != Some(len) {
            self.dec_epoch = self.dec_epoch.saturating_add(1);
        }
        self.proven.insert(rip, len);
        if !same {
            let count = self.exec_hits.entry(rip).or_insert(0);
            *count = count.saturating_add(1);
        }
        if link && !same {
            if let Some(prev) = self.prev_exec {
                if let Some(plen) = self.proven.get(&prev).copied() {
                    let sequential = prev.wrapping_add(plen as u64);
                    if rip != sequential {
                        self.add_xref(rip, prev);
                        if self.decode_one(prev).ok().is_some_and(|insn| insn.flow == disasm::Flow::Call) {
                            self.funcs.insert(rip);
                        }
                    }
                }
            }
        }
        if let Some(target) = decoded.target {
            self.add_xref(target, rip);
            if decoded.flow == disasm::Flow::Call {
                self.funcs.insert(target);
            }
        }
        if let Some(mem) = decoded.mem {
            self.add_data_xref(mem, rip);
        }
        self.prev_exec = Some(rip);
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.read_raw(addr, buf).is_ok()
    }

    fn switch_lands(&self, table: &disasm::Switch) -> bool {
        table.cases.iter().all(|addr| self.executable(*addr))
            && table.default_target.is_none_or(|addr| self.executable(addr))
    }

    fn executable(&self, addr: u64) -> bool {
        self.maps.iter().any(|region| region.executable && region.contains(addr))
    }

    fn case_label(&mut self, addr: u64) {
        if self.labels.contains_key(&addr) {
            return;
        }
        if symbols::symbolize(&self.modules, addr).is_some_and(|name| !name.contains('+')) {
            return;
        }
        let name = format!("case_{addr:x}");
        self.set_label(addr, &name);
    }

    fn reanalyze(&mut self, addr: u64, len: u64) -> Result<String> {
        let len = len.clamp(1, 0x10000);
        let bytes = self.read_vec(addr, len as usize)?;
        let end = addr.saturating_add(len);
        for froms in self.xrefs.values_mut() {
            froms.retain(|from| *from < addr || *from >= end);
        }
        self.xrefs.retain(|_, froms| !froms.is_empty());
        for froms in self.data_xrefs.values_mut() {
            froms.retain(|from| *from < addr || *from >= end);
        }
        self.data_xrefs.retain(|_, froms| !froms.is_empty());
        let decoded = disasm::disassemble(&bytes, addr, 10_000, 64);
        let mut calls = 0usize;
        for insn in decoded {
            if insn.addr >= end {
                break;
            }
            if let Some(mem) = insn.mem {
                self.add_data_xref(mem, insn.addr);
            }
            let Some(target) = insn.target else { continue };
            if insn.flow == Flow::Call {
                self.funcs.insert(target);
                calls += 1;
            }
            self.add_xref(target, insn.addr);
        }
        Ok(format!("reanalyzed {addr:#x} {len:#x} calls {calls}"))
    }

    fn add_xref(&mut self, target: u64, from: u64) {
        let list = self.xrefs.entry(target).or_default();
        if !list.contains(&from) {
            list.push(from);
            self.dec_epoch = self.dec_epoch.saturating_add(1);
        }
    }

    fn add_data_xref(&mut self, target: u64, from: u64) {
        let list = self.data_xrefs.entry(target).or_default();
        if !list.contains(&from) {
            list.push(from);
            self.dec_epoch = self.dec_epoch.saturating_add(1);
        }
    }

    fn xrefs_to(&self, addr: u64) -> Vec<u64> {
        let mut out = self.xrefs.get(&addr).cloned().unwrap_or_default();
        if let Some(froms) = self.data_xrefs.get(&addr) {
            for from in froms {
                if !out.contains(from) {
                    out.push(*from);
                }
            }
        }
        out
    }

    fn align_exec(&self, addr: u64) -> u64 {
        self.proven
            .iter()
            .find(|(start, len)| **start < addr && addr < start.wrapping_add(**len as u64))
            .map(|(start, _)| *start)
            .unwrap_or(addr)
    }

    fn write_facts(&self, module_path: &str, query_runtime: Option<u64>) -> Option<std::path::PathBuf> {
        let module = self.modules.iter().find(|m| m.name == module_path)?;
        let mut lines = Vec::new();
        if let Some(addr) = query_runtime {
            if module.contains(addr) {
                lines.push(format!("B {:x}", addr.wrapping_sub(module.bias)));
            }
        }
        for (addr, len) in &self.proven {
            if !module.contains(*addr) {
                continue;
            }
            lines.push(format!("S {:x} {len}", addr.wrapping_sub(module.bias)));
            if lines.len() >= 4000 {
                break;
            }
        }
        for (target, froms) in &self.xrefs {
            for from in froms {
                if lines.len() >= 8000 || !module.contains(*from) {
                    continue;
                }
                let kind = match self.decode_one(*from) {
                    Ok(insn) if insn.flow == disasm::Flow::Call => "C",
                    Ok(_) => "J",
                    Err(_) => continue,
                };
                lines.push(format!(
                    "{kind} {:x} {:x}",
                    from.wrapping_sub(module.bias),
                    target.wrapping_sub(module.bias)
                ));
            }
        }
        for addr in &self.funcs {
            if lines.len() >= 9000 || !module.contains(*addr) {
                continue;
            }
            lines.push(format!("F {:x}", addr.wrapping_sub(module.bias)));
        }
        let path = std::env::temp_dir().join(format!("oliverdbg-facts-{}.txt", std::process::id()));
        std::fs::write(&path, lines.join("\n")).ok()?;
        Some(path)
    }

    fn decompile_target(&self, query: &str) -> Result<(String, String)> {
        let (path, key) = if let Some(addr) = parse_user_hex(query) {
            let module = self
                .modules
                .iter()
                .find(|m| m.contains(addr))
                .ok_or_else(|| err("address is not in a module"))?;
            (module.name.clone(), format!("{}\n{query}", module.name))
        } else if let Some(module) = self
            .modules
            .iter()
            .find(|module| module.symbols.iter().any(|sym| symbols::name_matches(sym, query)))
        {
            (module.name.clone(), format!("{}\n{query}", module.name))
        } else {
            return Err(err(format!("no symbol {query}")));
        };
        if self.patches.is_empty() {
            return Ok((path, key));
        }
        let tmp = std::env::temp_dir().join(format!("oliverdbg-live-dec-{}.elf", std::process::id()));
        self.write_patch_file(&tmp)?;
        Ok((tmp.display().to_string(), format!("{key}\npatched-{}", self.patches.len())))
    }

    fn ghidra_query(&self, query: &str) -> Result<String> {
        let Some(addr) = parse_user_hex(query) else {
            return Ok(query.to_string());
        };
        let module = self
            .modules
            .iter()
            .find(|m| m.contains(addr))
            .ok_or_else(|| err("address is not in a module"))?;
        let symbol = module
            .symbols
            .iter()
            .filter(|sym| sym.addr <= addr)
            .max_by_key(|sym| sym.addr);
        match symbol {
            Some(sym) if addr.saturating_sub(sym.addr) < 0x2000 => Ok(sym.name.clone()),
            _ => Err(err("dec needs a symbol near this address")),
        }
    }

    fn symbol_addr(&self, query: &str) -> Option<u64> {
        if let Some(addr) = parse_user_hex(query) {
            return Some(addr);
        }
        self.modules
            .iter()
            .find_map(|m| m.symbols.iter().find(|s| symbols::name_matches(s, query)).map(|s| s.addr))
    }

    fn clear_trace_filter(&mut self) {
        self.trace_cond = None;
        self.trace_text = None;
        self.trace_range = None;
    }

    fn trace_should_stop(&self) -> bool {
        if let Some(expr) = self.trace_cond.as_deref() {
            if !expr.is_empty() && self.eval(expr).unwrap_or(0) != 0 {
                return true;
            }
        }
        let Ok(rip) = self.rip() else {
            return false;
        };
        if self.trace_range.is_some_and(|(start, end)| rip >= start && rip < end) {
            return true;
        }
        let Some(needle) = self.trace_text.as_deref() else {
            return false;
        };
        if needle.is_empty() {
            return false;
        }
        let text = self.decode_one(rip).map(|d| d.text).unwrap_or_default();
        text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
    }

    fn profile_text(&self) -> String {
        if self.exec_hits.is_empty() {
            return "no profile yet. step or run to record executed instructions".into();
        }
        let mut rows: Vec<(u64, u32)> = self.exec_hits.iter().map(|(addr, n)| (*addr, *n)).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        rows.truncate(40);
        rows.iter()
            .map(|(addr, n)| {
                let name = self.name_of(*addr);
                if name.is_empty() {
                    format!("{addr:#x}  {n}")
                } else {
                    format!("{addr:#x}  {n}  {name}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn profile_time_text(&self) -> String {
        if self.exec_time.is_empty() {
            return "no profile yet. step or run to record executed instructions".into();
        }
        let mut rows: Vec<(u64, u128)> = self.exec_time.iter().map(|(addr, time)| (*addr, *time)).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        rows.truncate(40);
        rows.iter()
            .map(|(addr, time)| {
                let text = self.decode_one(*addr).map(|insn| insn.text).unwrap_or_default();
                format!("{addr:#x}  {time}  {text}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn hittrace_text(&self) -> String {
        if self.exec_hits.is_empty() {
            return "no hit trace yet. step or run to record executed instructions".into();
        }
        let mut rows: Vec<(u64, u32)> = self.exec_hits.iter().map(|(addr, n)| (*addr, *n)).collect();
        rows.sort_by_key(|(addr, _)| *addr);
        rows.iter()
            .take(80)
            .map(|(addr, n)| format!("{addr:#x}  hits {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn disasm(&self, addr: u64, count: usize) -> Result<Vec<InsnView>> {
        let count = count.min(MAX_DISASM);
        let origin = self.align_exec(addr);
        let bytes = self.read_vec(origin, count.saturating_mul(15).min(64 * 1024))?;
        let decoded = disasm::layout(&bytes, origin, origin, count, 64, &self.proven);
        let rip = self.regs.as_ref().map(|r| r.rip);
        let preds = &self.preds;
        Ok(decoded
            .into_iter()
            .map(|d| {
                let label = self
                    .labels
                    .get(&d.addr)
                    .cloned()
                    .or_else(|| symbols::symbolize(&self.modules, d.addr).filter(|s| !s.contains('+')));
                let user_comment = self.comments.get(&d.addr).cloned().unwrap_or_default();
                let mut comment = user_comment.clone();
                if d.flow == Flow::Call {
                    let note = self.call_note(&d, rip == Some(d.addr), preds.get(&d.addr));
                    if !note.is_empty() {
                        if !comment.is_empty() {
                            comment.push_str("  ");
                        }
                        comment.push_str(&note);
                    } else if comment.is_empty() {
                        comment = "Arg1 Arg2".into();
                    }
                } else if let Some(target) = d.target {
                    let sym = self.name_of(target);
                    if !sym.is_empty() {
                        if !comment.is_empty() {
                            comment.push_str("  ");
                        }
                        comment.push_str(&sym);
                    }
                    if matches!(d.flow, Flow::Cond | Flow::Branch) {
                        if !comment.is_empty() {
                            comment.push(' ');
                        }
                        let dir = if target < d.addr { "back" } else { "forward" };
                        comment.push_str(&format!("arrow {dir} {target:#x}"));
                    }
                    if d.flow == Flow::Cond && target < d.addr {
                        if !comment.is_empty() {
                            comment.push(' ');
                        }
                        comment.push_str(&format!("loop {target:#x}-{:#x}", d.next));
                    }
                }
                if d.flow != Flow::Call {
                    if let Some(name) = d.mem.and_then(|slot| self.got_name(slot)) {
                        if !comment.to_ascii_lowercase().contains(&name.to_ascii_lowercase()) {
                            if !comment.is_empty() {
                                comment.push_str("  ");
                            }
                            comment.push_str(&name);
                        }
                    }
                }
                if let Some(name) = self.constant_symbol(&d.text) {
                    if !comment.is_empty() {
                        comment.push(' ');
                    }
                    comment.push_str(&format!("offset {name}"));
                }
                if let Some(site) = preds.get(&d.addr) {
                    if !site.note.is_empty() {
                        if !comment.is_empty() {
                            comment.push_str("  ");
                        }
                        comment.push_str(&site.note);
                    }
                }
                if d.flow != Flow::Call {
                    if let Some(name) = self.load_constant_name(&d) {
                        if !comment.contains(&name) {
                            if !comment.is_empty() {
                                comment.push(' ');
                            }
                            comment.push_str(&name);
                        }
                    }
                }
                if d.text.to_ascii_lowercase().starts_with("ret ") {
                    let imm = d.text.split_whitespace().nth(1).unwrap_or("");
                    if !imm.is_empty() && imm.chars().all(|c| c.is_ascii_hexdigit()) {
                        comment = format!("RETN {imm}");
                    }
                }
                let patched = self.patches.iter().any(|patch| {
                    d.addr < patch.addr.saturating_add(patch.current.len() as u64) && d.addr.saturating_add(d.bytes.len() as u64) > patch.addr
                });
                let class = insn_class(d.flow, &d.text, self.bps.iter().any(|b| b.enabled && b.addr == d.addr), patched);
                let gutter = if d.flow == Flow::Cond && d.target.is_some_and(|t| t < d.addr) {
                    "loop".to_string()
                } else if matches!(d.flow, Flow::Cond | Flow::Branch) {
                    if d.target.is_some_and(|t| t < d.addr) { "back".to_string() } else { "forward".to_string() }
                } else if let Some(depth) = self.loop_depth_at(d.addr) {
                    depth.min(9).to_string()
                } else {
                    String::new()
                };
                let source = symbols::source_line(&self.modules, d.addr).unwrap_or_default();
                InsnView {
                    addr: d.addr,
                    bytes: d.bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
                    text: d.text,
                    comment,
                    source,
                    label: label.unwrap_or_default(),
                    branch: d.target,
                    mem: d.mem,
                    next: d.next,
                    is_bp: self.bps.iter().any(|b| b.enabled && b.addr == d.addr),
                    is_ip: rip == Some(d.addr),
                    hits: self.exec_hits.get(&d.addr).copied().unwrap_or(0),
                    proven: self.proven.contains_key(&d.addr),
                    bookmark: self.bookmarks.contains(&d.addr),
                    class: class.into(),
                    gutter,
                }
            })
            .collect())
    }

    fn plt_symbol(&self, addr: u64) -> Option<String> {
        let bytes = self.read_vec(addr, 16).ok()?;
        let got = disasm::plt_got(&bytes, addr)?;
        self.got_name(got)
    }

    /// Name of a `JUMP_SLOT` or `GLOB_DAT` slot, when `addr` is that slot.
    fn got_name(&self, addr: u64) -> Option<String> {
        self.modules.iter().find_map(|module| module.imports.get(&addr).cloned())
    }

    /// Import reached by this call: a PLT stub, an indirect call through a GOT
    /// slot, or a register call whose target was loaded from a GOT slot.
    fn call_import(&self, insn: &disasm::Decoded) -> Option<String> {
        if let Some(target) = insn.target {
            if let Some(name) = self.plt_symbol(target) {
                return Some(name);
            }
        }
        if let Some(name) = insn.mem.and_then(|slot| self.got_name(slot)) {
            return Some(name);
        }
        if insn.flow == Flow::Call {
            return self.got_calls.get(&insn.addr).cloned();
        }
        None
    }

    fn call_name(&self, target: u64) -> String {
        self.plt_symbol(target).unwrap_or_else(|| self.name_of(target))
    }

    /// Direct target, or an indirect target that the current stop can read.
    /// A register call is known only at that instruction. A RIP-relative slot
    /// can be read whenever the library is loaded.
    fn resolved_call_target(&self, insn: &disasm::Decoded) -> Option<u64> {
        if let Some(target) = insn.target {
            return Some(target);
        }
        if insn.flow != Flow::Call {
            return None;
        }
        let at_rip = self.regs.as_ref().is_some_and(|regs| regs.rip == insn.addr);
        if let Some(name) = disasm::register_target(&insn.bytes, insn.addr) {
            if !at_rip {
                return None;
            }
            let value = self.regs.as_ref()?.get(&name)?;
            return (value != 0).then_some(value);
        }
        if !disasm::indirect_memory_branch(&insn.bytes, insn.addr) {
            return None;
        }
        let slot = if let Some(mem) = insn.mem {
            mem
        } else if at_rip {
            let reg = |name: &str| self.regs.as_ref().and_then(|regs| regs.get(name));
            disasm::memory_address(&insn.bytes, insn.addr, &reg)?
        } else {
            return None;
        };
        let dest = self.read_u64(slot).ok()?;
        (dest != 0).then_some(dest)
    }

    /// SysV AMD64 integer argument: rdi, rsi, rdx, rcx, r8, r9, then the stack.
    fn sysv_arg(&self, index: usize) -> Option<u64> {
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let regs = self.regs.as_ref()?;
        if index < 6 {
            regs.get(NAMES[index])
        } else {
            self.read_u64(regs.rsp.wrapping_add((index - 6) as u64 * 8)).ok()
        }
    }

    fn decoded_prototype(&self, proto: &str) -> Option<String> {
        let (args, variadic) = crate::apilib::named_args(proto)?;
        let api = proto.split('(').next().unwrap_or(proto);
        if args.is_empty() {
            return crate::apilib::format_call(proto, &[], variadic);
        }
        let mut parts = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            parts.push(self.show_live_arg(api, arg, self.sysv_arg(index)?));
        }
        crate::apilib::format_call(proto, &parts, variadic)
    }

    /// Comment for a call. At the stopped instruction a known or user prototype
    /// shows live argument values. Elsewhere that prototype uses the predicted
    /// argument registers when every named argument is predicted.
    /// A call with no prototype shows a guessed argument count.
    fn call_note(&self, insn: &disasm::Decoded, stopped_here: bool, pred: Option<&crate::predict::Site>) -> String {
        let sym = self.call_symbol(insn);
        if sym.is_empty() {
            return String::new();
        }
        if let Some(proto) = self.call_prototype(insn, &sym) {
            if stopped_here {
                if let Some(text) = self.decoded_prototype(&proto) {
                    return text;
                }
            } else if let Some(text) = self.predicted_prototype(&proto, pred) {
                return text;
            }
            return proto;
        }
        self.guessed_call(insn, &sym, pred, stopped_here).unwrap_or(sym)
    }

    /// Guessed call for a target with no known prototype.
    /// Register arguments use the predicted SysV registers. A count past six
    /// also shows the predicted stack argument. A SysV register is not `ARG.n`.
    fn guessed_call(
        &self,
        insn: &disasm::Decoded,
        name: &str,
        pred: Option<&crate::predict::Site>,
        stopped_here: bool,
    ) -> Option<String> {
        let target = self.resolved_call_target(insn)?;
        if self.plt_symbol(target).is_some() {
            return None;
        }
        let count = self.arities.get(&target).copied().unwrap_or(0);
        if count == 0 {
            return None;
        }
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut args = Vec::new();
        for index in 0..count.min(10) {
            let label = if index < 6 {
                NAMES[index].to_string()
            } else {
                let stack = index - 6;
                if stack == 0 {
                    "[rsp]".to_string()
                } else {
                    format!("[rsp+{:#x}]", stack * 8)
                }
            };
            let predicted = if index < 6 {
                pred.and_then(|site| site.args[index])
            } else {
                pred.and_then(|site| site.stack_args[index - 6])
            };
            let live = if stopped_here { self.sysv_arg(index) } else { None };
            let shown = if let Some(value) = predicted {
                Some(crate::predict::show_value(value))
            } else {
                live.map(|value| format!("{value:#x}"))
            };
            let addr = match predicted {
                Some(crate::predict::Value::Const(n)) => Some(n),
                _ => live,
            };
            args.push((label, shown, addr));
        }
        let format_at = self.formats.get(&target).copied();
        let conversions = format_at.and_then(|slot| {
            let addr = args.get(slot).and_then(|(_, _, addr)| *addr)?;
            let text = self.preview_cstr(addr)?;
            Some(crate::apilib::integer_conversions(&text))
        });
        let mut parts = Vec::new();
        for (index, (label, shown, addr)) in args.into_iter().enumerate() {
            let conv = conversions.as_ref().and_then(|list| {
                let slot = format_at?;
                if index <= slot {
                    None
                } else {
                    list.get(index - slot - 1).copied()
                }
            });
            parts.push(self.show_guessed_arg(&label, shown.as_deref(), addr, conv, format_at == Some(index)));
        }
        Some(format!("{name}({})", parts.join(", ")))
    }

    /// One guessed argument. A constant address that reads as a C string is
    /// previewed the same way a known string argument is. A printf-like callee
    /// also decodes later arguments from the conversions in that format.
    fn show_guessed_arg(
        &self,
        label: &str,
        shown: Option<&str>,
        addr: Option<u64>,
        conv: Option<crate::apilib::Convert>,
        format: bool,
    ) -> String {
        let mut part = match shown {
            Some(value) => format!("{label}={value}"),
            None => label.to_string(),
        };
        let Some(value) = addr else {
            return part;
        };
        if format || conv == Some(crate::apilib::Convert::Str) || conv.is_none() {
            if let Some(text) = self.preview_cstr(value) {
                part.push_str(&format!(" \"{text}\""));
            }
        }
        match conv {
            Some(crate::apilib::Convert::Signed) => {
                part.push_str(&format!(" {}", value as i64));
            }
            Some(crate::apilib::Convert::Unsigned) => {
                part.push_str(&format!(" {value}"));
            }
            Some(crate::apilib::Convert::Octal) => {
                part.push_str(&format!(" {value:o}"));
            }
            Some(crate::apilib::Convert::Char) => {
                if let Some(ch) = char::from_u32(value as u32) {
                    if !ch.is_control() {
                        part.push_str(&format!(" '{ch}'"));
                    }
                }
            }
            Some(crate::apilib::Convert::Ptr | crate::apilib::Convert::Store) => {
                let name = self.name_of(value);
                if !name.is_empty() {
                    part.push(' ');
                    part.push_str(&name);
                }
            }
            _ => {}
        }
        part
    }

    fn call_symbol(&self, insn: &disasm::Decoded) -> String {
        // At a register call the live register is the check. A predicted GOT
        // name is used only while the instruction pointer is elsewhere.
        let at_rip = self.regs.as_ref().is_some_and(|regs| regs.rip == insn.addr);
        if at_rip && insn.flow == Flow::Call && disasm::register_target(&insn.bytes, insn.addr).is_some() {
            return self
                .resolved_call_target(insn)
                .map(|target| self.call_name(target))
                .unwrap_or_default();
        }
        if let Some(name) = self.call_import(insn) {
            name
        } else if let Some(target) = self.resolved_call_target(insn) {
            self.call_name(target)
        } else {
            String::new()
        }
    }

    fn predicted_prototype(&self, proto: &str, pred: Option<&crate::predict::Site>) -> Option<String> {
        let site = pred?;
        let (args, variadic) = crate::apilib::named_args(proto)?;
        let api = proto.split('(').next().unwrap_or(proto);
        if args.is_empty() {
            return crate::apilib::format_call(proto, &[], variadic);
        }
        if args.len() > 6 {
            return None;
        }
        let mut parts = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            parts.push(self.show_predicted_arg(api, arg, site.args[index]?));
        }
        crate::apilib::format_call(proto, &parts, variadic)
    }

    fn show_live_arg(&self, api: &str, arg: &str, value: u64) -> String {
        let mut part = format!("{arg}={value:#x}");
        if let Some(kind) = crate::apilib::arg_kind(api, arg) {
            if let Some(name) = crate::apilib::named_const(kind, value) {
                part.push(' ');
                part.push_str(&name);
            }
        }
        if crate::apilib::string_argument(arg) {
            if let Some(text) = self.preview_cstr(value) {
                part.push_str(&format!(" \"{text}\""));
            }
        }
        part
    }

    fn show_predicted_arg(&self, api: &str, arg: &str, value: crate::predict::Value) -> String {
        match value {
            crate::predict::Value::Const(n) => self.show_live_arg(api, arg, n),
            crate::predict::Value::Stack(_) => format!("{arg}={}", crate::predict::show_value(value)),
        }
    }

    /// Constant name on the instruction that loads a typed argument of the next known call.
    fn load_constant_name(&self, insn: &disasm::Decoded) -> Option<String> {
        let written = crate::predict::written_gpr(&insn.bytes, insn.addr)?;
        let slot = crate::predict::sysv_slot(written)?;
        const ARG: [usize; 6] = [7, 6, 2, 1, 8, 9];
        let mut ip = insn.next;
        for _ in 0..48 {
            let next = self.decode_one(ip).ok()?;
            if next.flow == Flow::Call {
                let name = self.call_symbol(&next);
                let proto = self.call_prototype(&next, &name)?;
                let (args, _) = crate::apilib::named_args(&proto)?;
                let arg = args.get(slot)?;
                let api = proto.split('(').next().unwrap_or(&proto);
                let kind = crate::apilib::arg_kind(api, arg)?;
                let site = self.preds.get(&next.addr)?;
                let crate::predict::Value::Const(value) = site.args[slot]? else {
                    return None;
                };
                return crate::apilib::named_const(kind, value);
            }
            if matches!(next.flow, Flow::Return | Flow::Branch | Flow::Cond | Flow::Other) {
                return None;
            }
            if crate::predict::written_gpr(&next.bytes, next.addr) == Some(ARG[slot]) {
                return None;
            }
            ip = next.next;
        }
        None
    }

    fn name_of(&self, addr: u64) -> String {
        if let Some(name) = self.labels.get(&addr) {
            return name.clone();
        }
        if let Some(name) = self.got_name(addr) {
            return name;
        }
        symbols::symbolize(&self.modules, addr).unwrap_or_default()
    }

    /// Comment for a register or stack word. A C string at that address wins.
    /// Otherwise the symbol or module name. Neither leaves the value bare.
    fn note_of(&self, addr: u64) -> String {
        if let Some(text) = self.preview_cstr(addr) {
            return format!("\"{text}\"");
        }
        self.name_of(addr)
    }

    fn resolve_name(&self, name: &str) -> Option<u64> {
        if let Some(v) = self.regs.as_ref().and_then(|r| r.get(name)) {
            return Some(v);
        }
        if let Some(v) = self.label_names.get(name) {
            return Some(*v);
        }
        symbols::find_name(&self.modules, name).or_else(|| symbols::source_addr(&self.modules, name))
    }

    fn eval(&self, expr: &str) -> Result<u64> {
        self.eval_named(expr, &[])
    }

    fn eval_val(&self, expr: &str) -> Result<Val> {
        self.eval_named_val(expr, &[])
    }

    fn eval_named(&self, expr: &str, extra: &[(&str, u64)]) -> Result<u64> {
        Ok(self.eval_named_val(expr, extra)?.bits)
    }

    fn eval_named_val(&self, expr: &str, extra: &[(&str, u64)]) -> Result<Val> {
        let text = expr.trim();
        if text.contains('+') {
            if let Some(addr) = symbols::resolve_loc(&self.modules, text) {
                return Ok(Val {
                    bits: addr,
                    width: 8,
                    signed: false,
                });
            }
        }
        let target = self.target.as_ref().ok_or_else(|| err("no process"))?;
        let regs = self.regs.clone().unwrap_or_default();
        let env = ExprEnv {
            lookup: &|name| {
                for (n, v) in extra {
                    if name.eq_ignore_ascii_case(n) {
                        return Some(*v);
                    }
                }
                if let Some(v) = regs.get(name) {
                    return Some(v);
                }
                if let Some(v) = self.label_names.get(name) {
                    return Some(*v);
                }
                if let Some(v) = crate::apilib::constant_value(name) {
                    return Some(v);
                }
                if let Some(v) = self.stack_var_addr(name) {
                    return Some(v);
                }
                if name.contains('!') {
                    return symbols::find_bang(&self.modules, name);
                }
                symbols::find_name(&self.modules, name)
                    .or_else(|| symbols::source_addr(&self.modules, name))
                    .or_else(|| {
                        self.modules
                            .iter()
                            .find(|m| !m.name.starts_with('[') && (m.short() == name || m.name == name))
                            .map(|m| m.base)
                    })
                    .or_else(|| symbols::find_dotted(&self.modules, name))
            },
            mem: &|addr, n| {
                let mut buf = vec![0u8; n];
                target.read_mem(addr, &mut buf).ok()?;
                Some(buf)
            },
        };
        expr::eval_val(expr, &env)
    }

    fn shown_regs(&self) -> Result<RegSet> {
        if let Some(index) = self.trace_browse {
            if let Some(saved) = self.trace_saved.get(index) {
                return Ok(saved.clone());
            }
        }
        self.regs.clone().ok_or_else(|| err("no registers"))
    }

    fn reg_rows(&self) -> Result<Vec<RegRow>> {
        let shown = self.shown_regs()?;
        let regs = &shown;
        let browsed_prev = self.trace_browse.and_then(|index| index.checked_sub(1)).and_then(|index| self.trace_saved.get(index));
        let prev = if self.trace_browse.is_some() { browsed_prev } else { self.prev_regs.as_ref() };
        let mut rows = Vec::new();
        for name in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"] {
            let value = regs.get(name).unwrap_or(0);
            let changed = prev.and_then(|p| p.get(name)).is_some_and(|old| old != value);
            let text = self.note_of(value);
            rows.push(RegRow { name, value, changed, text });
        }
        rows.push(RegRow {
            name: "eflags",
            value: regs.eflags,
            changed: prev.is_some_and(|p| p.eflags != regs.eflags),
            text: regs.flag_text(),
        });
        for index in 0..16 {
            let name = XMM_NAMES[index];
            let value = regs.get(name).unwrap_or(0);
            let changed = prev.is_some_and(|old| old.xmm[index] != regs.xmm[index]);
            rows.push(RegRow {
                name,
                value,
                changed,
                text: regs.xmm_text(index),
            });
        }
        Ok(rows)
    }

    fn set_reg(&mut self, name: &str, value: u64) -> Result<()> {
        let mut regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
        if !regs.set(name, value) {
            return Err(err(format!("unknown register {name}")));
        }
        self.tgt()?.set_regs(&regs)?;
        self.regs = Some(regs);
        Ok(())
    }

    fn toggle_flag(&mut self, name: &str) -> Result<String> {
        let mut regs = self.regs.clone().ok_or_else(|| err("no registers"))?;
        let on = regs
            .toggle_flag(name)
            .ok_or_else(|| err(format!("unknown flag {name}")))?;
        self.tgt()?.set_regs(&regs)?;
        let text = regs.flag_text();
        self.regs = Some(regs);
        let word = if on {
            name.to_ascii_uppercase()
        } else {
            name.to_ascii_lowercase()
        };
        Ok(format!("{word}  {text}"))
    }

    fn stack(&self, count: usize) -> Result<Vec<StackWord>> {
        let rsp = self.regs.as_ref().ok_or_else(|| err("no registers"))?.rsp;
        // A spill home can sit below rsp. Start at the lowest local this procedure
        // names so those homes are on the same dump as RETADDR and ARG.n.
        let start = self.stack_dump_start(rsp);
        let mut out = Vec::new();
        for i in 0..count.min(64) {
            let addr = start.wrapping_add(i as u64 * 8);
            let Ok(value) = self.read_u64(addr) else { break };
            out.push(StackWord {
                addr,
                value,
                symbol: self.stack_comment(addr, value),
            });
        }
        Ok(out)
    }

    /// First stack word to print. Named locals of the current procedure that sit
    /// below `rsp` are included. With no prediction the dump still starts at `rsp`.
    fn stack_dump_start(&self, rsp: u64) -> u64 {
        let Some((_, entry, lowest)) = self.stack_frame() else {
            return rsp;
        };
        let Some(low) = lowest else {
            return rsp;
        };
        let addr = add_offset(entry, low);
        if addr < rsp && rsp - addr <= 64 * 8 {
            addr
        } else {
            rsp
        }
    }

    /// Procedure, entry `rsp`, and lowest named local offset of the current stop.
    fn stack_frame(&self) -> Option<(u64, u64, Option<i64>)> {
        let regs = self.regs.as_ref()?;
        let proc = self.procedure_of(regs.rip)?;
        let site = self.preds.get(&regs.rip)?;
        let entry = if let Some(off) = site.rsp {
            add_offset(regs.rsp, -off)
        } else if let Some(off) = site.rbp {
            add_offset(regs.rbp, -off)
        } else {
            return None;
        };
        Some((proc, entry, self.lowest_local(proc)))
    }

    /// Lowest 8-byte local slot this procedure accesses, from entry `rsp`.
    fn lowest_local(&self, proc: u64) -> Option<i64> {
        let end = self.function_end(proc);
        let mut lowest = None;
        for (addr, site) in &self.preds {
            if *addr < proc || *addr >= end {
                continue;
            }
            let Ok(bytes) = self.read_vec(*addr, 16) else {
                continue;
            };
            let Some(off) = crate::predict::insn_stack_offset(site, &bytes, *addr) else {
                continue;
            };
            let base = off.div_euclid(8) * 8;
            if base < 0 {
                lowest = Some(lowest.map_or(base, |have: i64| have.min(base)));
            }
        }
        lowest
    }

    /// Slot name of the current procedure, then the value comment.
    /// A word outside that procedure, or a stop with no prediction, keeps the value comment alone.
    fn stack_comment(&self, addr: u64, value: u64) -> String {
        let note = self.note_of(value);
        match self.stack_word_name(addr) {
            Some(name) if note.is_empty() => name,
            Some(name) => format!("{name}  {note}"),
            None => note,
        }
    }

    /// `RETADDR`, `LOCAL.n`, or `ARG.n` for a word of the procedure that contains the stop.
    /// The name uses the same entry `rsp` as `eval`. A stack argument is named only when
    /// the guessed argument count of that procedure reaches it. DWARF is not read.
    fn stack_word_name(&self, addr: u64) -> Option<String> {
        let regs = self.regs.as_ref()?;
        let proc = self.procedure_of(regs.rip)?;
        let site = self.preds.get(&regs.rip)?;
        let entry = if let Some(off) = site.rsp {
            add_offset(regs.rsp, -off)
        } else if let Some(off) = site.rbp {
            add_offset(regs.rbp, -off)
        } else {
            return None;
        };
        let off = addr.wrapping_sub(entry) as i64;
        let base = off.div_euclid(8) * 8;
        if base >= 8 {
            let index = (base / 8) as usize;
            let stack_args = self.arities.get(&proc).copied().unwrap_or(0).saturating_sub(6);
            if index > stack_args {
                return None;
            }
        } else if base < 0 {
            let allocated = addr >= regs.rsp && addr < entry;
            let accessed = self.lowest_local(proc).is_some_and(|low| base >= low);
            if !allocated && !accessed {
                return None;
            }
        }
        crate::predict::stack_name(off)
    }

    /// Known prototype, user prototype, or guessed SysV arguments of the
    /// procedure that contains the stop. Register arguments are included even
    /// though they are not stack words. A stop with no prediction and no
    /// prototype stays undecoded. DWARF is not read.
    fn paused_arg_decode(&self) -> Option<String> {
        let regs = self.regs.as_ref()?;
        let proc = self.procedure_of(regs.rip)?;
        let names = self.names_at(proc);
        for name in &names {
            if let Some(proto) = self.known_prototype(name) {
                return self.decoded_entered_prototype(&proto);
            }
        }
        let count = self.arities.get(&proc).copied().unwrap_or(0);
        if count == 0 {
            return None;
        }
        let name = names
            .into_iter()
            .find(|name| !name.is_empty() && !name.contains('+'))
            .unwrap_or_else(|| format!("{proc:#x}"));
        self.guessed_entered_call(proc, &name, count)
    }

    /// Labels and symbols whose address is this procedure start.
    /// `puts` and `_IO_puts` can share an address, so every name is kept.
    fn names_at(&self, addr: u64) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(label) = self.labels.get(&addr) {
            names.push(label.clone());
        }
        for module in &self.modules {
            for sym in &module.symbols {
                if sym.addr == addr && !sym.name.is_empty() && !names.iter().any(|have| have == &sym.name) {
                    names.push(sym.name.clone());
                }
            }
        }
        let shown = self.name_of(addr);
        if !shown.is_empty() && !names.iter().any(|have| have == &shown) {
            names.push(shown);
        }
        names
    }

    /// Procedure-entry `rsp` from the prediction at the stop, when that offset is known.
    fn entry_rsp(&self) -> Option<u64> {
        let regs = self.regs.as_ref()?;
        let site = self.preds.get(&regs.rip)?;
        if let Some(off) = site.rsp {
            Some(add_offset(regs.rsp, -off))
        } else if let Some(off) = site.rbp {
            Some(add_offset(regs.rbp, -off))
        } else {
            None
        }
    }

    /// SysV argument of the procedure that contains the stop.
    /// Register arguments are the live registers. A stack argument is `ARG.n`
    /// at entry `rsp`, not the word at the current `rsp`.
    fn entered_sysv_arg(&self, index: usize) -> Option<u64> {
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let regs = self.regs.as_ref()?;
        if index < 6 {
            regs.get(NAMES[index])
        } else {
            let entry = self.entry_rsp().unwrap_or(regs.rsp);
            self.read_u64(entry.wrapping_add(8 + (index - 6) as u64 * 8)).ok()
        }
    }

    fn decoded_entered_prototype(&self, proto: &str) -> Option<String> {
        let (args, variadic) = crate::apilib::named_args(proto)?;
        let api = proto.split('(').next().unwrap_or(proto);
        if args.is_empty() {
            return crate::apilib::format_call(proto, &[], variadic);
        }
        let mut parts = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            parts.push(self.show_live_arg(api, arg, self.entered_sysv_arg(index)?));
        }
        crate::apilib::format_call(proto, &parts, variadic)
    }

    /// Guessed arguments of the paused procedure. Registers keep the SysV names.
    /// A stack argument is `ARG.n`. A readable C string and a printf-like format
    /// are filled the same way a guessed call is.
    fn guessed_entered_call(&self, proc: u64, name: &str, count: usize) -> Option<String> {
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut args = Vec::new();
        for index in 0..count.min(10) {
            let label = if index < 6 {
                NAMES[index].to_string()
            } else {
                format!("ARG.{}", index - 5)
            };
            let live = self.entered_sysv_arg(index);
            let shown = live.map(|value| format!("{value:#x}"));
            args.push((label, shown, live));
        }
        let format_at = self.formats.get(&proc).copied();
        let conversions = format_at.and_then(|slot| {
            let addr = args.get(slot).and_then(|(_, _, addr)| *addr)?;
            let text = self.preview_cstr(addr)?;
            Some(crate::apilib::integer_conversions(&text))
        });
        let mut parts = Vec::new();
        for (index, (label, shown, addr)) in args.into_iter().enumerate() {
            let conv = conversions.as_ref().and_then(|list| {
                let slot = format_at?;
                if index <= slot {
                    None
                } else {
                    list.get(index - slot - 1).copied()
                }
            });
            parts.push(self.show_guessed_arg(&label, shown.as_deref(), addr, conv, format_at == Some(index)));
        }
        Some(format!("{name}({})", parts.join(", ")))
    }

    fn is_exec(&self, addr: u64) -> bool {
        self.maps.iter().any(|r| r.executable && r.contains(addr))
    }

    fn frame_name(&self, addr: u64) -> String {
        let name = self.name_of(addr);
        match symbols::source_line(&self.modules, addr) {
            Some(src) if name.is_empty() => src,
            Some(src) => format!("{name}  {src}"),
            None => name,
        }
    }

    fn callstack(&mut self) -> Result<Vec<Frame>> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?.clone();
        let mut frames = vec![Frame {
            addr: regs.rip,
            symbol: self.frame_name(regs.rip),
            via: "rip",
        }];
        let mut rip = regs.rip;
        let mut rsp = regs.rsp;
        let mut rbp = regs.rbp;
        let mut dwarf = false;
        for _ in 0..32 {
            let Some(next) = self.unwind_step(rip, rsp, rbp) else {
                break;
            };
            if next.0 == rip || !self.is_exec(next.0) {
                break;
            }
            frames.push(Frame {
                addr: next.0,
                symbol: self.frame_name(next.0),
                via: "dwarf",
            });
            rip = next.0;
            rsp = next.1;
            rbp = next.2;
            dwarf = true;
        }
        if !dwarf {
            self.frame_walk(&mut frames, regs.rsp, regs.rbp);
        }
        self.decode_callstack_args(&mut frames);
        if let Ok(text) = self.locals_text() {
            if !text.is_empty() {
                frames[0].symbol.push_str("  ");
                frames[0].symbol.push_str(&text.replace('\n', "  "));
            }
        }
        Ok(frames)
    }

    /// Append each frame's decoded arguments. Frame 0 uses the paused decode.
    /// A parent frame recovers arguments from the call its return address
    /// follows, using the prediction at that call. Paused registers are not
    /// that parent frame's arguments. A frame with no prediction and no
    /// prototype stays as it is. DWARF is not read.
    fn decode_callstack_args(&mut self, frames: &mut [Frame]) {
        for frame in frames.iter() {
            self.ensure_preds_at(frame.addr);
        }
        if let Some(decode) = self.paused_arg_decode() {
            Self::append_frame_decode(&mut frames[0], &decode);
        }
        for index in 1..frames.len() {
            let Some(ret) = frames.get(index + 1).map(|frame| frame.addr) else {
                break;
            };
            self.ensure_preds_at(ret);
            if let Some(start) = self.prev_insn(ret).ok().flatten() {
                self.ensure_preds_at(start);
            }
            let Some(decode) = self.parent_frame_decode(ret) else {
                continue;
            };
            Self::append_frame_decode(&mut frames[index], &decode);
        }
    }

    fn append_frame_decode(frame: &mut Frame, decode: &str) {
        if decode.is_empty() {
            return;
        }
        if !frame.symbol.is_empty() {
            frame.symbol.push_str("  ");
        }
        frame.symbol.push_str(decode);
    }

    /// Arguments of the procedure entered by the call that `ret` follows.
    /// The prediction at that call is the source. Live registers of the pause
    /// are not used.
    fn parent_frame_decode(&self, ret: u64) -> Option<String> {
        let insn = self.call_before(ret)?;
        let pred = self.preds.get(&insn.addr).cloned();
        let names = self.call_site_names(&insn);
        for name in &names {
            if let Some(proto) = self.known_prototype(name) {
                return self.predicted_frame_prototype(&proto, pred.as_ref());
            }
        }
        let target = self.resolved_call_target(&insn)?;
        if self.plt_symbol(target).is_some() {
            return None;
        }
        let count = self.arities.get(&target).copied().unwrap_or(0);
        if count == 0 {
            return None;
        }
        pred.as_ref()?;
        let name = names
            .into_iter()
            .find(|name| !name.is_empty() && !name.contains('+'))
            .unwrap_or_else(|| format!("{target:#x}"));
        self.guessed_predicted_call(&name, target, count, pred.as_ref())
    }

    /// Instruction that ends at `ret`, when that instruction is a call.
    fn call_before(&self, ret: u64) -> Option<disasm::Decoded> {
        let start = self.prev_insn(ret).ok()??;
        let insn = self.decode_one(start).ok()?;
        (insn.flow == Flow::Call && insn.next == ret).then_some(insn)
    }

    /// Names of the callee at a call. A PLT stub and the real symbol are both kept.
    fn call_site_names(&self, insn: &disasm::Decoded) -> Vec<String> {
        let mut names = Vec::new();
        let shown = self.call_symbol(insn);
        if !shown.is_empty() {
            names.push(shown);
        }
        if let Some(target) = self.resolved_call_target(insn) {
            if let Some(plt) = self.plt_symbol(target) {
                if !names.iter().any(|have| have == &plt) {
                    names.push(plt);
                }
            }
            for name in self.names_at(target) {
                if !name.is_empty() && !names.iter().any(|have| have == &name) {
                    names.push(name);
                }
            }
        }
        names
    }

    /// Known or user prototype filled from the prediction at a call.
    /// A stack argument past the sixth uses the predicted `ARG.n` slot.
    fn predicted_frame_prototype(
        &self,
        proto: &str,
        pred: Option<&crate::predict::Site>,
    ) -> Option<String> {
        let (args, variadic) = crate::apilib::named_args(proto)?;
        let api = proto.split('(').next().unwrap_or(proto);
        if args.is_empty() {
            return crate::apilib::format_call(proto, &[], variadic);
        }
        let mut parts = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            parts.push(match Self::predicted_sysv_arg(pred, index) {
                Some(crate::predict::Value::Const(value)) => self.show_live_arg(api, arg, value),
                Some(value) => format!("{arg}={}", crate::predict::show_value(value)),
                None => arg.clone(),
            });
        }
        crate::apilib::format_call(proto, &parts, variadic)
    }

    /// Guessed arguments of a parent frame, from the prediction at the call
    /// that entered it. Registers keep the SysV names. A stack argument is `ARG.n`.
    fn guessed_predicted_call(
        &self,
        name: &str,
        proc: u64,
        count: usize,
        pred: Option<&crate::predict::Site>,
    ) -> Option<String> {
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut args = Vec::new();
        for index in 0..count.min(10) {
            let label = if index < 6 {
                NAMES[index].to_string()
            } else {
                format!("ARG.{}", index - 5)
            };
            let predicted = Self::predicted_sysv_arg(pred, index);
            let shown = predicted.map(crate::predict::show_value);
            let addr = match predicted {
                Some(crate::predict::Value::Const(n)) => Some(n),
                _ => None,
            };
            args.push((label, shown, addr));
        }
        let format_at = self.formats.get(&proc).copied();
        let conversions = format_at.and_then(|slot| {
            let addr = args.get(slot).and_then(|(_, _, addr)| *addr)?;
            let text = self.preview_cstr(addr)?;
            Some(crate::apilib::integer_conversions(&text))
        });
        let mut parts = Vec::new();
        for (index, (label, shown, addr)) in args.into_iter().enumerate() {
            let conv = conversions.as_ref().and_then(|list| {
                let slot = format_at?;
                if index <= slot {
                    None
                } else {
                    list.get(index - slot - 1).copied()
                }
            });
            parts.push(self.show_guessed_arg(&label, shown.as_deref(), addr, conv, format_at == Some(index)));
        }
        Some(format!("{name}({})", parts.join(", ")))
    }

    fn predicted_sysv_arg(pred: Option<&crate::predict::Site>, index: usize) -> Option<crate::predict::Value> {
        let site = pred?;
        if index < 6 {
            site.args[index]
        } else {
            site.stack_args.get(index - 6).copied().flatten()
        }
    }

    fn frame_walk(&self, frames: &mut Vec<Frame>, rsp: u64, mut rbp: u64) {
        let mut last = 0u64;
        for _ in 0..32 {
            if rbp < rsp || rbp % 8 != 0 || rbp == last {
                break;
            }
            if !self.maps.iter().any(|r| r.readable && r.contains(rbp)) {
                break;
            }
            let Ok(next) = self.read_u64(rbp) else { break };
            let Ok(ret) = self.read_u64(rbp + 8) else { break };
            if !self.is_exec(ret) {
                break;
            }
            frames.push(Frame {
                addr: ret,
                symbol: self.frame_name(ret),
                via: "frame",
            });
            last = rbp;
            if next <= rbp {
                break;
            }
            rbp = next;
        }
        if frames.len() == 1 {
            if let Ok(ret) = self.read_u64(rsp) {
                if self.is_exec(ret) {
                    frames.push(Frame {
                        addr: ret,
                        symbol: self.frame_name(ret),
                        via: "stack",
                    });
                }
            }
        }
    }

    /// One caller frame from `.eh_frame`. Returns the caller's `(rip, rsp, rbp)`.
    fn unwind_step(&self, rip: u64, rsp: u64, rbp: u64) -> Option<(u64, u64, u64)> {
        let module = self.modules.iter().find(|m| m.contains(rip))?;
        if module.name.starts_with('[') {
            return None;
        }
        let data = std::fs::read(&module.name).ok()?;
        let obj = object::File::parse(&*data).ok()?;
        use object::{Object, ObjectSection};
        let section = obj.section_by_name(".eh_frame")?;
        let bytes = section.uncompressed_data().ok()?;
        let eh_addr = section.address().wrapping_add(module.bias);
        let text = obj
            .section_by_name(".text")
            .map(|s| s.address().wrapping_add(module.bias))
            .unwrap_or(module.base);
        let frame = gimli::EhFrame::new(&bytes, gimli::LittleEndian);
        let bases = gimli::BaseAddresses::default().set_eh_frame(eh_addr).set_text(text);
        let mut ctx = gimli::UnwindContext::new();
        use gimli::UnwindSection;
        let fde = frame.fde_for_address(&bases, rip, gimli::EhFrame::cie_from_offset).ok()?;
        let row = fde.unwind_info_for_address(&frame, &bases, &mut ctx, rip).ok()?;
        let cfa = frame_cfa(row.cfa(), rip, rsp, rbp)?;
        let ra = recover_reg(&row.register(gimli::Register(16)), cfa, None, |addr| self.read_u64(addr).ok())?;
        let rbp = recover_reg(&row.register(gimli::Register(6)), cfa, Some(rbp), |addr| self.read_u64(addr).ok())
            .unwrap_or(rbp);
        if !self.is_exec(ra) {
            return None;
        }
        Some((ra, cfa, rbp))
    }

    fn explain_text(&self, at: Option<u64>) -> Result<String> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?.clone();
        let ip = at.unwrap_or(regs.rip);
        let bytes = self.read_vec(ip, 15)?;
        let mut text = disasm::explain(
            &bytes,
            ip,
            |name| live_reg(&regs, name),
            |addr| self.plt_symbol(addr).unwrap_or_else(|| self.name_of(addr)),
            |addr, len| {
                let len = len.min(16);
                self.read_vec(addr, len).ok().filter(|bytes| bytes.len() == len)
            },
        )
        .ok_or_else(|| err("no instruction"))?;
        let insn = self.decode_one(ip).ok();
        // Call arguments belong to the stop. A call the user only selected
        // still shows its operands, and not the registers of a different stop.
        if ip == regs.rip {
            if let Some(insn) = insn.as_ref().filter(|insn| insn.flow == Flow::Call) {
                let note = self.call_note(insn, true, self.preds.get(&ip));
                if !note.is_empty() {
                    let rest = text.split_once('\n').map(|(_, rest)| rest.to_string());
                    text = format!("calls {note}");
                    if let Some(rest) = rest {
                        text.push('\n');
                        text.push_str(&rest);
                    }
                }
                let named = self.call_prototype(insn, &self.call_symbol(insn)).is_some();
                if !named && !note.contains('(') {
                    if let Some(args) = self.call_arg_text() {
                        text = append_call_args(&text, &args);
                    }
                }
            } else if let Some(args) = self.call_arg_text() {
                text = append_call_args(&text, &args);
            }
        }
        if let Some(froms) = self.xrefs.get(&ip) {
            if !froms.is_empty() {
                let mut list = froms.clone();
                list.sort_unstable();
                list.dedup();
                let shown: Vec<String> = list.iter().take(16).map(|addr| format!("{addr:#x}")).collect();
                text.push('\n');
                text.push_str("incoming ");
                text.push_str(&shown.join(" "));
            }
        }
        Ok(text)
    }

    /// Argument values at a `call`, from the System V registers and the stack slots above them.
    fn call_arg_text(&self) -> Option<String> {
        let regs = self.regs.as_ref()?;
        let insn = self.decode_one(regs.rip).ok()?;
        if insn.flow != Flow::Call {
            return None;
        }
        let target = self.resolved_call_target(&insn)?;
        let count = self.callee_arity(target);
        if count == 0 {
            return None;
        }
        const NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut parts = Vec::new();
        for index in 0..count.min(8) {
            if index < 6 {
                let name = NAMES[index];
                let value = regs.get(name).unwrap_or(0);
                parts.push(format!("{name}={value:#x}"));
            } else {
                let addr = regs.rsp.wrapping_add((index - 6) as u64 * 8);
                let value = self.read_u64(addr).unwrap_or(0);
                let label = if index == 6 { "[rsp]".to_string() } else { format!("[rsp+{:#x}]", (index - 6) * 8) };
                parts.push(format!("{label}={value:#x}"));
            }
        }
        Some(parts.join(" "))
    }

    fn callee_arity(&self, target: u64) -> usize {
        let Some(module) = self.modules.iter().find(|module| module.contains(target)) else {
            return 0;
        };
        if module.name.starts_with('[') {
            return 0;
        }
        let pc = target.wrapping_sub(module.bias);
        let Ok(data) = std::fs::read(&module.name) else { return 0 };
        let Ok(obj) = object::File::parse(&*data) else {
            return self.arities.get(&target).copied().unwrap_or(0);
        };
        let dwarf = dwarf_arity(&obj, pc);
        if dwarf > 0 {
            dwarf
        } else {
            self.arities.get(&target).copied().unwrap_or(0)
        }
    }

    fn has_location_list(&self, func: &str, var: &str) -> Result<bool> {
        let addr = symbols::find_name(&self.modules, func).ok_or_else(|| err(format!("no {func}")))?;
        let module = self.modules.iter().find(|module| module.contains(addr)).ok_or_else(|| err("no module"))?;
        let data = std::fs::read(&module.name).map_err(|e| err(e.to_string()))?;
        let obj = object::File::parse(&*data).map_err(|e| err(e.to_string()))?;
        Ok(dwarf_location_is_list(&obj, func, var))
    }

    /// glibc chunks: user pointer, usable size, and used, free, or top.
    /// The main heap is `[heap]`. A large allocation is an mmap chunk in its
    /// own mapping. A thread arena is an anonymous mapping whose chunks carry
    /// the non-main-arena flag. The size is the usable length, the chunk size
    fn source_pane(&self) -> Option<symbols::SourcePane> {
        let rip = self.regs.as_ref()?.rip;
        if let Some(focus) = self.source_focus.as_ref() {
            if focus.rip == rip {
                if let Some(pane) = symbols::source_file_pane(&self.modules, &focus.path, focus.line) {
                    return Some(pane);
                }
            }
        }
        symbols::source_pane(&self.modules, rip)
    }

    fn source_files_text(&self) -> Result<String> {
        if self.target.is_none() {
            return Err(err("no process"));
        }
        Ok(symbols::source_files_text(&symbols::source_files(&self.modules)))
    }

    fn source_follow_text(&mut self) -> Result<String> {
        self.source_focus = None;
        let pane = self.source_pane().ok_or_else(|| err(self.source_note_inner()))?;
        Ok(symbols::source_pane_text(&pane))
    }

    fn source_open_text(&mut self, spec: &str) -> Result<String> {
        if self.target.is_none() {
            return Err(err("no process"));
        }
        let rip = self.regs.as_ref().map(|regs| regs.rip);
        let (path, line) = symbols::resolve_source(&self.modules, spec, rip)?;
        self.source_focus = Some(symbols::SourceFocus {
            path: path.clone(),
            line,
            rip: rip.unwrap_or(0),
        });
        let pane = symbols::source_file_pane(&self.modules, &path, line)
            .ok_or_else(|| err(format!("no source file {spec}")))?;
        Ok(symbols::source_pane_text(&pane))
    }

    fn source_note_inner(&self) -> String {
        let Some(rip) = self.regs.as_ref().map(|regs| regs.rip) else {
            return "no process".into();
        };
        if symbols::module_has_lines(&self.modules, rip) {
            "no source for this address".into()
        } else {
            "this module has no source lines".into()
        }
    }

    /// minus the size word. A free that glibc keeps in tcache still looks used,
    /// because that free does not clear the next chunk's previous-in-use bit.
    fn heap_text(&self) -> Result<String> {
        let maps = self.target.as_ref().ok_or_else(|| err("no process"))?.maps()?;
        let mut out = String::new();
        let mut count = 0usize;
        for region in &maps {
            if region.path != "[heap]" || !region.readable {
                continue;
            }
            self.walk_heap_chunks(region.start, region.end, "", &mut out, &mut count);
        }
        for region in &maps {
            if count >= crate::heap::MAX_HEAP_CHUNKS {
                break;
            }
            if !anonymous_heap_map(region) {
                continue;
            }
            if let Some(line) = self.mmap_heap_chunk(region) {
                out.push_str(&line);
                count += 1;
                continue;
            }
            if let Some(start) = self.arena_chunk_start(region) {
                self.walk_heap_chunks(start, region.end, "arena", &mut out, &mut count);
            }
        }
        if out.is_empty() {
            Ok("no heap".into())
        } else {
            Ok(out)
        }
    }

    fn walk_heap_chunks(&self, mut chunk: u64, end: u64, place: &str, out: &mut String, count: &mut usize) {
        while chunk.saturating_add(0x20) <= end && *count < crate::heap::MAX_HEAP_CHUNKS {
            let Ok(word) = self.read_u64(chunk.saturating_add(8)) else {
                break;
            };
            if crate::heap::flag_set(word, crate::heap::IS_MMAPPED) {
                break;
            }
            if !crate::heap::chunk_fits(word, chunk, end) {
                break;
            }
            let size = crate::heap::chunk_bytes(word);
            let next = chunk.saturating_add(size);
            let next_size = if next.saturating_add(16) <= end {
                self.read_u64(next.saturating_add(8)).ok()
            } else {
                None
            };
            let state = crate::heap::chunk_state(next_size, next, end);
            out.push_str(&crate::heap::format_chunk(chunk.saturating_add(16), word, state, place));
            *count += 1;
            if next <= chunk {
                break;
            }
            chunk = next;
        }
    }

    /// A malloc that glibc served with mmap. The mapping starts at the chunk,
    /// and the size word has the mmap flag.
    fn mmap_heap_chunk(&self, region: &Region) -> Option<String> {
        if region.end.saturating_sub(region.start) < 0x20 {
            return None;
        }
        let word = self.read_u64(region.start.saturating_add(8)).ok()?;
        if !crate::heap::flag_set(word, crate::heap::IS_MMAPPED) {
            return None;
        }
        if !crate::heap::chunk_fits(word, region.start, region.end) {
            return None;
        }
        Some(crate::heap::format_chunk(
            region.start.saturating_add(16),
            word,
            "used",
            "mmap",
        ))
    }

    /// First chunk of a thread arena. The mapping starts with the arena header,
    /// so the scan looks for a non-main chunk whose following chunk also fits
    /// and whose walk reaches the end of that chunk pair.
    fn arena_chunk_start(&self, region: &Region) -> Option<u64> {
        let limit = region
            .start
            .saturating_add(crate::heap::ARENA_SCAN)
            .min(region.end);
        let mut off = region.start;
        while off.saturating_add(0x20) <= limit {
            if self.arena_pair_fits(off, region.end) {
                return Some(off);
            }
            off = off.saturating_add(16);
        }
        None
    }

    fn arena_pair_fits(&self, chunk: u64, end: u64) -> bool {
        let Ok(word) = self.read_u64(chunk.saturating_add(8)) else {
            return false;
        };
        if !crate::heap::flag_set(word, crate::heap::NON_MAIN_ARENA) {
            return false;
        }
        if crate::heap::flag_set(word, crate::heap::IS_MMAPPED) || !crate::heap::chunk_fits(word, chunk, end) {
            return false;
        }
        let next = chunk.saturating_add(crate::heap::chunk_bytes(word));
        let Ok(next_word) = self.read_u64(next.saturating_add(8)) else {
            return false;
        };
        crate::heap::chunk_fits(next_word, next, end)
    }

    fn locals_text(&self) -> Result<String> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?;
        let Some(module) = self.modules.iter().find(|m| m.contains(regs.rip)) else {
            return Ok("no locals".into());
        };
        if module.name.starts_with('[') {
            return Ok("no locals".into());
        }
        let Some(cfa) = self.frame_cfa_at(regs.rip, regs.rsp, regs.rbp) else {
            return Ok("no locals".into());
        };
        let pc = regs.rip.wrapping_sub(module.bias);
        let data = std::fs::read(&module.name).map_err(|e| err(e.to_string()))?;
        let obj = object::File::parse(&*data).map_err(|e| err(e.to_string()))?;
        let names = dwarf_locals(&obj, pc, cfa, regs, |addr, n| {
            self.read_vec(addr, n).ok()
        });
        if names.is_empty() {
            Ok("no locals".into())
        } else {
            Ok(names.join("\n"))
        }
    }

    fn frame_cfa_at(&self, rip: u64, rsp: u64, rbp: u64) -> Option<u64> {
        let module = self.modules.iter().find(|m| m.contains(rip))?;
        if module.name.starts_with('[') {
            return None;
        }
        let data = std::fs::read(&module.name).ok()?;
        let obj = object::File::parse(&*data).ok()?;
        use object::{Object, ObjectSection};
        let section = obj.section_by_name(".eh_frame")?;
        let bytes = section.uncompressed_data().ok()?;
        let eh_addr = section.address().wrapping_add(module.bias);
        let text = obj
            .section_by_name(".text")
            .map(|s| s.address().wrapping_add(module.bias))
            .unwrap_or(module.base);
        let frame = gimli::EhFrame::new(&bytes, gimli::LittleEndian);
        let bases = gimli::BaseAddresses::default().set_eh_frame(eh_addr).set_text(text);
        let mut ctx = gimli::UnwindContext::new();
        use gimli::UnwindSection;
        let fde = frame.fde_for_address(&bases, rip, gimli::EhFrame::cie_from_offset).ok()?;
        let row = fde.unwind_info_for_address(&frame, &bases, &mut ctx, rip).ok()?;
        frame_cfa(row.cfa(), rip, rsp, rbp)
    }

    fn basic_block(&self, addr: u64) -> Result<BlockView> {
        let mut lines = Vec::new();
        let mut cursor = addr;
        let mut succ = Vec::new();
        for _ in 0..64 {
            let insn = self.decode_one(cursor)?;
            lines.push(format!("{cursor:#x}  {}", insn.text));
            match insn.flow {
                Flow::Cond => {
                    succ.push(insn.next);
                    if let Some(t) = insn.target {
                        succ.push(t);
                    }
                    break;
                }
                Flow::Branch | Flow::Return => {
                    if let Some(t) = insn.target {
                        succ.push(t);
                    }
                    break;
                }
                _ => cursor = insn.next,
            }
        }
        Ok(BlockView { start: addr, lines, successors: succ })
    }

    /// Function symbols, analyzed starts, and marked procedures, in address order.
    fn procedure_starts(&self) -> Vec<u64> {
        let mut starts = BTreeSet::new();
        for addr in &self.funcs {
            starts.insert(*addr);
        }
        for module in &self.modules {
            for sym in &module.symbols {
                if sym.func {
                    starts.insert(sym.addr);
                }
            }
        }
        starts.into_iter().collect()
    }

    fn neighbor_proc(&self, addr: u64, forward: bool) -> Result<(u64, String)> {
        let starts = self.procedure_starts();
        let found = neighbor_start(&starts, addr, forward).ok_or_else(|| {
            err(if forward {
                "no next procedure"
            } else {
                "no previous procedure"
            })
        })?;
        let name = self.name_of(found);
        Ok((found, name))
    }

    fn neighbor_ref(&mut self, from: u64, forward: bool) -> Result<(u64, String)> {
        let target = self.last_ref_target.unwrap_or(from);
        self.last_ref_target = Some(target);
        let mut sites = self.xrefs_to(target);
        sites.sort_unstable();
        sites.dedup();
        if sites.is_empty() {
            return Err(err(format!("no references to {target:#x}")));
        }
        let found = neighbor_start(&sites, from, forward).ok_or_else(|| {
            err(if forward {
                "no next reference"
            } else {
                "no previous reference"
            })
        })?;
        let name = self.name_of(target);
        Ok((found, name))
    }

    fn function_start(&self, addr: u64) -> u64 {
        let mut best = None;
        let consider = |best: &mut Option<u64>, cand: u64| {
            if cand <= addr && addr.saturating_sub(cand) < 0x2000 && best.is_none_or(|have| cand > have) {
                *best = Some(cand);
            }
        };
        for entry in &self.funcs {
            consider(&mut best, *entry);
        }
        for module in &self.modules {
            if !module.contains(addr) {
                continue;
            }
            for sym in &module.symbols {
                consider(&mut best, sym.addr);
            }
        }
        best.unwrap_or(addr)
    }

    fn function_end(&self, start: u64) -> u64 {
        let mut end = start.saturating_add(0x1000);
        let consider = |end: &mut u64, cand: u64| {
            if cand > start && cand < *end {
                *end = cand;
            }
        };
        for entry in &self.funcs {
            consider(&mut end, *entry);
        }
        for module in &self.modules {
            for sym in &module.symbols {
                consider(&mut end, sym.addr);
            }
        }
        end
    }

    /// Addresses a block must start at: the function entry and every branch target
    /// inside it. A later block walk stops before the next one of these.
    fn block_leaders(&self, start: u64, end: u64) -> HashSet<u64> {
        let mut leaders = HashSet::new();
        leaders.insert(start);
        let mut queue = vec![start];
        let mut seen = HashSet::new();
        while let Some(addr) = queue.pop() {
            if !seen.insert(addr) || addr < start || addr >= end {
                continue;
            }
            let mut cursor = addr;
            for _ in 0..48 {
                let Ok(insn) = self.decode_one(cursor) else { break };
                let note = |target: u64, leaders: &mut HashSet<u64>, queue: &mut Vec<u64>| {
                    if (start..end).contains(&target) && leaders.insert(target) {
                        queue.push(target);
                    }
                };
                for extra in self.edges_from(cursor) {
                    note(extra, &mut leaders, &mut queue);
                }
                let stop = match insn.flow {
                    Flow::Cond => {
                        note(insn.next, &mut leaders, &mut queue);
                        if let Some(target) = insn.target {
                            note(target, &mut leaders, &mut queue);
                        }
                        true
                    }
                    Flow::Branch => {
                        if let Some(target) = insn.target {
                            note(target, &mut leaders, &mut queue);
                        }
                        true
                    }
                    Flow::Return => true,
                    _ => {
                        cursor = insn.next;
                        false
                    }
                };
                if stop || cursor >= end {
                    break;
                }
            }
        }
        leaders
    }

    fn edges_from(&self, addr: u64) -> Vec<u64> {
        let mut out = Vec::new();
        for (target, froms) in &self.xrefs {
            if froms.contains(&addr) && !out.contains(target) {
                out.push(*target);
            }
        }
        out
    }

    fn show_addr(&self, addr: u64) -> String {
        let name = self.name_of(addr);
        let at = self.loc(addr);
        if name.is_empty() {
            at
        } else {
            format!("{name} {at}")
        }
    }

    fn define_struct(&mut self, name: &str, spec: Vec<(String, u64, String)>) -> Result<()> {
        if spec.len() < 2 {
            return Err(err("a structure needs two fields"));
        }
        let mut fields = Vec::new();
        for (field, offset, kind) in spec {
            fields.push(self.parse_field(&field, offset, &kind)?);
        }
        self.structs.insert(name.to_string(), fields);
        Ok(())
    }

    fn parse_field(&self, name: &str, offset: u64, kind: &str) -> Result<SField> {
        if let Some(other) = kind.strip_prefix('@') {
            let nested = self.structs.get(other).cloned().ok_or_else(|| err(format!("no structure {other}")))?;
            return Ok(SField { name: name.to_string(), offset, size: 0, count: 1, nested });
        }
        let (size_text, count) = if let Some((size, count)) = kind.split_once('*') {
            let count: usize = count.parse().map_err(|_| err("array count"))?;
            if count == 0 || count > 64 {
                return Err(err("array count is 1..=64"));
            }
            (size, count)
        } else {
            (kind, 1)
        };
        let size: usize = size_text.parse().map_err(|_| err("field size is 1, 2, 4, or 8"))?;
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Err(err("field size is 1, 2, 4, or 8"));
        }
        Ok(SField { name: name.to_string(), offset, size, count, nested: Vec::new() })
    }

    fn show_struct(&self, name: &str, addr: u64) -> Result<String> {
        let fields = self.structs.get(name).ok_or_else(|| err(format!("no structure {name}")))?;
        let span = fields
            .iter()
            .map(|field| field.offset as usize + field_span(field))
            .max()
            .unwrap_or(0);
        if span == 0 || span > 4096 {
            return Err(err("structure is empty"));
        }
        let mem = self.read_vec(addr, span)?;
        format_struct(fields, &mem)
    }

    fn hit_decompile(&self, addr: u64) -> Result<String> {
        let start = self.function_start(addr);
        let end = self.function_end(start);
        let mut cursor = start;
        let mut arms: Option<(u64, u64)> = None;
        for _ in 0..80 {
            if cursor >= end {
                break;
            }
            let Ok(insn) = self.decode_one(cursor) else { break };
            if arms.is_none() && insn.flow == Flow::Cond {
                if let Some(target) = insn.target {
                    let fall = insn.next;
                    if (start..end).contains(&target) && (start..end).contains(&fall) && target != fall {
                        arms = Some((fall, target));
                    }
                }
            }
            if matches!(insn.flow, Flow::Return | Flow::Branch) && insn.target.is_none() {
                break;
            }
            cursor = if matches!(insn.flow, Flow::Branch) {
                break;
            } else {
                insn.next
            };
        }
        let Some((fall, target)) = arms else {
            return Err(err("no conditional with two successors in this function"));
        };
        let any = self.exec_hits.keys().any(|rip| *rip >= start && *rip < end);
        if !any {
            return Ok("no hit trace".into());
        }
        let leaders = self.block_leaders(start, end);
        let mut order: Vec<u64> = leaders.into_iter().filter(|rip| *rip >= start && *rip < end).collect();
        order.sort_unstable();
        let ran = |arm: u64| {
            let next = order.iter().copied().find(|leader| *leader > arm).unwrap_or(end);
            self.exec_hits.keys().any(|rip| *rip >= arm && *rip < next)
        };
        let mut lines = Vec::new();
        for arm in [fall, target] {
            if ran(arm) {
                lines.push(format!("executed {arm:#x}"));
            }
        }
        if lines.is_empty() {
            Ok("no hit trace".into())
        } else {
            Ok(lines.join("\n"))
        }
    }

    fn graph_text(&self, addr: u64) -> Result<String> {
        let start = self.function_start(addr);
        let end = self.function_end(start);
        let leaders = self.block_leaders(start, end);
        let mut order: Vec<u64> = leaders.iter().copied().collect();
        order.sort_unstable();
        let mut blocks = Vec::new();
        for leader in order {
            if leader < start || leader >= end || blocks.len() >= 48 {
                continue;
            }
            let mut lines = Vec::new();
            let mut succ = Vec::new();
            let mut calls = Vec::new();
            let mut cursor = leader;
            for _ in 0..48 {
                let Ok(insn) = self.decode_one(cursor) else { break };
                lines.push(format!("{cursor:#x}  {}", insn.text));
                for extra in self.edges_from(cursor) {
                    if (start..end).contains(&extra) && !succ.contains(&extra) {
                        succ.push(extra);
                    }
                }
                let stop = match insn.flow {
                    Flow::Cond => {
                        if (start..end).contains(&insn.next) && !succ.contains(&insn.next) {
                            succ.push(insn.next);
                        }
                        if let Some(target) = insn.target {
                            if (start..end).contains(&target) && !succ.contains(&target) {
                                succ.push(target);
                            }
                        }
                        true
                    }
                    Flow::Branch | Flow::Return => {
                        if let Some(target) = insn.target {
                            if (start..end).contains(&target) && !succ.contains(&target) {
                                succ.push(target);
                            }
                        }
                        true
                    }
                    Flow::Call => {
                        if let Some(target) = insn.target {
                            calls.push(target);
                        }
                        cursor = insn.next;
                        false
                    }
                    _ => {
                        cursor = insn.next;
                        false
                    }
                };
                if stop || cursor >= end {
                    break;
                }
                // The next address starts its own block. This instruction stays here once.
                if leaders.contains(&cursor) {
                    if !succ.contains(&cursor) {
                        succ.push(cursor);
                    }
                    break;
                }
            }
            if !lines.is_empty() {
                blocks.push((leader, lines, succ, calls));
            }
        }
        blocks.sort_by_key(|(leader, _, _, _)| *leader);
        let laid = layout_blocks(&blocks.iter().map(|(leader, _, succ, _)| (*leader, succ.clone())).collect::<Vec<_>>());
        let mut out = format!("procedure {}\n", self.show_addr(start));
        if blocks.is_empty() {
            out.push_str("no blocks\n");
            return Ok(out);
        }
        for (leader, lines, succ, calls) in &blocks {
            let (x, y) = laid.get(leader).copied().unwrap_or((0, 0));
            out.push_str(&format!("block {leader:#x} pos {x},{y}\n"));
            for line in lines {
                out.push_str(&line);
                out.push('\n');
            }
            for call in calls {
                out.push_str(&format!("  call {}\n", self.show_addr(*call)));
            }
            for next in succ {
                out.push_str(&format!("  edge {leader:#x} -> {next:#x}\n"));
            }
        }
        Ok(out)
    }

    fn elf_text(&self, wanted: Option<&str>) -> Result<String> {
        let path = if let Some(wanted) = wanted {
            let Some(module) = self.named_module(Some(wanted)) else {
                return Ok("no module".into());
            };
            PathBuf::from(symbols::mapped_path(&module.name))
        } else {
            self.program_elf_path().map_err(|_| err("no program"))?
        };
        symbols::elf_dump(&path)
    }

    fn named_module(&self, wanted: Option<&str>) -> Option<&symbols::Module> {
        if let Some(wanted) = wanted {
            let needle = wanted.to_ascii_lowercase();
            self.modules.iter().find(|module| {
                let path = module.name.to_ascii_lowercase();
                let short = module.short().to_ascii_lowercase();
                path == needle || short == needle || path.ends_with(&needle) || short.contains(&needle)
            })
        } else {
            self.program_module()
        }
    }

    fn imports_text(&self, wanted: Option<&str>) -> String {
        let Some(module) = self.named_module(wanted) else {
            return "no module".into();
        };
        let mut names: Vec<&str> = module.imports.values().map(String::as_str).collect();
        names.sort_unstable();
        names.dedup();
        if names.is_empty() {
            "no imports".into()
        } else {
            names.join("\n")
        }
    }

    fn exports_text(&self, wanted: Option<&str>) -> String {
        let Some(module) = self.named_module(wanted) else {
            return "no module".into();
        };
        // A defined symbol stays an export even when a GOT slot names it too.
        // Undefined PLT names are not in `symbols`, so they stay off this list.
        let mut names: Vec<&symbols::Sym> = module
            .symbols
            .iter()
            .filter(|sym| !sym.name.is_empty() && !sym.name.contains('.'))
            .collect();
        names.sort_by(|a, b| a.name.cmp(&b.name).then(a.addr.cmp(&b.addr)));
        names.dedup_by(|a, b| a.name == b.name);
        if names.is_empty() {
            return "no exports".into();
        }
        names
            .iter()
            .map(|sym| format!("{} {:#x}", sym.name, sym.addr))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn dump_map(&self, addr: u64, path: &Path) -> Result<String> {
        let region = self
            .maps
            .iter()
            .find(|region| region.contains(addr))
            .ok_or_else(|| err("address is not mapped"))?;
        let len = (region.end - region.start) as usize;
        if len == 0 || len > crate::error::MAX_READ {
            return Err(err("mapping is too large to dump"));
        }
        let start = region.start;
        let bytes = self.read_vec(start, len)?;
        std::fs::write(path, &bytes).map_err(|e| err(format!("map dump: {e}")))?;
        Ok(format!("wrote {len} bytes from {start:#x}"))
    }

    fn thread_info(&self) -> Vec<ThreadInfo> {
        let Some(target) = self.target.as_ref() else { return Vec::new() };
        let current = target.current();
        let pid = target.pid();
        target
            .thread_ids()
            .into_iter()
            .map(|tid| {
                let running = target.is_running(tid);
                ThreadInfo {
                    tid,
                    running,
                    current: tid == current,
                    priority: task_priority(pid, tid),
                    nice: task_nice(pid, tid),
                    suspended: !running,
                    held: target.is_held(tid),
                    name: {
                        let live = task_name(pid, tid);
                        if live.is_empty() {
                            target.core_name(tid).unwrap_or_default()
                        } else {
                            live
                        }
                    },
                    fs_base: target.fs_base(tid).unwrap_or(0),
                }
            })
            .collect()
    }

    fn bp_info(&self) -> Vec<BpInfo> {
        self.bps
            .iter()
            .filter(|b| !b.temporary)
            .map(|b| BpInfo {
                addr: b.addr,
                kind: if b.once {
                    format!("{} once", b.kind.name())
                } else {
                    b.kind.name().into()
                },
                enabled: b.enabled,
                condition: b.condition.clone().unwrap_or_default(),
                log: bp_log_text(b),
                temporary: b.temporary,
                hits: b.hits,
                source: symbols::source_line(&self.modules, b.addr).unwrap_or_default(),
            })
            .collect()
    }

    fn toggle_bookmark(&mut self, addr: u64) -> Result<bool> {
        if self.bookmarks.remove(&addr) {
            return Ok(false);
        }
        if self.bookmarks.len() >= 64 {
            return Err(err("bookmark list is full"));
        }
        self.bookmarks.insert(addr);
        Ok(true)
    }

    fn remove_bookmark(&mut self, addr: u64) -> Result<()> {
        if self.bookmarks.remove(&addr) {
            Ok(())
        } else {
            Err(err(format!("no bookmark at {addr:#x}")))
        }
    }

    fn comment_rows(&self, filter: &str) -> Vec<CommentRow> {
        let needle = filter.trim().to_ascii_lowercase();
        let mut rows: Vec<CommentRow> = self
            .comments
            .iter()
            .map(|(addr, text)| CommentRow {
                addr: *addr,
                name: self.name_of(*addr),
                text: text.clone(),
            })
            .filter(|row| {
                if needle.is_empty() {
                    return true;
                }
                let addr = format!("{:#x}", row.addr);
                row.name.to_ascii_lowercase().contains(&needle)
                    || row.text.to_ascii_lowercase().contains(&needle)
                    || addr.contains(&needle)
            })
            .collect();
        rows.sort_by_key(|row| row.addr);
        rows
    }

    fn scan_switches(&self) -> Vec<disasm::Switch> {
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut found = Vec::new();
        for region in &regions {
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if buf.is_empty() {
                continue;
            }
            for table in disasm::switches(&buf, region.start, &|addr, out| self.read_bytes(addr, out)) {
                if self.switch_lands(&table) {
                    found.push(table);
                }
            }
        }
        found.sort_by_key(|table| table.at);
        found.dedup_by_key(|table| table.at);
        found
    }

    fn switch_rows(&self, filter: &str) -> Vec<SwitchRow> {
        let needle = filter.trim().to_ascii_lowercase();
        let mut rows: Vec<SwitchRow> = self
            .switches
            .iter()
            .map(|table| SwitchRow {
                addr: table.at,
                name: self.name_of(table.at),
                cases: table.cases.clone(),
                default_target: table.default_target,
            })
            .filter(|row| {
                if needle.is_empty() {
                    return true;
                }
                let addr = format!("{:#x}", row.addr);
                if row.name.to_ascii_lowercase().contains(&needle) || addr.contains(&needle) {
                    return true;
                }
                row.cases.iter().any(|case| {
                    format!("{case:#x}").contains(&needle)
                        || self.name_of(*case).to_ascii_lowercase().contains(&needle)
                }) || row.default_target.is_some_and(|addr| {
                    format!("{addr:#x}").contains(&needle) || self.name_of(addr).to_ascii_lowercase().contains(&needle)
                })
            })
            .collect();
        rows.sort_by_key(|row| row.addr);
        rows
    }

    fn switches_text(&self, filter: &str) -> String {
        const CAP: usize = 256;
        let rows = self.switch_rows(filter);
        if rows.is_empty() {
            return "no switches".into();
        }
        let shown = rows.len().min(CAP);
        let mut lines: Vec<String> = rows
            .into_iter()
            .take(CAP)
            .map(|row| {
                let mut line = if row.name.is_empty() {
                    format!("{:#x}  {} cases", row.addr, row.cases.len())
                } else {
                    format!("{:#x}  {}  {} cases", row.addr, row.name, row.cases.len())
                };
                for case in &row.cases {
                    line.push_str(&format!("  {case:#x}"));
                }
                if let Some(default_target) = row.default_target {
                    line.push_str(&format!("  default {default_target:#x}"));
                }
                line
            })
            .collect();
        if shown < self.switch_rows(filter).len() {
            lines.push(format!("{shown} shown"));
        }
        lines.join("\n")
    }

    fn scan_cascades(&self) -> Vec<disasm::Cascade> {
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut found = Vec::new();
        for region in &regions {
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if buf.is_empty() {
                continue;
            }
            for chain in disasm::cascades(&buf, region.start) {
                if self.cascade_lands(&chain) {
                    found.push(chain);
                }
            }
        }
        found.sort_by_key(|chain| chain.at);
        found.dedup_by_key(|chain| chain.at);
        found
    }

    fn cascade_lands(&self, chain: &disasm::Cascade) -> bool {
        chain.cases.iter().all(|case| self.executable(case.target))
            && chain.default_target.is_none_or(|addr| self.executable(addr))
    }

    fn cascade_rows(&self, filter: &str) -> Vec<CascadeRow> {
        let needle = filter.trim().to_ascii_lowercase();
        let mut rows: Vec<CascadeRow> = self
            .cascades
            .iter()
            .map(|chain| CascadeRow {
                addr: chain.at,
                name: self.name_of(chain.at),
                cases: chain.cases.iter().map(|case| (case.value, case.target)).collect(),
                default_target: chain.default_target,
            })
            .filter(|row| {
                if needle.is_empty() {
                    return true;
                }
                let addr = format!("{:#x}", row.addr);
                if row.name.to_ascii_lowercase().contains(&needle) || addr.contains(&needle) {
                    return true;
                }
                row.cases.iter().any(|(value, target)| {
                    format!("{value:#x}").contains(&needle)
                        || format!("{target:#x}").contains(&needle)
                        || self.name_of(*target).to_ascii_lowercase().contains(&needle)
                }) || row.default_target.is_some_and(|addr| {
                    format!("{addr:#x}").contains(&needle) || self.name_of(addr).to_ascii_lowercase().contains(&needle)
                })
            })
            .collect();
        rows.sort_by_key(|row| row.addr);
        rows
    }

    fn loop_depth_at(&self, addr: u64) -> Option<u32> {
        self.loops
            .iter()
            .filter(|item| addr >= item.start && addr <= item.end)
            .map(|item| item.depth)
            .max()
    }

    fn procedure_starts_in(&self, region: &Region) -> Vec<u64> {
        let mut starts = Vec::new();
        for module in &self.modules {
            for sym in &module.symbols {
                if sym.func && region.contains(sym.addr) {
                    starts.push(sym.addr);
                }
            }
        }
        for addr in &self.funcs {
            if region.contains(*addr) {
                starts.push(*addr);
            }
        }
        starts
    }

    fn scan_loops(&self) -> Vec<disasm::FoundLoop> {
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut found = Vec::new();
        for region in &regions {
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if buf.is_empty() {
                continue;
            }
            let starts = self.procedure_starts_in(region);
            for item in disasm::loops(&buf, region.start, &starts) {
                if self.executable(item.start) && self.executable(item.end) {
                    found.push(item);
                }
            }
        }
        found.sort_by_key(|item| item.start);
        found.dedup_by_key(|item| item.start);
        found
    }

    fn ensure_stack_preds(&mut self) {
        if let Some(rip) = self.regs.as_ref().map(|regs| regs.rip) {
            self.ensure_preds_at(rip);
        }
        if let Some(listed) = self.last_listed {
            self.ensure_preds_at(listed);
        }
    }

    fn is_proc_start(&self, addr: u64) -> bool {
        if self.funcs.contains(&addr) {
            return true;
        }
        self.modules.iter().any(|module| module.symbols.iter().any(|sym| sym.func && sym.addr == addr))
    }

    /// Procedure that contains `addr`, when `addr` sits in a known function.
    fn procedure_of(&self, addr: u64) -> Option<u64> {
        let start = self.function_start(addr);
        if !self.is_proc_start(start) || addr < start || addr >= self.function_end(start) {
            return None;
        }
        Some(start)
    }

    /// Live address of `ARG.n`, `LOCAL.n`, or `RETADDR` in the procedure that
    /// contains the current listing when the stop is in that same procedure,
    /// otherwise the procedure that contains the stop. The name is the slot
    /// address. A name outside a procedure stays unknown.
    fn stack_var_addr(&self, name: &str) -> Option<u64> {
        let slot = crate::predict::stack_slot(name)?;
        let regs = self.regs.as_ref()?;
        let listed = self.last_listed.unwrap_or(regs.rip);
        let stop_proc = self.procedure_of(regs.rip);
        let proc = match (self.procedure_of(listed), stop_proc) {
            (Some(listed_proc), Some(stop)) if listed_proc == stop => listed_proc,
            (_, Some(stop)) => stop,
            _ => return None,
        };
        if stop_proc != Some(proc) {
            return None;
        }
        let site = self.preds.get(&regs.rip)?;
        let entry = if let Some(off) = site.rsp {
            add_offset(regs.rsp, -off)
        } else if let Some(off) = site.rbp {
            add_offset(regs.rbp, -off)
        } else {
            return None;
        };
        Some(add_offset(entry, slot))
    }

    fn ensure_preds_at(&mut self, addr: u64) {
        if self.preds_ready || self.target.is_none() {
            return;
        }
        let Some(region) = self.maps.iter().find(|region| region.executable && region.readable && region.contains(addr)).cloned() else {
            return;
        };
        if !self.pred_maps.insert(region.start) {
            return;
        }
        let (sites, arities, formats) = self.scan_preds_in(&region);
        for (site_addr, site) in sites {
            self.preds.insert(site_addr, site);
        }
        for (start, count) in arities {
            self.arities.insert(start, count);
        }
        for (start, slot) in formats {
            self.formats.insert(start, slot);
        }
        self.remember_got_calls(&region);
    }

    fn ensure_got_calls_at(&mut self, addr: u64) {
        if self.target.is_none() {
            return;
        }
        let Some(region) = self
            .maps
            .iter()
            .find(|region| region.executable && region.readable && region.contains(addr))
            .cloned()
        else {
            return;
        };
        self.remember_got_calls(&region);
    }

    fn ensure_got_calls(&mut self) {
        if self.target.is_none() {
            return;
        }
        let regions: Vec<Region> = self
            .maps
            .iter()
            .filter(|r| r.executable && r.readable && program_code(r))
            .cloned()
            .collect();
        for region in &regions {
            self.remember_got_calls(region);
        }
    }

    fn remember_got_calls(&mut self, region: &Region) {
        if !self.got_maps.insert(region.start) {
            return;
        }
        if !program_code(region) {
            return;
        }
        for (addr, name) in self.scan_got_calls_in(region) {
            self.got_calls.insert(addr, name);
        }
    }

    fn scan_got_calls(&self) -> HashMap<u64, String> {
        let regions: Vec<Region> = self
            .maps
            .iter()
            .filter(|r| r.executable && r.readable && program_code(r))
            .cloned()
            .collect();
        let mut found = HashMap::new();
        for region in &regions {
            for (addr, name) in self.scan_got_calls_in(region) {
                found.insert(addr, name);
            }
        }
        found
    }

    fn scan_got_calls_in(&self, region: &Region) -> HashMap<u64, String> {
        let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
        let mut buf = self.read_mapping_bytes(region.start, len);
        if buf.is_empty() {
            return HashMap::new();
        }
        for bp in &self.bps {
            if bp.kind == Kind::Soft && bp.armed && region.contains(bp.addr) {
                let i = (bp.addr - region.start) as usize;
                if i < buf.len() {
                    buf[i] = bp.original;
                }
            }
        }
        let starts = self.procedure_starts_in(region);
        crate::predict::got_register_calls(&buf, region.start, &starts, |addr| self.got_name(addr))
    }

    fn scan_preds(&self) -> (HashMap<u64, crate::predict::Site>, HashMap<u64, usize>, HashMap<u64, usize>) {
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut found = HashMap::new();
        let mut arities = HashMap::new();
        let mut formats = HashMap::new();
        for region in &regions {
            let (sites, guessed, named) = self.scan_preds_in(region);
            for (addr, site) in sites {
                found.insert(addr, site);
            }
            for (start, count) in guessed {
                arities.insert(start, count);
            }
            for (start, slot) in named {
                formats.insert(start, slot);
            }
        }
        (found, arities, formats)
    }

    fn scan_preds_in(
        &self,
        region: &Region,
    ) -> (HashMap<u64, crate::predict::Site>, HashMap<u64, usize>, HashMap<u64, usize>) {
        let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
        let mut buf = self.read_mapping_bytes(region.start, len);
        if buf.is_empty() {
            return (HashMap::new(), HashMap::new(), HashMap::new());
        }
        for bp in &self.bps {
            if bp.kind == Kind::Soft && bp.armed && region.contains(bp.addr) {
                let i = (bp.addr - region.start) as usize;
                if i < buf.len() {
                    buf[i] = bp.original;
                }
            }
        }
        let starts = self.procedure_starts_in(region);
        let mut sites = crate::predict::predict(&buf, region.start, &starts);
        if !program_code(region) {
            return (sites, HashMap::new(), HashMap::new());
        }
        let arities = crate::predict::guess_arities(&buf, region.start, &starts, &sites);
        crate::predict::fill_stack_args(&buf, region.start, &starts, &mut sites, &arities);
        let formats = crate::predict::guess_formats(&buf, region.start, &starts, &sites, |addr| {
            self.plt_symbol(addr).or_else(|| {
                let name = self.name_of(addr);
                (!name.is_empty()).then_some(name)
            })
        });
        (sites, arities, formats)
    }

    fn predict_text(&self) -> String {
        let count = self.preds.values().filter(|site| !site.note.is_empty()).count();
        if count == 0 {
            "no predictions".into()
        } else {
            format!("{count} predictions")
        }
    }

    fn loop_rows(&self, filter: &str) -> Vec<LoopRow> {
        let needle = filter.trim().to_ascii_lowercase();
        let mut rows: Vec<LoopRow> = self
            .loops
            .iter()
            .map(|item| LoopRow {
                addr: item.start,
                name: self.name_of(item.start),
                end: item.end,
                depth: item.depth,
                parent: item.parent,
                var: item
                    .var
                    .as_ref()
                    .map(|var| format!("{} {:+}", var.loc, var.step))
                    .unwrap_or_default(),
            })
            .filter(|row| {
                if needle.is_empty() {
                    return true;
                }
                let addr = format!("{:#x}", row.addr);
                let end = format!("{:#x}", row.end);
                let depth = format!("depth {}", row.depth);
                row.name.to_ascii_lowercase().contains(&needle)
                    || addr.contains(&needle)
                    || end.contains(&needle)
                    || depth.contains(&needle)
                    || row.var.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        rows.sort_by_key(|row| row.addr);
        rows
    }

    fn loops_text(&self, filter: &str) -> String {
        const CAP: usize = 256;
        let rows = self.loop_rows(filter);
        if rows.is_empty() {
            return "no loops".into();
        }
        let shown = rows.len().min(CAP);
        let mut lines: Vec<String> = rows
            .iter()
            .take(CAP)
            .map(|row| {
                let mut line = if row.name.is_empty() {
                    format!("{:#x}  {:#x}  depth {}", row.addr, row.end, row.depth)
                } else {
                    format!("{:#x}  {}  {:#x}  depth {}", row.addr, row.name, row.end, row.depth)
                };
                if !row.var.is_empty() {
                    line.push_str("  ");
                    line.push_str(&row.var);
                }
                line
            })
            .collect();
        if shown < rows.len() {
            lines.push(format!("{shown} shown"));
        }
        lines.join("\n")
    }

    fn cascades_text(&self, filter: &str) -> String {
        const CAP: usize = 256;
        let rows = self.cascade_rows(filter);
        if rows.is_empty() {
            return "no cascades".into();
        }
        let shown = rows.len().min(CAP);
        let mut lines: Vec<String> = rows
            .iter()
            .take(CAP)
            .map(|row| {
                let mut line = if row.name.is_empty() {
                    format!("{:#x}  {} cases", row.addr, row.cases.len())
                } else {
                    format!("{:#x}  {}  {} cases", row.addr, row.name, row.cases.len())
                };
                for (value, target) in &row.cases {
                    line.push_str(&format!("  {value:#x}={target:#x}"));
                }
                if let Some(default_target) = row.default_target {
                    line.push_str(&format!("  default {default_target:#x}"));
                }
                line
            })
            .collect();
        if shown < rows.len() {
            lines.push(format!("{shown} shown"));
        }
        lines.join("\n")
    }

    fn comments_text(&self, filter: &str) -> String {
        let rows = self.comment_rows(filter);
        if rows.is_empty() {
            return "no comments".into();
        }
        rows.into_iter()
            .map(|row| {
                if row.name.is_empty() {
                    format!("{:#x}  {}", row.addr, row.text)
                } else {
                    format!("{:#x}  {}  {}", row.addr, row.name, row.text)
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn bookmark_text(&self) -> String {
        if self.bookmarks.is_empty() {
            return "no bookmarks".into();
        }
        let mut addrs: Vec<u64> = self.bookmarks.iter().copied().collect();
        addrs.sort_unstable();
        addrs
            .into_iter()
            .map(|addr| {
                let name = self.name_of(addr);
                if name.is_empty() {
                    format!("{addr:#x}")
                } else {
                    format!("{addr:#x}  {name}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn apply_bookmarks(&mut self, locs: &[String]) {
        for loc in locs {
            if let Some(addr) = symbols::resolve_loc(&self.modules, loc) {
                self.bookmarks.insert(addr);
            }
        }
    }

    fn set_label(&mut self, addr: u64, name: &str) {
        if let Some(old) = self.labels.insert(addr, name.to_string()) {
            self.label_names.remove(&old);
        }
        self.label_names.insert(name.to_string(), addr);
    }

    fn apply_prototypes(&mut self, rows: &[(String, String)]) {
        for (_, proto) in rows {
            if let Ok((key, stored)) = crate::apilib::parse_user(proto) {
                self.prototypes.insert(key, stored);
            }
        }
    }

    /// List user prototypes, show one name, record `name(args)`, or remove a name with `-`.
    fn prototype_command(&mut self, rest: &str) -> Result<String> {
        let rest = rest.trim();
        if rest.is_empty() {
            return Ok(self.prototypes_text());
        }
        if let Some(name) = rest.strip_suffix(" -").or_else(|| rest.strip_prefix("- ").map(str::trim)) {
            let name = name.trim();
            let key = crate::apilib::key(name).ok_or_else(|| err("prototype name is not a function name"))?;
            if self.prototypes.remove(key).is_some() {
                return Ok(format!("removed prototype {key}"));
            }
            return Ok(format!("no prototype {key}"));
        }
        if rest.contains('(') {
            let (key, proto) = crate::apilib::parse_user(rest).map_err(err)?;
            self.prototypes.insert(key, proto.clone());
            return Ok(proto);
        }
        let key = crate::apilib::key(rest).ok_or_else(|| err("prototype name is not a function name"))?;
        if let Some(proto) = self.prototypes.get(key) {
            return Ok(proto.clone());
        }
        if let Some(proto) = crate::apilib::prototype(rest) {
            return Ok(proto.to_string());
        }
        Ok(format!("no prototype {key}"))
    }

    fn prototypes_text(&self) -> String {
        if self.prototypes.is_empty() {
            return "no prototypes".into();
        }
        let mut rows: Vec<_> = self.prototypes.values().cloned().collect();
        rows.sort();
        rows.join("\n")
    }

    /// User prototype for this name, then the built-in table.
    fn known_prototype(&self, name: &str) -> Option<String> {
        let key = crate::apilib::key(name)?;
        if let Some(proto) = self.prototypes.get(key) {
            return Some(proto.clone());
        }
        crate::apilib::prototype(name).map(str::to_string)
    }

    /// Prototype for a call. A label is tried first, then the symbol under that label.
    fn call_prototype(&self, insn: &disasm::Decoded, shown: &str) -> Option<String> {
        if let Some(proto) = self.known_prototype(shown) {
            return Some(proto);
        }
        let target = self.resolved_call_target(insn)?;
        let raw = self
            .plt_symbol(target)
            .or_else(|| symbols::symbolize(&self.modules, target).filter(|name| !name.contains('+')))?;
        if crate::apilib::key(&raw) == crate::apilib::key(shown) {
            return None;
        }
        self.known_prototype(&raw)
    }

    fn scan_first(&mut self, ty: ValueType, mode: ScanMode, sample: Option<Vec<u8>>, hi: Option<Vec<u8>>, pattern: Option<Pattern>) -> Result<usize> {
        self.hits.clear();
        self.scan_ty = Some(ty);
        self.scan_regions(ty, mode, None, sample.as_deref(), hi.as_deref(), pattern.as_ref())?;
        Ok(self.hits.len())
    }

    fn scan_next(&mut self, mode: ScanMode, sample: Option<Vec<u8>>, hi: Option<Vec<u8>>) -> Result<usize> {
        let ty = self.scan_ty.ok_or_else(|| err("no previous scan"))?;
        let previous = std::mem::take(&mut self.hits);
        let mut next = Vec::new();
        for hit in previous {
            let width = hit.bytes.len();
            let mut buf = vec![0u8; width];
            if self.read_raw(hit.addr, &mut buf).is_err() {
                continue;
            }
            if scan::accept(mode, ty, Some(&hit.bytes), &buf, sample.as_deref(), hi.as_deref()) {
                if next.len() >= MAX_HITS {
                    return Err(err("too many hits"));
                }
                next.push(Hit { addr: hit.addr, bytes: buf });
            }
        }
        self.hits = next;
        Ok(self.hits.len())
    }

    fn scan_regions(&mut self, ty: ValueType, mode: ScanMode, _prev: Option<&[Hit]>, sample: Option<&[u8]>, hi: Option<&[u8]>, pattern: Option<&Pattern>) -> Result<()> {
        let regions: Vec<Region> = self
            .maps
            .iter()
            .filter(|r| r.readable && r.writable && r.end > r.start)
            .filter(|r| !r.path.contains("[vvar]") && !r.path.contains("[vdso]") && !r.path.contains("[vsyscall]"))
            .cloned()
            .collect();
        for region in regions {
            let mut addr = region.start;
            while addr < region.end {
                let chunk = ((region.end - addr) as usize).min(64 * 1024);
                let mut buf = vec![0u8; chunk];
                if self.read_raw(addr, &mut buf).is_err() {
                    addr = addr.saturating_add(PAGE);
                    continue;
                }
                if let Some(pattern) = pattern {
                    let n = pattern.bytes.len();
                    let mut i = 0;
                    while i + n <= buf.len() {
                        if pattern.hits_at(&buf, i) {
                            self.hits.push(Hit {
                                addr: addr + i as u64,
                                bytes: buf[i..i + n].to_vec(),
                            });
                            if self.hits.len() >= MAX_HITS {
                                return Err(err("too many hits"));
                            }
                        }
                        i += 1;
                    }
                } else {
                    let width = sample.map(|s| s.len()).or_else(|| ty.width()).unwrap_or(0);
                    if width == 0 {
                        return Err(err("scan has no width"));
                    }
                    let align = if matches!(ty, ValueType::Str | ValueType::Str16 | ValueType::Aob) { 1 } else { width };
                    let base = addr;
                    let sample = sample.map(|s| s.to_vec());
                    let hi = hi.map(|s| s.to_vec());
                    scan::scan_window(&buf, base, width, align, |_i, slice| {
                        scan::accept(mode, ty, None, slice, sample.as_deref(), hi.as_deref())
                    }, &mut self.hits)?;
                }
                addr += chunk as u64;
            }
        }
        Ok(())
    }

    fn pointer_scan(&self, addr: u64, depth: u8) -> Result<Vec<(u64, u64)>> {
        let depth = depth.clamp(1, 2);
        let level1 = self.find_qwords(addr)?;
        if depth == 1 {
            return Ok(level1.into_iter().map(|a| (a, addr)).collect());
        }
        let mut out = Vec::new();
        for slot in level1.iter().take(2000) {
            for ptr in self.find_qwords(*slot)?.into_iter().take(20) {
                out.push((ptr, *slot));
                if out.len() >= 5000 {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    /// Each chain is outermost pointer first and ends at `target`.
    /// `[grip, hold, slot, box]` means `[grip] == hold`, `[hold] == slot`, `[slot] == box`.
    fn pointer_chains(&self, target: u64, depth: u8) -> Result<Vec<Vec<u64>>> {
        let depth = depth.clamp(1, 6);
        let mut level = vec![vec![target]];
        for _ in 0..depth {
            let mut next = Vec::new();
            for chain in &level {
                let head = chain[0];
                for slot in self.find_qwords(head)?.into_iter().take(8) {
                    let mut longer = Vec::with_capacity(chain.len() + 1);
                    longer.push(slot);
                    longer.extend_from_slice(chain);
                    next.push(longer);
                    if next.len() >= 32 {
                        break;
                    }
                }
                if next.len() >= 32 {
                    break;
                }
            }
            if next.is_empty() {
                break;
            }
            level = next;
        }
        let want = depth as usize + 1;
        Ok(level.into_iter().filter(|chain| chain.len() == want).collect())
    }

    fn find_qwords(&self, target: u64) -> Result<Vec<u64>> {
        let mut found = Vec::new();
        let needle = target.to_le_bytes();
        for region in self.maps.clone() {
            if !region.readable || !region.writable {
                continue;
            }
            let mut addr = region.start;
            while addr < region.end && found.len() < 20_000 {
                let chunk = ((region.end - addr) as usize).min(64 * 1024);
                let mut buf = vec![0u8; chunk];
                if self.read_raw(addr, &mut buf).is_err() {
                    addr += PAGE;
                    continue;
                }
                let mut i = 0;
                while i + 8 <= buf.len() {
                    if buf[i..i + 8] == needle {
                        found.push(addr + i as u64);
                    }
                    i += 8;
                }
                addr += chunk as u64;
            }
        }
        Ok(found)
    }

    fn analyze(&mut self) -> Result<String> {
        let saved_xrefs = self.xrefs.clone();
        let saved_data = self.data_xrefs.clone();
        self.xrefs.clear();
        self.data_xrefs.clear();
        self.funcs.clear();
        self.strings.clear();
        self.recursive.clear();
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut insns = 0usize;
        let mut switch_cases = 0usize;
        let mut cascade_cases = 0usize;
        self.switches.clear();
        self.cascades.clear();
        self.loops.clear();
        self.preds.clear();
        self.arities.clear();
        self.formats.clear();
        self.preds_ready = false;
        self.pred_maps.clear();
        self.got_calls.clear();
        self.got_maps.clear();
        for region in &regions {
            if insns >= MAX_ANALYZE_INSNS {
                break;
            }
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if buf.is_empty() {
                continue;
            }
            let remain = MAX_ANALYZE_INSNS - insns;
            let decoded = disasm::disassemble(&buf, region.start, remain, 64);
            for insn in decoded {
                insns += 1;
                if insn.text.starts_with("db ") {
                    if insns >= MAX_ANALYZE_INSNS {
                        break;
                    }
                    continue;
                }
                if let Some(target) = insn.target {
                    self.add_xref(target, insn.addr);
                    if insn.flow == Flow::Call {
                        self.funcs.insert(target);
                        if self.function_start(insn.addr) == self.function_start(target) {
                            self.recursive.insert(self.function_start(target));
                        }
                    }
                }
                if let Some(mem) = insn.mem {
                    self.add_data_xref(mem, insn.addr);
                }
                if insns >= MAX_ANALYZE_INSNS {
                    break;
                }
            }
            let found = disasm::switches(&buf, region.start, &|addr, out| self.read_bytes(addr, out));
            for table in found {
                if !self.switch_lands(&table) {
                    continue;
                }
                switch_cases += table.cases.len();
                for target in &table.cases {
                    self.add_xref(*target, table.at);
                    self.case_label(*target);
                }
                if let Some(default_target) = table.default_target {
                    self.add_xref(default_target, table.at);
                }
                self.switches.push(table);
            }
            for chain in disasm::cascades(&buf, region.start) {
                if !self.cascade_lands(&chain) {
                    continue;
                }
                cascade_cases += chain.cases.len();
                for case in &chain.cases {
                    self.add_xref(case.target, chain.at);
                    self.case_label(case.target);
                }
                if let Some(default_target) = chain.default_target {
                    self.add_xref(default_target, chain.at);
                }
                self.cascades.push(chain);
            }
            let starts = self.procedure_starts_in(region);
            for item in disasm::loops(&buf, region.start, &starts) {
                if self.executable(item.start) && self.executable(item.end) {
                    self.loops.push(item);
                }
            }
        }
        self.switches.sort_by_key(|table| table.at);
        self.switches.dedup_by_key(|table| table.at);
        self.cascades.sort_by_key(|chain| chain.at);
        self.cascades.dedup_by_key(|chain| chain.at);
        self.loops.sort_by_key(|item| item.start);
        self.loops.dedup_by_key(|item| item.start);
        let loop_count = self.loops.len();
        let (preds, arities, formats) = self.scan_preds();
        self.preds = preds;
        self.arities = arities;
        self.formats = formats;
        self.preds_ready = true;
        self.pred_maps = self.maps.iter().filter(|r| r.executable && r.readable).map(|r| r.start).collect();
        self.got_calls = self.scan_got_calls();
        self.got_maps = self
            .maps
            .iter()
            .filter(|r| r.executable && r.readable)
            .map(|r| r.start)
            .collect();
        let pred_count = self.preds.values().filter(|site| !site.note.is_empty()).count();
        for (target, froms) in saved_xrefs {
            for from in froms {
                self.add_xref(target, from);
            }
        }
        for (target, froms) in saved_data {
            for from in froms {
                self.add_data_xref(target, from);
            }
        }
        self.apply_library_signatures();
        for addr in self.funcs.clone() {
            if self.labels.contains_key(&addr) || symbols::symbolize(&self.modules, addr).is_some_and(|s| !s.contains('+')) {
                continue;
            }
            let name = format!("sub_{addr:x}");
            self.set_label(addr, &name);
        }
        let data: Vec<Region> = self
            .maps
            .iter()
            .filter(|r| r.readable && !r.executable && !r.path.contains("[vvar]"))
            .cloned()
            .collect();
        for region in data {
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if buf.is_empty() {
                continue;
            }
            collect_strings(&buf, region.start, &mut self.strings);
            if self.strings.len() >= 4000 {
                break;
            }
        }
        let recursive = self
            .recursive
            .iter()
            .map(|addr| self.name_of(*addr))
            .filter(|name| !name.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let mut out = format!(
            "{} functions, {} xrefs, {} strings, {insns} instructions, {switch_cases} switch cases, {cascade_cases} cascade cases, {loop_count} loops, {pred_count} predictions, recursive {recursive}",
            self.funcs.len(),
            self.xrefs.len(),
            self.strings.len()
        );
        let listed = self.referenced_string_lines();
        if !listed.is_empty() {
            out.push_str("\nreferenced strings");
            for line in listed {
                out.push('\n');
                out.push_str(&line);
            }
        }
        Ok(out)
    }

    /// Strings that a recorded reference lands on. Program strings come first
    /// so a short listing still shows the launched binary.
    fn referenced_string_lines(&self) -> Vec<String> {
        let mut rows: Vec<(bool, u64, bool, &str)> = Vec::new();
        for item in &self.strings {
            if !self.string_is_referenced(item.addr, item.bytes) {
                continue;
            }
            rows.push((self.in_program(item.addr), item.addr, item.wide, item.text.as_str()));
        }
        rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let extra = rows.len().saturating_sub(200);
        rows.truncate(200);
        let mut lines: Vec<String> = rows
            .into_iter()
            .map(|(_, addr, wide, text)| {
                if wide {
                    format!("{addr:#x}  utf16 {text}")
                } else {
                    format!("{addr:#x}  {text}")
                }
            })
            .collect();
        if extra > 0 {
            lines.push(format!("... {extra} more referenced strings"));
        }
        lines
    }

    fn string_is_referenced(&self, addr: u64, len: usize) -> bool {
        let end = addr.saturating_add(len as u64);
        self.data_xrefs
            .keys()
            .chain(self.xrefs.keys())
            .any(|target| *target >= addr && *target < end)
    }

    fn in_program(&self, addr: u64) -> bool {
        let wanted = self.program_wanted_paths();
        self.maps.iter().any(|region| {
            region.contains(addr) && wanted.iter().any(|path| symbols::path_matches_map(&region.path, path))
        })
    }

    fn limits(&self, addr: u64) -> String {
        let start = self.function_start(addr);
        let end = self.function_end(start);
        format!("{start:#x} {end:#x}")
    }

    fn call_tree(&self, addr: u64) -> String {
        let mut out = String::new();
        let mut seen = HashSet::new();
        self.walk_calls(self.function_start(addr), 0, &mut seen, &mut out);
        if out.is_empty() {
            "no calls".into()
        } else {
            out
        }
    }

    fn walk_calls(&self, addr: u64, depth: usize, seen: &mut HashSet<u64>, out: &mut String) {
        if depth > 6 || !seen.insert(addr) {
            return;
        }
        let name = self.name_of(addr);
        out.push_str(&format!("{:indent$}{name} {addr:#x}\n", "", indent = depth * 2));
        let end = self.function_end(addr);
        let mut cursor = addr;
        let mut calls = Vec::new();
        for _ in 0..96 {
            if cursor >= end {
                break;
            }
            let Ok(insn) = self.decode_one(cursor) else { break };
            if insn.flow == Flow::Call {
                if let Some(target) = insn.target {
                    calls.push(self.function_start(target));
                }
            }
            if matches!(insn.flow, Flow::Return | Flow::Branch) {
                break;
            }
            cursor = insn.next;
        }
        for target in calls {
            self.walk_calls(target, depth + 1, seen, out);
        }
    }

    fn keep_ref(&mut self, addr: u64) {
        if !self.kept_refs.contains(&addr) {
            self.kept_refs.push(addr);
        }
    }

    fn refs_text(&self) -> Result<String> {
        if self.kept_refs.is_empty() {
            return Ok("no references".into());
        }
        let mut out = String::new();
        for addr in &self.kept_refs {
            for from in self.xrefs_to(*addr) {
                out.push_str(&format!("code {from:#x} -> {addr:#x}\n"));
            }
            let mut needles = vec![addr.to_le_bytes()];
            if let Some(module) = self.modules.iter().find(|module| module.contains(*addr)) {
                let offset = addr.wrapping_sub(module.bias);
                if offset != *addr {
                    needles.push(offset.to_le_bytes());
                }
            }
            for needle in needles {
                for hit in self.search_mem(&needle, 16)? {
                    if hit != *addr {
                        out.push_str(&format!("const {hit:#x} -> {addr:#x}\n"));
                    }
                }
            }
        }
        if out.is_empty() {
            Ok("no references".into())
        } else {
            Ok(out)
        }
    }

    fn signatures(&mut self, filter: &str) -> String {
        let hits = self.apply_library_signatures();
        let filter = filter.trim().to_ascii_lowercase();
        let mut out = String::new();
        for (addr, name) in hits {
            if !filter.is_empty() && !name.to_ascii_lowercase().contains(&filter) {
                continue;
            }
            out.push_str(&format!("{name} {addr:#x}\n"));
        }
        if out.is_empty() {
            "no signature".into()
        } else {
            out
        }
    }

    /// Recognize library functions in executable mappings and name an unnamed match.
    fn apply_library_signatures(&mut self) -> Vec<(u64, &'static str)> {
        let mut hits = Vec::new();
        let regions: Vec<Region> = self
            .maps
            .iter()
            .filter(|region| region.readable && region.executable)
            .filter(|region| {
                !region.path.contains("[vvar]")
                    && !region.path.contains("[vdso]")
                    && !region.path.contains("[vsyscall]")
            })
            .cloned()
            .collect();
        for region in regions {
            if hits.len() >= crate::libsig::MAX_HITS {
                break;
            }
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            for (off, name) in crate::libsig::scan(&buf) {
                let addr = region.start + off as u64;
                hits.push((addr, name));
                self.name_library_hit(addr, name);
                if hits.len() >= crate::libsig::MAX_HITS {
                    break;
                }
            }
        }
        hits.sort_by_key(|hit| hit.0);
        hits.dedup_by_key(|hit| hit.0);
        hits
    }

    /// Match functions from object files and archives, and name an unnamed hit.
    fn library_scan(&mut self, paths: &[String]) -> Result<String> {
        if self.target.is_none() {
            return Err(err("no process"));
        }
        let images = crate::libscan::load_images(paths)?;
        let regions: Vec<Region> = self
            .maps
            .iter()
            .filter(|region| region.readable && region.executable)
            .filter(|region| {
                !region.path.contains("[vvar]")
                    && !region.path.contains("[vdso]")
                    && !region.path.contains("[vsyscall]")
            })
            .cloned()
            .collect();
        let mut maps = Vec::new();
        for region in &regions {
            let len = ((region.end - region.start) as usize).min(MAX_ANALYZE_MAP);
            let buf = self.read_mapping_bytes(region.start, len);
            if !buf.is_empty() {
                maps.push((region.start, buf));
            }
        }
        let mut hits: Vec<(u64, String)> = Vec::new();
        for image in &images {
            if hits.len() >= crate::libscan::MAX_HITS {
                break;
            }
            let mut found = Vec::new();
            for (base, buf) in &maps {
                for off in crate::libscan::find_hits(buf, &image.pattern) {
                    found.push(*base + off as u64);
                    if found.len() >= 2 {
                        break;
                    }
                }
                if found.len() >= 2 {
                    break;
                }
            }
            // Two places with the same body do not pick one address.
            if found.len() != 1 {
                continue;
            }
            let addr = found[0];
            hits.push((addr, image.name.clone()));
            self.name_library_hit(addr, &image.name);
        }
        hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        hits.dedup();
        if hits.is_empty() {
            return Ok("no library match".into());
        }
        let mut out = String::new();
        for (addr, name) in hits {
            out.push_str(&format!("{name} {addr:#x}\n"));
        }
        Ok(out)
    }

    fn name_library_hit(&mut self, addr: u64, name: &str) {
        if self.exact_symbol(addr).is_some() {
            return;
        }
        if let Some(existing) = self.labels.get(&addr) {
            if !crate::libsig::is_auto_label(existing) {
                return;
            }
        }
        if self.label_names.get(name).is_some_and(|other| *other != addr) {
            return;
        }
        if symbols::find_name(&self.modules, name).is_some_and(|other| other != addr) {
            return;
        }
        self.set_label(addr, name);
        self.funcs.insert(addr);
    }

    fn constant_symbol(&self, text: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_hexdigit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let end = i;
                if i < bytes.len() && bytes[i] == b'h' {
                    i += 1;
                }
                let hex = &lower[start..end];
                if hex.len() >= 3 {
                    if let Ok(value) = u64::from_str_radix(hex, 16) {
                        if let Some(name) = self.exact_symbol(value).or_else(|| self.symbol_by_offset(value)) {
                            return Some(name);
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
        None
    }

    fn exact_symbol(&self, addr: u64) -> Option<String> {
        self.modules.iter().find_map(|module| {
            module.symbols.iter().find(|sym| sym.addr == addr && !sym.name.is_empty()).map(|sym| sym.name.clone())
        })
    }

    fn symbol_by_offset(&self, offset: u64) -> Option<String> {
        self.modules.iter().find_map(|module| {
            module
                .symbols
                .iter()
                .find(|sym| !sym.name.is_empty() && sym.addr.wrapping_sub(module.bias) == offset)
                .map(|sym| sym.name.clone())
        })
    }

    fn apply_freezes(&mut self) -> Result<()> {
        let freezes = self.freezes.clone();
        for (addr, bytes) in freezes {
            let _ = self.write_raw(addr, &bytes);
        }
        Ok(())
    }

    fn user_session(&self) -> Session {
        let mut labels = Vec::new();
        for (addr, name) in &self.labels {
            labels.push((self.loc(*addr), name.clone()));
        }
        let mut comments = Vec::new();
        for (addr, text) in &self.comments {
            comments.push((self.loc(*addr), text.clone()));
        }
        let mut prototypes: Vec<(String, String)> = self
            .prototypes
            .iter()
            .map(|(name, proto)| (name.clone(), proto.clone()))
            .collect();
        prototypes.sort_by(|a, b| a.0.cmp(&b.0));
        let mut marks: Vec<u64> = self.bookmarks.iter().copied().collect();
        marks.sort_unstable();
        let bookmarks = marks.into_iter().map(|addr| self.loc(addr)).collect();
        let breakpoints = self
            .bps
            .iter()
            .filter(|b| !b.temporary)
            .map(|b| SavedBp {
                loc: self.loc(b.addr),
                kind: b.kind.name().into(),
                len: b.len,
                enabled: b.enabled,
                condition: b.condition.clone(),
                log_only: b.log_only,
                log_text: b.log_text.clone(),
                once: b.once,
                log_args: b.log_args,
                log_ret: b.log_ret,
            })
            .collect();
        Session {
            version: 1,
            labels,
            comments,
            breakpoints,
            watches: self.watches.clone(),
            bookmarks,
            note: self.note.clone(),
            prototypes,
        }
    }

    fn save_session(&self, path: &Path) -> Result<()> {
        self.user_session().save(path)
    }

    fn begin_auto_session(&mut self) {
        if !self.auto_session {
            return;
        }
        self.save_auto_session();
        self.clear_user_session();
    }

    fn clear_user_session(&mut self) {
        self.bps.clear();
        self.labels.clear();
        self.label_names.clear();
        self.comments.clear();
        self.prototypes.clear();
        self.switches.clear();
        self.cascades.clear();
        self.loops.clear();
        self.preds.clear();
        self.arities.clear();
        self.formats.clear();
        self.preds_ready = false;
        self.pred_maps.clear();
        self.got_calls.clear();
        self.got_maps.clear();
        self.watches.clear();
        self.bookmarks.clear();
        self.pending_bps.clear();
        self.note.clear();
    }

    fn remember_session_key(&mut self) {
        self.session_key = self.session_program();
    }

    fn session_program(&self) -> Option<PathBuf> {
        if let Ok(path) = self.program_elf_path() {
            return Some(path);
        }
        if let Some(key) = &self.session_key {
            return Some(key.clone());
        }
        self.launched.as_ref().map(|(path, _, _)| path.clone())
    }

    fn auto_session_path(&self) -> Option<PathBuf> {
        if !self.auto_session {
            return None;
        }
        let program = self.session_program()?;
        Some(crate::session::file_for(&self.session_dir, &program))
    }

    fn save_auto_session(&mut self) {
        let Some(path) = self.auto_session_path() else {
            return;
        };
        match self.user_session().save(&path) {
            Ok(()) => self.log_line(format!("session saved to {}", path.display())),
            Err(e) => self.log_line(format!("session not saved: {e}")),
        }
    }

    fn restore_auto_session(&mut self) {
        let Some(path) = self.auto_session_path() else {
            return;
        };
        if !path.is_file() {
            return;
        }
        match self.load_session(&path) {
            Ok(()) => self.log_line(format!("session restored from {}", path.display())),
            Err(e) => self.log_line(format!("session not restored: {e}")),
        }
    }

    fn loc(&self, addr: u64) -> String {
        if let Some((name, off)) = symbols::module_offset(&self.modules, addr) {
            format!("{name}+{off:#x}")
        } else {
            format!("{addr:#x}")
        }
    }

    fn load_session(&mut self, path: &Path) -> Result<()> {
        let session = Session::load(path)?;
        if session.version != 1 {
            return Err(err("unsupported session version"));
        }
        self.pending_bps = session.breakpoints;
        self.watches = session.watches;
        for (loc, name) in session.labels {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.set_label(addr, &name);
            }
        }
        for (loc, text) in session.comments {
            if let Some(addr) = symbols::resolve_loc(&self.modules, &loc) {
                self.comments.insert(addr, text);
            }
        }
        self.apply_prototypes(&session.prototypes);
        self.apply_bookmarks(&session.bookmarks);
        self.note = session.note;
        self.apply_pending();
        self.log_line(format!("session loaded from {}", path.display()));
        Ok(())
    }

    fn apply_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending_bps);
        let mut keep = Vec::new();
        for bp in pending {
            let Some(addr) = symbols::resolve_loc(&self.modules, &bp.loc) else {
                keep.push(bp);
                continue;
            };
            let applied = match bp.kind.as_str() {
                "soft" => self
                    .add_soft(addr, bp.condition.clone(), bp.log_only, bp.log_text.clone(), false, bp.once)
                    .is_ok(),
                "hw exec" => self
                    .add_hw(
                        addr,
                        Kind::HwExec,
                        bp.len.max(1),
                        0,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                "hw write" => self
                    .add_hw(
                        addr,
                        Kind::HwWrite,
                        bp.len.max(1),
                        0,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                "hw access" => self
                    .add_hw(
                        addr,
                        Kind::HwAccess,
                        bp.len.max(1),
                        0,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                "page write" => self
                    .add_page(
                        addr,
                        bp.len.max(1),
                        Kind::PageWrite,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                "page access" => self
                    .add_page(
                        addr,
                        bp.len.max(1),
                        Kind::PageAccess,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                "page exec" => self
                    .add_page(
                        addr,
                        bp.len.max(1),
                        Kind::PageExec,
                        bp.condition.clone(),
                        bp.log_only,
                        bp.log_text.clone(),
                    )
                    .is_ok(),
                _ => false,
            };
            if applied {
                let _ = self.mark_call_log(addr, bp.log_args, bp.log_ret);
            }
            if applied && !bp.enabled {
                let _ = self.set_enabled(addr, false);
            }
        }
        self.pending_bps = keep;
    }
}

fn bp_log_text(bp: &Bp) -> String {
    if !bp.log_only && bp.log_text.is_none() && !bp.log_args && !bp.log_ret {
        return String::new();
    }
    let text = bp.log_text.clone().unwrap_or_default();
    let mut shown = if bp.log_only {
        if text.is_empty() {
            "log continue".into()
        } else {
            format!("log continue {text}")
        }
    } else if text.is_empty() && (bp.log_args || bp.log_ret) && bp.log_text.is_none() {
        String::new()
    } else if text.is_empty() {
        "log".into()
    } else {
        format!("log {text}")
    };
    if bp.log_args {
        if !shown.is_empty() {
            shown.push(' ');
        }
        shown.push_str("args");
    }
    if bp.log_ret {
        if !shown.is_empty() {
            shown.push(' ');
        }
        shown.push_str("ret");
    }
    shown
}

fn seq_text(text: &str, extra: &str) -> String {
    if extra.is_empty() {
        text.to_string()
    } else {
        format!("{text}  {extra}")
    }
}

/// Registers and flags the remaining sequence parts still need left alone.
struct SeqKeep {
    gpr: u16,
    flags: bool,
}

/// True when `insn` may sit in an `ignore` gap before `parts[from..]`.
fn seq_can_skip(insn: &disasm::Decoded, parts: &[String], from: usize, binds: &DepBind) -> bool {
    if insn.text.starts_with("db ") {
        return false;
    }
    if matches!(insn.flow, Flow::Call | Flow::Branch | Flow::Return) {
        return false;
    }
    let keep = seq_keep(parts, from, binds);
    let Some((written, flags)) = disasm::insn_side_effects(&insn.bytes, insn.addr) else {
        return false;
    };
    if keep.flags && flags {
        return false;
    }
    written & keep.gpr == 0
}

fn seq_keep(parts: &[String], from: usize, binds: &DepBind) -> SeqKeep {
    let mut keep = SeqKeep { gpr: 0, flags: false };
    for slot in &binds.slot {
        for name in slot.iter().flatten() {
            if let Some(index) = gpr_family_name(name) {
                keep.gpr |= 1 << index;
            }
        }
    }
    for part in parts.get(from..).unwrap_or(&[]) {
        let (mnem, rest) = part
            .split_once(char::is_whitespace)
            .map(|(word, rest)| (word, rest.trim()))
            .unwrap_or((part.as_str(), ""));
        if query_reads_flags(mnem) || mnemonic_class(mnem) {
            keep.flags = true;
        }
        for token in memory_tokens(rest) {
            if let Some((which, bits)) = depending_reg(&token) {
                if let Some(name) = binds.slot[which][width_slot(bits)].as_deref() {
                    if let Some(index) = gpr_family_name(name) {
                        keep.gpr |= 1 << index;
                    }
                }
                continue;
            }
            if reg_class(&token).is_some() {
                continue;
            }
            if let Some(index) = gpr_family_name(&token) {
                keep.gpr |= 1 << index;
            }
        }
    }
    keep
}

fn query_reads_flags(mnem: &str) -> bool {
    matches!(
        mnem,
        "ja" | "jae"
            | "jb"
            | "jbe"
            | "jc"
            | "je"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "jna"
            | "jnae"
            | "jnb"
            | "jnbe"
            | "jnc"
            | "jne"
            | "jng"
            | "jnge"
            | "jnl"
            | "jnle"
            | "jno"
            | "jnp"
            | "jns"
            | "jnz"
            | "jo"
            | "jp"
            | "jpe"
            | "jpo"
            | "js"
            | "jz"
            | "seta"
            | "setae"
            | "setb"
            | "setbe"
            | "setc"
            | "sete"
            | "setg"
            | "setge"
            | "setl"
            | "setle"
            | "setna"
            | "setnae"
            | "setnb"
            | "setnbe"
            | "setnc"
            | "setne"
            | "setng"
            | "setnge"
            | "setnl"
            | "setnle"
            | "setno"
            | "setnp"
            | "setns"
            | "setnz"
            | "seto"
            | "setp"
            | "setpe"
            | "setpo"
            | "sets"
            | "setz"
            | "cmova"
            | "cmovae"
            | "cmovb"
            | "cmovbe"
            | "cmovc"
            | "cmove"
            | "cmovg"
            | "cmovge"
            | "cmovl"
            | "cmovle"
            | "cmovna"
            | "cmovnae"
            | "cmovnb"
            | "cmovnbe"
            | "cmovnc"
            | "cmovne"
            | "cmovng"
            | "cmovnge"
            | "cmovnl"
            | "cmovnle"
            | "cmovno"
            | "cmovnp"
            | "cmovns"
            | "cmovnz"
            | "cmovo"
            | "cmovp"
            | "cmovpe"
            | "cmovpo"
            | "cmovs"
            | "cmovz"
            | "adc"
            | "sbb"
            | "rcl"
            | "rcr"
            | "adcx"
            | "adox"
            | "lahf"
            | "pushf"
            | "pushfq"
    )
}

fn gpr_family_name(name: &str) -> Option<u8> {
    Some(match name {
        "al" | "ah" | "ax" | "eax" | "rax" => 0,
        "cl" | "ch" | "cx" | "ecx" | "rcx" => 1,
        "dl" | "dh" | "dx" | "edx" | "rdx" => 2,
        "bl" | "bh" | "bx" | "ebx" | "rbx" => 3,
        "spl" | "sp" | "esp" | "rsp" => 4,
        "bpl" | "bp" | "ebp" | "rbp" => 5,
        "sil" | "si" | "esi" | "rsi" => 6,
        "dil" | "di" | "edi" | "rdi" => 7,
        "r8b" | "r8w" | "r8d" | "r8" => 8,
        "r9b" | "r9w" | "r9d" | "r9" => 9,
        "r10b" | "r10w" | "r10d" | "r10" => 10,
        "r11b" | "r11w" | "r11d" | "r11" => 11,
        "r12b" | "r12w" | "r12d" | "r12" => 12,
        "r13b" | "r13w" | "r13d" | "r13" => 13,
        "r14b" | "r14w" | "r14d" | "r14" => 14,
        "r15b" | "r15w" | "r15d" | "r15" => 15,
        _ => return None,
    })
}

fn code_region(region: &Region) -> bool {
    region.executable
        && region.readable
        && !region.path.contains("[vdso]")
        && !region.path.contains("[vsyscall]")
        && !region.path.contains("[vvar]")
}

/// True when a direct jump from outside `[start, end)` lands strictly after `start`.
/// A jump whose source sits inside the same span is left alone.
fn outside_jump_lands(jumps: &HashMap<u64, Vec<u64>>, start: u64, end: u64) -> bool {
    if end <= start.saturating_add(1) {
        return false;
    }
    let mut addr = start + 1;
    while addr < end {
        if let Some(froms) = jumps.get(&addr) {
            if froms.iter().any(|from| *from < start || *from >= end) {
                return true;
            }
        }
        addr += 1;
    }
    false
}

fn decode_at(buf: &[u8], base: u64, addr: u64) -> Option<disasm::Decoded> {
    let off = addr.checked_sub(base)? as usize;
    if off >= buf.len() {
        return None;
    }
    disasm::disassemble(&buf[off..], addr, 1, 64).into_iter().next()
}

fn row_addr(row: &str) -> Option<u64> {
    let token = row.split_whitespace().next()?;
    u64::from_str_radix(token.trim_start_matches("0x"), 16).ok()
}

fn asm_match(hay: &str, query: &str) -> bool {
    asm_match_bind(hay, query, &mut DepBind::new())
}

fn asm_match_bind(hay: &str, query: &str, binds: &mut DepBind) -> bool {
    let mut trial = binds.clone();
    if asm_match_inner(hay, query, &mut trial) {
        *binds = trial;
        true
    } else {
        false
    }
}

fn asm_match_inner(hay: &str, query: &str, binds: &mut DepBind) -> bool {
    let (mnem, rest) = query
        .split_once(char::is_whitespace)
        .map(|(word, rest)| (word, rest.trim()))
        .unwrap_or((query, ""));
    let Some(word) = hay.split_whitespace().next() else {
        return false;
    };
    if !mnemonic_match(mnem, word) {
        return false;
    }
    if rest.is_empty() || rest == "?" {
        return true;
    }
    let Some(hay_rest) = hay.split_once(char::is_whitespace).map(|(_, rest)| rest.trim()) else {
        return false;
    };
    let imprecise = query_imprecise(rest);
    if !imprecise && !rest.contains(',') && !rest.split_whitespace().any(|part| part == "?") {
        return hay.contains(rest);
    }
    let query_ops: Vec<&str> = rest.split(',').map(str::trim).collect();
    let hay_ops: Vec<&str> = hay_rest.split(',').map(str::trim).collect();
    // `mov R32` names the destination. A single class token matches that first operand.
    if imprecise && query_ops.len() == 1 && hay_ops.len() != 1 {
        let matched = operand_match(query_ops[0], hay_ops[0], binds);
        // `r8` is also a register name. Match that destination spelling, not a later operand.
        if matched || (query_ops[0] == "r8" && hay_ops[0] == "r8") {
            return true;
        }
        // Linux listings put the TLS canary prefix on the source, as in `mov rax,fs:[28h]`.
        return query_ops[0] == "seg" && hay_ops.iter().skip(1).any(|have| operand_match("seg", have, binds));
    }
    if query_ops.len() != hay_ops.len() {
        return false;
    }
    query_ops
        .iter()
        .zip(hay_ops)
        .all(|(want, have)| operand_match(want, have, binds))
}

fn mnemonic_match(query: &str, hay: &str) -> bool {
    query == hay
        || match query {
            "jcc" => is_jcc_mnem(hay),
            "setcc" => is_setcc_mnem(hay),
            "cmovcc" => is_cmovcc_mnem(hay),
            "fcmovcc" => is_fcmovcc_mnem(hay),
            _ => false,
        }
}

fn mnemonic_class(mnem: &str) -> bool {
    matches!(mnem, "jcc" | "setcc" | "cmovcc" | "fcmovcc")
}

fn cond_suffix(text: &str) -> bool {
    matches!(
        text,
        "a" | "ae"
            | "b"
            | "be"
            | "c"
            | "e"
            | "g"
            | "ge"
            | "l"
            | "le"
            | "na"
            | "nae"
            | "nb"
            | "nbe"
            | "nc"
            | "ne"
            | "ng"
            | "nge"
            | "nl"
            | "nle"
            | "no"
            | "np"
            | "ns"
            | "nz"
            | "o"
            | "p"
            | "pe"
            | "po"
            | "s"
            | "z"
    )
}

fn is_jcc_mnem(mnem: &str) -> bool {
    mnem != "jmp" && mnem.strip_prefix('j').is_some_and(cond_suffix)
}

fn is_setcc_mnem(mnem: &str) -> bool {
    mnem.strip_prefix("set").is_some_and(cond_suffix)
}

fn is_cmovcc_mnem(mnem: &str) -> bool {
    mnem.strip_prefix("cmov").is_some_and(cond_suffix)
}

fn is_fcmovcc_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe" | "fcmovnu"
    )
}

fn query_imprecise(rest: &str) -> bool {
    rest.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| {
            matches!(
                token,
                "any" | "const" | "r8" | "r16" | "r32" | "r64" | "ssereg" | "fpureg" | "mmxreg" | "seg" | "crreg" | "drreg"
            ) || depending_reg(token).is_some()
        })
}

fn operand_match(want: &str, have: &str, binds: &mut DepBind) -> bool {
    if want == "?" || want == "any" {
        return !have.is_empty();
    }
    if want == "const" {
        return is_const_operand(have);
    }
    if let Some(bits) = reg_class(want) {
        // `R8` is the 8-bit class. The register named `r8` still matches that spelling,
        // but a memory operand that only uses `r8` in the address is not an 8-bit destination.
        return bare_reg_class(have, bits) || (want == "r8" && have.trim() == "r8");
    }
    if extra_reg_class(want).is_some() {
        // A class token names a register of that class. A memory operand that only uses
        // the class register in the address is not a bare destination. `SEG` also matches
        // the prefixed form the listing prints, such as `fs:[28h]`.
        return bare_extra_class(have, want);
    }
    if let Some((which, bits)) = depending_reg(want) {
        return bind_bare_dep(binds, which, bits, have);
    }
    if want.contains('[') && query_imprecise(want) {
        return memory_pattern_match(want, have, binds);
    }
    have.contains(want)
}

/// Depending-register slots for one `findasm` instruction or one `findseq`.
/// `A` of a width is the same slot as `RA` or `R32A`. `B` is the other letter.
#[derive(Clone, Default)]
struct DepBind {
    slot: [[Option<String>; 4]; 2],
}

impl DepBind {
    fn new() -> Self {
        Self::default()
    }
}

fn width_slot(bits: u8) -> usize {
    match bits {
        8 => 0,
        16 => 1,
        32 => 2,
        _ => 3,
    }
}

fn depending_reg(token: &str) -> Option<(usize, u8)> {
    match token {
        "ra" | "r32a" => Some((0, 32)),
        "rb" | "r32b" => Some((1, 32)),
        "r8a" => Some((0, 8)),
        "r8b" => Some((1, 8)),
        "r16a" => Some((0, 16)),
        "r16b" => Some((1, 16)),
        "r64a" => Some((0, 64)),
        "r64b" => Some((1, 64)),
        _ => None,
    }
}

fn bind_bare_dep(binds: &mut DepBind, which: usize, bits: u8, have: &str) -> bool {
    if !bare_reg_class(have, bits) {
        return false;
    }
    bind_dep_name(binds, which, bits, have.trim())
}

fn bind_dep_name(binds: &mut DepBind, which: usize, bits: u8, name: &str) -> bool {
    let wi = width_slot(bits);
    let other = 1 - which;
    if binds.slot[other][wi].as_deref() == Some(name) {
        return false;
    }
    if let Some(prev) = binds.slot[which][wi].clone() {
        return prev == name;
    }
    binds.slot[which][wi] = Some(name.to_string());
    true
}

fn reg_class(token: &str) -> Option<u8> {
    match token {
        "r8" => Some(8),
        "r16" => Some(16),
        "r32" => Some(32),
        "r64" => Some(64),
        _ => None,
    }
}

fn extra_reg_class(token: &str) -> Option<&'static str> {
    match token {
        "ssereg" => Some("ssereg"),
        "fpureg" => Some("fpureg"),
        "mmxreg" => Some("mmxreg"),
        "seg" => Some("seg"),
        "crreg" => Some("crreg"),
        "drreg" => Some("drreg"),
        _ => None,
    }
}

fn bare_extra_class(have: &str, class: &str) -> bool {
    match class {
        "ssereg" => is_sse_reg(have.trim()),
        "fpureg" => is_fpu_reg(have.trim()),
        "mmxreg" => is_mmx_reg(have.trim()),
        "seg" => is_seg_reg(have.trim()) || seg_prefixed_mem(have),
        "crreg" => is_cr_reg(have.trim()),
        "drreg" => is_dr_reg(have.trim()),
        _ => false,
    }
}

fn is_sse_reg(name: &str) -> bool {
    matches!(
        name,
        "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" | "xmm8" | "xmm9" | "xmm10"
            | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15"
    )
}

fn is_fpu_reg(name: &str) -> bool {
    matches!(name, "st" | "st(0)" | "st(1)" | "st(2)" | "st(3)" | "st(4)" | "st(5)" | "st(6)" | "st(7)")
}

fn is_mmx_reg(name: &str) -> bool {
    matches!(name, "mm0" | "mm1" | "mm2" | "mm3" | "mm4" | "mm5" | "mm6" | "mm7")
}

fn is_seg_reg(name: &str) -> bool {
    matches!(name, "es" | "cs" | "ss" | "ds" | "fs" | "gs")
}

fn is_cr_reg(name: &str) -> bool {
    matches!(name, "cr0" | "cr1" | "cr2" | "cr3" | "cr4" | "cr5" | "cr6" | "cr7")
}

fn is_dr_reg(name: &str) -> bool {
    matches!(name, "dr0" | "dr1" | "dr2" | "dr3" | "dr4" | "dr5" | "dr6" | "dr7")
}

fn seg_prefix_name(operand: &str) -> Option<&str> {
    let text = operand.trim();
    let bracket = text.find('[')?;
    let prefix = text[..bracket].trim().strip_suffix(':')?.trim();
    is_seg_reg(prefix).then_some(prefix)
}

fn seg_prefixed_mem(operand: &str) -> bool {
    seg_prefix_name(operand).is_some() && memory_inner(operand).is_some()
}

fn want_seg_prefix(want: &str) -> Option<&str> {
    let text = want.trim();
    let bracket = text.find('[')?;
    let prefix = text[..bracket].trim().strip_suffix(':')?.trim();
    if prefix == "seg" || is_seg_reg(prefix) {
        Some(prefix)
    } else {
        None
    }
}

fn address_reg(token: &str) -> bool {
    reg_width(token).is_some() || is_sse_reg(token) || is_mmx_reg(token) || is_seg_reg(token) || is_cr_reg(token) || is_dr_reg(token)
}

fn extra_class_in_address(class: &str, have_regs: &[String], have: &str) -> bool {
    match class {
        "ssereg" => have_regs.iter().any(|reg| is_sse_reg(reg)),
        "fpureg" => have_regs.iter().any(|reg| is_fpu_reg(reg)),
        "mmxreg" => have_regs.iter().any(|reg| is_mmx_reg(reg)),
        "seg" => seg_prefixed_mem(have) || have_regs.iter().any(|reg| is_seg_reg(reg)),
        "crreg" => have_regs.iter().any(|reg| is_cr_reg(reg)),
        "drreg" => have_regs.iter().any(|reg| is_dr_reg(reg)),
        _ => false,
    }
}

fn bare_reg_class(have: &str, bits: u8) -> bool {
    let name = have.trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    reg_width(name) == Some(bits)
}

fn reg_width(name: &str) -> Option<u8> {
    const R8: &[&str] = &[
        "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b",
        "r11b", "r12b", "r13b", "r14b", "r15b",
    ];
    const R16: &[&str] = &[
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w",
        "r15w",
    ];
    const R32: &[&str] = &[
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d",
        "r14d", "r15d", "eip",
    ];
    const R64: &[&str] = &[
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
        "r15", "rip",
    ];
    if R8.contains(&name) {
        Some(8)
    } else if R16.contains(&name) {
        Some(16)
    } else if R32.contains(&name) {
        Some(32)
    } else if R64.contains(&name) {
        Some(64)
    } else {
        None
    }
}

fn is_const_operand(have: &str) -> bool {
    let text = have.trim();
    let text = text
        .strip_prefix("short ")
        .or_else(|| text.strip_prefix("near "))
        .unwrap_or(text)
        .trim();
    is_const_text(text)
}

fn is_const_text(text: &str) -> bool {
    let text = text.strip_prefix(['+', '-']).unwrap_or(text);
    if text.is_empty() {
        return false;
    }
    if let Some(hex) = text.strip_suffix('h') {
        return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
    }
    if let Some(hex) = text.strip_prefix("0x") {
        return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
    }
    text.chars().all(|c| c.is_ascii_digit())
}

fn memory_inner(operand: &str) -> Option<&str> {
    let start = operand.find('[')?;
    let end = operand.rfind(']')?;
    (end > start).then_some(&operand[start + 1..end])
}

fn memory_pattern_match(want: &str, have: &str, binds: &mut DepBind) -> bool {
    let Some(want_inner) = memory_inner(want) else {
        return false;
    };
    let Some(have_inner) = memory_inner(have) else {
        return false;
    };
    if let Some(prefix) = want_seg_prefix(want) {
        let Some(have_prefix) = seg_prefix_name(have) else {
            return false;
        };
        if prefix != "seg" && prefix != have_prefix {
            return false;
        }
    }
    let have_regs = register_tokens(have_inner);
    let have_disp = memory_displacements(have_inner);
    let tokens = memory_tokens(want_inner);
    memory_tokens_match(&tokens, 0, &have_regs, &have_disp, have, binds)
}

fn memory_tokens_match(
    tokens: &[String],
    index: usize,
    have_regs: &[String],
    have_disp: &[String],
    have: &str,
    binds: &mut DepBind,
) -> bool {
    let Some(token) = tokens.get(index) else {
        return true;
    };
    if token == "any" {
        return memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
    }
    if token == "const" {
        return !have_disp.is_empty() && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
    }
    if let Some(bits) = reg_class(token) {
        let class_hit = have_regs.iter().any(|reg| reg_width(reg) == Some(bits));
        let named_r8 = token == "r8" && have_regs.iter().any(|reg| reg == "r8");
        return (class_hit || named_r8) && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
    }
    if extra_reg_class(token).is_some() {
        return extra_class_in_address(token, have_regs, have)
            && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
    }
    if let Some((which, bits)) = depending_reg(token) {
        if let Some(bound) = binds.slot[which][width_slot(bits)].clone() {
            return have_regs.iter().any(|reg| reg == &bound)
                && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
        }
        for reg in have_regs {
            if reg_width(reg) != Some(bits) {
                continue;
            }
            let mut next = binds.clone();
            if bind_dep_name(&mut next, which, bits, reg)
                && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, &mut next)
            {
                *binds = next;
                return true;
            }
        }
        return false;
    }
    if address_reg(token) {
        return have_regs.iter().any(|reg| reg == token)
            && memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds);
    }
    if is_const_text(token) && !have_disp.iter().any(|disp| disp == token) {
        return false;
    }
    memory_tokens_match(tokens, index + 1, have_regs, have_disp, have, binds)
}

fn memory_tokens(inner: &str) -> Vec<String> {
    inner
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(|token| token.to_string())
        .collect()
}

fn register_tokens(text: &str) -> Vec<String> {
    memory_tokens(text)
        .into_iter()
        .filter(|token| address_reg(token))
        .collect()
}

fn memory_displacements(inner: &str) -> Vec<String> {
    let bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let token = &inner[start..i];
            if is_const_text(token) {
                out.push(token.to_string());
            }
            continue;
        }
        i += 1;
    }
    out
}

fn reg_delta(prev: &RegSet, now: &RegSet) -> String {
    let pairs = [
        ("rax", prev.rax, now.rax),
        ("rbx", prev.rbx, now.rbx),
        ("rcx", prev.rcx, now.rcx),
        ("rdx", prev.rdx, now.rdx),
        ("rsi", prev.rsi, now.rsi),
        ("rdi", prev.rdi, now.rdi),
        ("rbp", prev.rbp, now.rbp),
        ("rsp", prev.rsp, now.rsp),
        ("r8", prev.r8, now.r8),
        ("r9", prev.r9, now.r9),
        ("r10", prev.r10, now.r10),
        ("r11", prev.r11, now.r11),
        ("r12", prev.r12, now.r12),
        ("r13", prev.r13, now.r13),
        ("r14", prev.r14, now.r14),
        ("r15", prev.r15, now.r15),
        ("eflags", prev.eflags, now.eflags),
    ];
    let mut parts = Vec::new();
    for (name, old, new) in pairs {
        if old != new {
            parts.push(format!("{name}={new:#x}"));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("  {}", parts.join(" "))
    }
}

fn parse_user_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn frame_cfa(rule: &gimli::CfaRule<usize>, rip: u64, rsp: u64, rbp: u64) -> Option<u64> {
    match rule {
        gimli::CfaRule::RegisterAndOffset { register, offset } => {
            let base = dwarf_reg(register.0, rip, rsp, rbp)?;
            Some(base.wrapping_add(*offset as u64))
        }
        gimli::CfaRule::Expression(_) => None,
    }
}

fn dwarf_locals(
    obj: &object::File,
    pc: u64,
    cfa: u64,
    regs: &RegSet,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Vec<String> {
    use gimli::{AttributeValue, EndianSlice, LittleEndian, SectionId};
    use object::{Object, ObjectSection};
    let mut owned: Vec<(&str, Vec<u8>)> = Vec::new();
    for name in [
        ".debug_abbrev",
        ".debug_addr",
        ".debug_aranges",
        ".debug_info",
        ".debug_line",
        ".debug_line_str",
        ".debug_loc",
        ".debug_loclists",
        ".debug_ranges",
        ".debug_rnglists",
        ".debug_str",
        ".debug_str_offsets",
        ".debug_types",
    ] {
        let bytes = obj
            .section_by_name(name)
            .and_then(|s| s.uncompressed_data().ok())
            .map(|c| c.into_owned())
            .unwrap_or_default();
        owned.push((name, bytes));
    }
    let slice = |name: &str| -> EndianSlice<LittleEndian> {
        let bytes = owned.iter().find(|(n, _)| *n == name).map(|(_, b)| b.as_slice()).unwrap_or(b"");
        EndianSlice::new(bytes, LittleEndian)
    };
    let dwarf = match gimli::Dwarf::load(|id: SectionId| -> std::result::Result<EndianSlice<LittleEndian>, gimli::Error> {
        Ok(slice(id.name()))
    }) {
        Ok(dwarf) => dwarf,
        Err(_) => return Vec::new(),
    };
    let mut units = dwarf.units();
    let mut found = Vec::new();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let mut entries = unit.entries();
        let mut depth = 0isize;
        let mut func_depth = None;
        while let Ok(Some((delta, entry))) = entries.next_dfs() {
            depth += delta;
            if func_depth.is_none() {
                if entry.tag() != gimli::DW_TAG_subprogram {
                    continue;
                }
                let low = match entry.attr_value(gimli::DW_AT_low_pc) {
                    Ok(Some(AttributeValue::Addr(addr))) => addr,
                    _ => continue,
                };
                let high = match entry.attr_value(gimli::DW_AT_high_pc) {
                    Ok(Some(AttributeValue::Addr(addr))) => addr,
                    Ok(Some(AttributeValue::Udata(n))) => low.wrapping_add(n),
                    _ => continue,
                };
                if pc < low || pc >= high {
                    continue;
                }
                func_depth = Some(depth);
                continue;
            }
            if depth <= func_depth.unwrap_or(0) {
                break;
            }
            if depth != func_depth.unwrap_or(0) + 1 {
                continue;
            }
            let tag = entry.tag();
            if tag != gimli::DW_TAG_formal_parameter && tag != gimli::DW_TAG_variable {
                continue;
            }
            let Ok(Some(name_attr)) = entry.attr(gimli::DW_AT_name) else { continue };
            let Ok(name) = dwarf.attr_string(&unit, name_attr.value()) else { continue };
            let Ok(name) = name.to_string() else { continue };
            let name = name.to_string();
            let Ok(Some(loc_attr)) = entry.attr_value(gimli::DW_AT_location) else {
                continue;
            };
            let Some(value) = local_value(&dwarf, &unit, loc_attr, pc, cfa, regs, &read, type_len(&unit, entry)) else {
                continue;
            };
            found.push(format!("{name} = {value:#x}"));
            if found.len() >= 8 {
                return found;
            }
        }
        if func_depth.is_some() {
            break;
        }
    }
    found
}

fn type_len(unit: &gimli::Unit<gimli::EndianSlice<gimli::LittleEndian>>, entry: &gimli::DebuggingInformationEntry<gimli::EndianSlice<gimli::LittleEndian>>) -> usize {
    let mut off = match entry.attr_value(gimli::DW_AT_type) {
        Ok(Some(gimli::AttributeValue::UnitRef(off))) => off,
        _ => return 8,
    };
    for _ in 0..4 {
        let Ok(die) = unit.entry(off) else { return 8 };
        if let Ok(Some(gimli::AttributeValue::Udata(n))) = die.attr_value(gimli::DW_AT_byte_size) {
            return n.clamp(1, 8) as usize;
        }
        off = match die.attr_value(gimli::DW_AT_type) {
            Ok(Some(gimli::AttributeValue::UnitRef(next))) => next,
            _ => return 8,
        };
    }
    8
}

fn local_value(
    dwarf: &gimli::Dwarf<gimli::EndianSlice<gimli::LittleEndian>>,
    unit: &gimli::Unit<gimli::EndianSlice<gimli::LittleEndian>>,
    loc_attr: gimli::AttributeValue<gimli::EndianSlice<gimli::LittleEndian>>,
    pc: u64,
    cfa: u64,
    regs: &RegSet,
    read: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    len: usize,
) -> Option<u64> {
    if let gimli::AttributeValue::Exprloc(expr) = loc_attr {
        return eval_local(&expr, unit.encoding(), cfa, regs, read, len);
    }
    let mut locs = dwarf.attr_locations(unit, loc_attr).ok()??;
    while let Ok(Some(piece)) = locs.next() {
        if pc >= piece.range.begin && pc < piece.range.end {
            return eval_local(&piece.data, unit.encoding(), cfa, regs, read, len);
        }
    }
    None
}

fn eval_local(
    expr: &gimli::Expression<gimli::EndianSlice<gimli::LittleEndian>>,
    encoding: gimli::Encoding,
    cfa: u64,
    regs: &RegSet,
    read: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    len: usize,
) -> Option<u64> {
    let mut ev = expr.evaluation(encoding);
    let mut result = ev.evaluate().ok()?;
    for _ in 0..8 {
        result = match result {
            gimli::EvaluationResult::Complete => break,
            gimli::EvaluationResult::RequiresFrameBase => ev.resume_with_frame_base(cfa).ok()?,
            gimli::EvaluationResult::RequiresCallFrameCfa => ev.resume_with_call_frame_cfa(cfa).ok()?,
            gimli::EvaluationResult::RequiresRegister { register, .. } => {
                let value = reg_value(register.0, regs)?;
                ev.resume_with_register(gimli::Value::Generic(value)).ok()?
            }
            _ => return None,
        };
    }
    let piece = ev.result().into_iter().next()?;
    let addr = match piece.location {
        gimli::Location::Address { address } => address,
        gimli::Location::Register { register } => return reg_value(register.0, regs),
        gimli::Location::Value { value } => {
            return match value {
                gimli::Value::Generic(v) => Some(v),
                gimli::Value::U64(v) => Some(v),
                gimli::Value::I64(v) => Some(v as u64),
                gimli::Value::U32(v) => Some(v as u64),
                gimli::Value::I32(v) => Some(v as u64),
                _ => None,
            };
        }
        _ => return None,
    };
    let bytes = read(addr, len)?;
    let mut tmp = [0u8; 8];
    let n = bytes.len().min(8);
    tmp[..n].copy_from_slice(&bytes[..n]);
    Some(u64::from_le_bytes(tmp))
}

fn reg_value(reg: u16, regs: &RegSet) -> Option<u64> {
    Some(match reg {
        0 => regs.rax,
        1 => regs.rdx,
        2 => regs.rcx,
        3 => regs.rbx,
        4 => regs.rsi,
        5 => regs.rdi,
        6 => regs.rbp,
        7 => regs.rsp,
        8 => regs.r8,
        9 => regs.r9,
        10 => regs.r10,
        11 => regs.r11,
        12 => regs.r12,
        13 => regs.r13,
        14 => regs.r14,
        15 => regs.r15,
        16 => regs.rip,
        _ => return None,
    })
}

struct DwarfFile {
    owned: Vec<(&'static str, Vec<u8>)>,
}

impl DwarfFile {
    fn load(obj: &object::File) -> Self {
        use object::{Object, ObjectSection};
        let mut owned = Vec::new();
        for name in [
            ".debug_abbrev",
            ".debug_addr",
            ".debug_aranges",
            ".debug_info",
            ".debug_line",
            ".debug_line_str",
            ".debug_loc",
            ".debug_loclists",
            ".debug_ranges",
            ".debug_rnglists",
            ".debug_str",
            ".debug_str_offsets",
            ".debug_types",
        ] {
            let bytes = obj
                .section_by_name(name)
                .and_then(|section| section.uncompressed_data().ok())
                .map(|bytes| bytes.into_owned())
                .unwrap_or_default();
            owned.push((name, bytes));
        }
        Self { owned }
    }

    fn with<T>(&self, body: impl FnOnce(&gimli::Dwarf<gimli::EndianSlice<'_, gimli::LittleEndian>>) -> T) -> Option<T> {
        use gimli::{EndianSlice, LittleEndian, SectionId};
        let slice = |name: &str| -> EndianSlice<'_, LittleEndian> {
            let bytes = self.owned.iter().find(|(n, _)| *n == name).map(|(_, b)| b.as_slice()).unwrap_or(b"");
            EndianSlice::new(bytes, LittleEndian)
        };
        let dwarf = gimli::Dwarf::load(|id: SectionId| -> std::result::Result<_, gimli::Error> {
            Ok(slice(id.name()))
        }).ok()?;
        Some(body(&dwarf))
    }
}

fn dwarf_arity(obj: &object::File, pc: u64) -> usize {
    use gimli::AttributeValue;
    let file = DwarfFile::load(obj);
    let Some(count) = file.with(|dwarf| {
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let mut entries = unit.entries();
        let mut depth = 0isize;
        let mut func_depth = None;
        let mut count = 0usize;
        while let Ok(Some((delta, entry))) = entries.next_dfs() {
            depth += delta;
            if func_depth.is_none() {
                if entry.tag() != gimli::DW_TAG_subprogram {
                    continue;
                }
                let low = match entry.attr_value(gimli::DW_AT_low_pc) {
                    Ok(Some(AttributeValue::Addr(addr))) => addr,
                    _ => continue,
                };
                let high = match entry.attr_value(gimli::DW_AT_high_pc) {
                    Ok(Some(AttributeValue::Addr(addr))) => addr,
                    Ok(Some(AttributeValue::Udata(n))) => low.wrapping_add(n),
                    _ => continue,
                };
                if pc < low || pc >= high {
                    continue;
                }
                func_depth = Some(depth);
                continue;
            }
            if depth <= func_depth.unwrap_or(0) {
                return count;
            }
            if depth == func_depth.unwrap_or(0) + 1 && entry.tag() == gimli::DW_TAG_formal_parameter {
                count += 1;
            }
        }
        if func_depth.is_some() {
            return count;
        }
    }
    0
    }) else {
        return 0;
    };
    count
}

fn dwarf_location_is_list(obj: &object::File, func: &str, var: &str) -> bool {
    use gimli::AttributeValue;
    let file = DwarfFile::load(obj);
    file.with(|dwarf| {
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let mut entries = unit.entries();
        let mut depth = 0isize;
        let mut func_depth = None;
        while let Ok(Some((delta, entry))) = entries.next_dfs() {
            depth += delta;
            if func_depth.is_none() {
                if entry.tag() != gimli::DW_TAG_subprogram {
                    continue;
                }
                let Ok(Some(name_attr)) = entry.attr(gimli::DW_AT_name) else { continue };
                let Ok(name) = dwarf.attr_string(&unit, name_attr.value()) else { continue };
                let Ok(name) = name.to_string() else { continue };
                if name != func {
                    continue;
                }
                func_depth = Some(depth);
                continue;
            }
            if depth <= func_depth.unwrap_or(0) {
                break;
            }
            if depth != func_depth.unwrap_or(0) + 1 {
                continue;
            }
            if entry.tag() != gimli::DW_TAG_formal_parameter && entry.tag() != gimli::DW_TAG_variable {
                continue;
            }
            let Ok(Some(name_attr)) = entry.attr(gimli::DW_AT_name) else { continue };
            let Ok(name) = dwarf.attr_string(&unit, name_attr.value()) else { continue };
            let Ok(name) = name.to_string() else { continue };
            if name != var {
                continue;
            }
            let Ok(Some(loc)) = entry.attr_value(gimli::DW_AT_location) else { continue };
            if matches!(loc, AttributeValue::Exprloc(_)) {
                return false;
            }
            return dwarf.attr_locations_offset(&unit, loc).ok().flatten().is_some();
        }
    }
    false
    }).unwrap_or(false)
}

fn dwarf_reg(reg: u16, rip: u64, rsp: u64, rbp: u64) -> Option<u64> {
    match reg {
        6 => Some(rbp),
        7 => Some(rsp),
        16 => Some(rip),
        _ => None,
    }
}

fn recover_reg(
    rule: &gimli::RegisterRule<usize>,
    cfa: u64,
    same: Option<u64>,
    read: impl Fn(u64) -> Option<u64>,
) -> Option<u64> {
    match rule {
        gimli::RegisterRule::Offset(n) => read(cfa.wrapping_add(*n as u64)),
        gimli::RegisterRule::ValOffset(n) => Some(cfa.wrapping_add(*n as u64)),
        gimli::RegisterRule::SameValue => same,
        gimli::RegisterRule::Undefined => None,
        _ => None,
    }
}

fn parse_table_value(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("0n") {
        return rest.parse::<u64>().map_err(|_| err("table value"));
    }
    let hex = text.trim_start_matches("0x");
    u64::from_str_radix(hex, 16).map_err(|_| err("table value"))
}

fn prot_bits(spec: &str) -> Result<i32> {
    let spec = spec.trim().to_ascii_lowercase();
    if spec.is_empty() {
        return Err(err("prot is rwx"));
    }
    if spec.bytes().all(|b| b.is_ascii_digit()) {
        return spec.parse::<i32>().map_err(|_| err("prot is rwx"));
    }
    let mut prot = 0;
    for c in spec.chars() {
        match c {
            'r' => prot |= 1,
            'w' => prot |= 2,
            'x' => prot |= 4,
            '-' => {}
            _ => return Err(err("prot is rwx")),
        }
    }
    Ok(prot)
}

/// True when a maps path is a system library. The program module is still user
/// code even when its file lives under one of these directories.
fn system_library_path(path: &str) -> bool {
    let path = symbols::mapped_path(path);
    if path == "[vdso]" || path == "linux-vdso.so.1" || path.ends_with("/linux-vdso.so.1") {
        return true;
    }
    if system_prefix(path) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .and_then(|real| real.to_str().map(system_prefix))
        .unwrap_or(false)
}

fn system_prefix(path: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/lib/",
        "/lib64/",
        "/lib32/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/lib32/",
    ];
    PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

fn is_shared_object(name: &str) -> bool {
    let Some((_, tail)) = name.split_once(".so") else {
        return false;
    };
    tail.is_empty() || (tail.starts_with('.') && tail[1..].chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn elf_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == *b"\x7fELF"
}

fn insn_class(flow: Flow, text: &str, is_bp: bool, patched: bool) -> &'static str {
    if is_bp {
        "breakpoint"
    } else if patched {
        "patched"
    } else if flow == Flow::Call {
        "call"
    } else if matches!(flow, Flow::Cond | Flow::Branch) {
        "jump"
    } else if text_has_immediate(text) {
        "const"
    } else {
        "plain"
    }
}

fn text_has_immediate(text: &str) -> bool {
    text.split(|c: char| c == ',' || c == ' ')
        .any(|part| {
            let part = part.trim();
            let hex = part.strip_suffix('h').unwrap_or(part);
            hex.len() >= 2 && hex.chars().all(|c| c.is_ascii_hexdigit()) && hex.chars().any(|c| c.is_ascii_digit())
        })
}

fn format_struct(fields: &[SField], mem: &[u8]) -> Result<String> {
    let mut out = String::new();
    walk_fields(fields, mem, 0, "", &mut out)?;
    Ok(out)
}

fn field_span(field: &SField) -> usize {
    if !field.nested.is_empty() {
        nested_size(&field.nested) * field.count.max(1)
    } else {
        field.size * field.count.max(1)
    }
}

fn nested_size(fields: &[SField]) -> usize {
    fields.iter().map(|field| field.offset as usize + field_span(field)).max().unwrap_or(0)
}

fn walk_fields(fields: &[SField], mem: &[u8], base: usize, prefix: &str, out: &mut String) -> Result<()> {
    for field in fields {
        let name = if prefix.is_empty() { field.name.clone() } else { format!("{prefix}.{}", field.name) };
        if !field.nested.is_empty() {
            let stride = nested_size(&field.nested);
            for i in 0..field.count.max(1) {
                let label = if field.count > 1 { format!("{name}[{i}]") } else { name.clone() };
                let at = base + field.offset as usize + i * stride;
                walk_fields(&field.nested, mem, at, &label, out)?;
            }
            continue;
        }
        for i in 0..field.count.max(1) {
            let start = base + field.offset as usize + i * field.size;
            let end = start + field.size;
            if end > mem.len() {
                return Err(err(format!("{name} is past the readable bytes")));
            }
            let mut tmp = [0u8; 8];
            tmp[..field.size].copy_from_slice(&mem[start..end]);
            let value = u64::from_le_bytes(tmp);
            let label = if field.count > 1 { format!("{name}[{i}]") } else { name.clone() };
            out.push_str(&format!("{label} {value:#x}\n"));
        }
    }
    Ok(())
}

fn add_offset(addr: u64, off: i64) -> u64 {
    if off >= 0 {
        addr.wrapping_add(off as u64)
    } else {
        addr.wrapping_sub(off.unsigned_abs())
    }
}

/// Next start strictly after `addr`, or the previous start strictly before it.
fn neighbor_start(starts: &[u64], addr: u64, forward: bool) -> Option<u64> {
    if forward {
        starts.iter().copied().find(|start| *start > addr)
    } else {
        starts.iter().copied().rev().find(|start| *start < addr)
    }
}

fn layout_blocks(blocks: &[(u64, Vec<u64>)]) -> HashMap<u64, (i32, i32)> {
    let mut column: HashMap<u64, i32> = HashMap::new();
    for (addr, succ) in blocks {
        let mut forward: Vec<u64> = succ.iter().copied().filter(|target| *target > *addr).collect();
        forward.sort_unstable();
        forward.dedup();
        if forward.len() >= 2 {
            column.insert(forward[0], 0);
            column.insert(forward[1], 48);
        }
    }
    let mut out = HashMap::new();
    for (index, (addr, succ)) in blocks.iter().enumerate() {
        let backward = succ.iter().any(|target| *target <= *addr);
        let x = column.get(addr).copied().unwrap_or(if backward { 0 } else { 24 });
        out.insert(*addr, (x, index as i32 * 16));
    }
    out
}

fn reason_text(reason: &StopReason) -> String {
    match reason {
        StopReason::Entry => "entry".into(),
        StopReason::Breakpoint { addr, kind } => format!("{kind} breakpoint {addr:#x}"),
        StopReason::Step => "step".into(),
        StopReason::Signal { name, .. } => name.clone(),
        StopReason::Interrupt => "interrupt".into(),
        StopReason::Exit { code } => format!("exit {code}"),
        StopReason::Exec => "exec".into(),
        StopReason::NewThread { tid } => format!("new thread {tid}"),
        StopReason::ThreadExit { tid, code } => format!("thread exit {tid} ({code})"),
        StopReason::NewModule { name } => format!("new module {name}"),
        StopReason::Unload { name } => format!("unmapped {name}"),
        StopReason::Init { addr } => format!("init_array {addr:#x}"),
        StopReason::Fork => "fork child".into(),
    }
}

fn sig_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        17 => "SIGCHLD",
        19 => "SIGSTOP",
        _ => "signal",
    }
}

const XMM_NAMES: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

const LOADLIB_C: &str = include_str!("../fixtures/loadlib.c");

fn resolve_library(path: &Path) -> Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| err(format!("cwd: {e}")))?
            .join(path)
    };
    joined
        .canonicalize()
        .map_err(|e| err(format!("{}: {e}", joined.display())))
}

/// The host that maps a library for `loadlib`. A built copy is preferred.
/// If none is present, the host is compiled from the embedded source.
fn loadlib_host() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("OLIVERDBG_LOADLIB") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(path) = option_env!("OLIVERDBG_LOADLIB") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["oliverdbg-loadlib", "loadlib"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Ok(cand);
                }
            }
        }
    }
    compile_loadlib_host()
}

fn compile_loadlib_host() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join("oliverdbg-loadlib");
    std::fs::create_dir_all(&dir).map_err(|e| err(format!("loadlib host: {e}")))?;
    let src = dir.join("loadlib.c");
    let bin = dir.join("loadlib");
    std::fs::write(&src, LOADLIB_C).map_err(|e| err(format!("loadlib host: {e}")))?;
    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer"])
        .arg(&src)
        .arg("-ldl")
        .arg("-o")
        .arg(&bin)
        .status()
        .map_err(|e| err(format!("gcc: {e}")))?;
    if !status.success() {
        return Err(err("could not build the library loader"));
    }
    Ok(bin)
}

const CORE_CAPS: &[(&str, &str)] = &[
    ("step.in", "core"),
    ("step.over", "core"),
    ("step.out", "core"),
    ("breakpoint.soft", "core"),
    ("breakpoint.hardware", "core"),
    ("breakpoint.page", "core"),
    ("breakpoint.condition", "core"),
    ("disasm", "core"),
    ("assemble.basic", "core"),
    ("registers", "core"),
    ("stack", "core"),
    ("callstack", "core"),
    ("modules", "core"),
    ("threads", "core"),
    ("symbols", "core"),
    ("search.bytes", "core"),
    ("search.strings", "core"),
    ("xrefs", "core"),
    ("analysis.functions", "core"),
    ("analysis.switches", "core"),
    ("analysis.cascades", "core"),
    ("analysis.loops", "core"),
    ("analysis.prediction", "core"),
    ("analysis.graph", "core"),
    ("analysis.api", "core"),
    ("trace", "core"),
    ("trace.regs", "core"),
    ("threads.break", "core"),
    ("search.commands", "core"),
    ("hittrace", "core"),
    ("registers.xmm", "core"),
    ("watches", "core"),
    ("patches", "core"),
    ("scan", "core"),
    ("freeze", "core"),
    ("pointer.scan", "core"),
    ("session", "core"),
    ("plugin.abi", "core"),
    ("assemble.full", "core"),
    ("graph.layout", "core"),
    ("speedhack", "core"),
    ("dwarf.lines", "core"),
    ("script.lua", "core"),
    ("seh", "open"),
    ("handles", "open"),
    ("backend.windows", "open"),
    ("backend.macos", "open"),
];

fn resolve_launch_cwd(dir: &Path) -> Result<PathBuf> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| err(format!("current directory: {e}")))?
            .join(dir)
    };
    if !abs.is_dir() {
        return Err(err(format!("no directory {}", abs.display())));
    }
    Ok(abs)
}

fn task_priority(pid: i32, tid: i32) -> i64 {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) else {
        return 0;
    };
    let Some((_, rest)) = text.rsplit_once(')') else {
        return 0;
    };
    rest.split_whitespace().nth(15).and_then(|word| word.parse().ok()).unwrap_or(0)
}

fn task_nice(pid: i32, tid: i32) -> i64 {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) else {
        return 0;
    };
    let Some((_, rest)) = text.rsplit_once(')') else {
        return 0;
    };
    rest.split_whitespace().nth(16).and_then(|word| word.parse().ok()).unwrap_or(0)
}

fn task_name(pid: i32, tid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm"))
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// Addresses present in only one of the two trace texts. Each line is `only <addr>`.
pub fn compare_trace_text(left: &str, right: &str) -> String {
    let a = trace_addresses(left);
    let b = trace_addresses(right);
    let mut lines = Vec::new();
    for addr in a.difference(&b) {
        lines.push(format!("only {addr:#x}"));
    }
    for addr in b.difference(&a) {
        lines.push(format!("only {addr:#x}"));
    }
    lines.sort();
    if lines.is_empty() {
        "traces match".into()
    } else {
        lines.join("\n")
    }
}

fn trace_addresses(text: &str) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    for line in text.lines() {
        let Some(tok) = line.split_whitespace().next() else { continue };
        let hex = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")).unwrap_or(tok);
        if let Ok(addr) = u64::from_str_radix(hex, 16) {
            found.insert(addr);
        }
    }
    found
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod recover_tests {
    use super::*;

    fn launched() -> (Debugger, u64) {
        let dbg = Debugger::new();
        dbg.set_auto_session(false);
        let path = PathBuf::from(env!("OUT_DIR")).join("loop");
        dbg.launch(&path, &[]).expect("launch");
        let hit = dbg.symbol("hit").expect("hit");
        dbg.set_soft_bp(hit).expect("bp");
        dbg.begin(Resume::Continue).expect("run");
        dbg.wait().expect("first hit");
        (dbg, hit)
    }

    fn assert_resumable(dbg: &Debugger, hit: u64) {
        assert!(!dbg.is_running(), "still marked running");
        assert!(dbg.threads().iter().all(|t| !t.running), "a thread is still running");
        assert!(matches!(dbg.stop().expect("stop").reason, StopReason::Interrupt));
        dbg.begin(Resume::Continue).expect("resume after the error");
        assert_eq!(dbg.wait().expect("next hit").rip, hit);
    }

    #[test]
    fn a_failed_wait_leaves_the_process_stopped() {
        let (dbg, hit) = launched();
        dbg.begin(Resume::Continue).expect("run");
        // Let the breakpoint fire, so recovery has to put the thread back on it.
        std::thread::sleep(std::time::Duration::from_millis(200));
        dbg.inner.borrow_mut().fail_wait = true;
        assert!(dbg.wait().is_err());
        assert_resumable(&dbg, hit);
    }

    /// Interrupt a thread whose stop is already waiting to be collected, so
    /// the SIGSTOP stays queued behind that stop.
    fn interrupt_late(dbg: &Debugger) {
        let mut inner = dbg.inner.borrow_mut();
        let target = inner.target.as_mut().unwrap();
        let tid = target.current();
        let stat = format!("/proc/{}/task/{tid}/stat", target.pid());
        let stopped = || {
            let text = std::fs::read_to_string(&stat).unwrap();
            text.rsplit(')').next().unwrap().trim().starts_with('t')
        };
        for _ in 0..2000 {
            if stopped() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(stopped(), "thread did not stop");
        target.interrupt_one(tid).expect("interrupt");
    }

    #[test]
    fn a_late_interrupt_does_not_surface_after_recovery() {
        let (dbg, hit) = launched();
        dbg.begin(Resume::StepIn).expect("step");
        interrupt_late(&dbg);
        dbg.inner.borrow_mut().fail_wait = true;
        assert!(dbg.wait().is_err());
        assert!(!dbg.is_running());
        dbg.begin(Resume::StepIn).expect("step after recovery");
        let stop = dbg.wait().expect("step stop");
        assert!(matches!(stop.reason, StopReason::Step), "{:?}", stop.reason);
        dbg.begin(Resume::Continue).expect("run");
        assert_eq!(dbg.wait().expect("next hit").rip, hit);

        dbg.begin(Resume::Continue).expect("run");
        interrupt_late(&dbg);
        dbg.inner.borrow_mut().fail_wait = true;
        assert!(dbg.wait().is_err());
        assert_resumable(&dbg, hit);
    }

    #[test]
    fn a_failed_poll_ends_a_trace() {
        let (dbg, hit) = launched();
        dbg.begin(Resume::Trace(50)).expect("trace");
        dbg.inner.borrow_mut().fail_wait = true;
        assert!(dbg.poll().is_err());
        assert!(dbg.poll().expect("idle poll").is_none());
        assert_resumable(&dbg, hit);
    }
}

/// One string found in a readable mapping. `bytes` is the in-memory length, so a
/// UTF-16 run is longer than the decoded text.
#[derive(Clone, Debug)]
struct FoundString {
    addr: u64,
    bytes: usize,
    wide: bool,
    text: String,
}

/// Printable runs of at least 6 bytes. ASCII graphic and space match the old
/// collector. A valid UTF-8 character that is not a control is kept too.
/// UTF-16LE runs of at least 6 Latin characters are kept when the same bytes
/// are not already a UTF-8 string.
fn collect_strings(buf: &[u8], base: u64, out: &mut Vec<FoundString>) {
    let mut i = 0usize;
    while i < buf.len() && out.len() < 4000 {
        if let Some((bytes, text)) = utf8_run(buf, i) {
            out.push(FoundString {
                addr: base + i as u64,
                bytes,
                wide: false,
                text,
            });
            i += bytes;
            continue;
        }
        if let Some((bytes, text)) = utf16_run(buf, i) {
            out.push(FoundString {
                addr: base + i as u64,
                bytes,
                wide: true,
                text,
            });
            i += bytes;
            if i + 1 < buf.len() && buf[i] == 0 && buf[i + 1] == 0 {
                i += 2;
            }
            continue;
        }
        i += 1;
    }
}

/// UTF-8 or ASCII run of at least 6 bytes starting at `i`.
fn utf8_run(buf: &[u8], start: usize) -> Option<(usize, String)> {
    let mut i = start;
    let width = text_char_len(buf, i)?;
    i += width;
    while i < buf.len() {
        let Some(next) = text_char_len(buf, i) else {
            break;
        };
        i += next;
    }
    let run = i - start;
    if run < 6 {
        return None;
    }
    let text = std::str::from_utf8(&buf[start..start + run]).ok()?.to_string();
    Some((run, text))
}

/// UTF-16LE run of at least 6 Latin characters, each below U+0100. That covers
/// ASCII and Latin-1 wide strings, including a trailing NUL. A span that is
/// already UTF-8, or that starts one byte before a UTF-8 string, stays UTF-8.
fn utf16_run(buf: &[u8], start: usize) -> Option<(usize, String)> {
    if utf8_run(buf, start).is_some() {
        return None;
    }
    if start + 1 < buf.len() && utf8_run(buf, start + 1).is_some() {
        return None;
    }
    let first = u16::from_le_bytes([*buf.get(start)?, *buf.get(start + 1)?]);
    if first >= 0x100 {
        return None;
    }
    let mut i = start;
    let mut text = String::new();
    let mut chars = 0usize;
    let mut zero_high = 0usize;
    while let Some((ch, width, high_zero)) = utf16_char(buf, i) {
        text.push(ch);
        chars += 1;
        if high_zero {
            zero_high += 1;
        }
        i += width;
    }
    if chars < 6 || zero_high * 2 < chars {
        return None;
    }
    Some((i - start, text))
}

/// One UTF-16LE character at `i`. The terminator and a control character stop
/// the run. A surrogate pair counts as one character and four bytes.
fn utf16_char(buf: &[u8], i: usize) -> Option<(char, usize, bool)> {
    let unit = u16::from_le_bytes([*buf.get(i)?, *buf.get(i + 1)?]);
    if unit == 0 {
        return None;
    }
    let (ch, width) = if (0xD800..=0xDBFF).contains(&unit) {
        let low = u16::from_le_bytes([*buf.get(i + 2)?, *buf.get(i + 3)?]);
        if !(0xDC00..=0xDFFF).contains(&low) {
            return None;
        }
        let scalar = 0x10000 + (((unit as u32) - 0xD800) << 10) + ((low as u32) - 0xDC00);
        (char::from_u32(scalar)?, 4)
    } else if (0xDC00..=0xDFFF).contains(&unit) {
        return None;
    } else {
        (char::from_u32(unit as u32)?, 2)
    };
    if ch.is_control() {
        return None;
    }
    Some((ch, width, unit < 0x100))
}

/// Live value of a register name from the disassembler, including the 32-bit,
/// 16-bit, and 8-bit views `RegSet::get` does not list.
fn live_reg(regs: &RegSet, name: &str) -> Option<u64> {
    let n = name.to_ascii_lowercase();
    if let Some(value) = regs.get(&n) {
        return Some(value);
    }
    let (base, mask) = match n.as_str() {
        "r8d" => ("r8", 0xffff_ffff),
        "r9d" => ("r9", 0xffff_ffff),
        "r10d" => ("r10", 0xffff_ffff),
        "r11d" => ("r11", 0xffff_ffff),
        "r12d" => ("r12", 0xffff_ffff),
        "r13d" => ("r13", 0xffff_ffff),
        "r14d" => ("r14", 0xffff_ffff),
        "r15d" => ("r15", 0xffff_ffff),
        "si" => ("rsi", 0xffff),
        "di" => ("rdi", 0xffff),
        "bp" => ("rbp", 0xffff),
        "sp" => ("rsp", 0xffff),
        "r8w" => ("r8", 0xffff),
        "r9w" => ("r9", 0xffff),
        "r10w" => ("r10", 0xffff),
        "r11w" => ("r11", 0xffff),
        "r12w" => ("r12", 0xffff),
        "r13w" => ("r13", 0xffff),
        "r14w" => ("r14", 0xffff),
        "r15w" => ("r15", 0xffff),
        "sil" => ("rsi", 0xff),
        "dil" => ("rdi", 0xff),
        "bpl" => ("rbp", 0xff),
        "spl" => ("rsp", 0xff),
        "r8b" => ("r8", 0xff),
        "r9b" => ("r9", 0xff),
        "r10b" => ("r10", 0xff),
        "r11b" => ("r11", 0xff),
        "r12b" => ("r12", 0xff),
        "r13b" => ("r13", 0xff),
        "r14b" => ("r14", 0xff),
        "r15b" => ("r15", 0xff),
        "ch" => ("rcx", 0xff00),
        "dh" => ("rdx", 0xff00),
        "bh" => ("rbx", 0xff00),
        _ => return None,
    };
    let value = regs.get(base)?;
    if mask == 0xff00 {
        Some((value & mask) >> 8)
    } else {
        Some(value & mask)
    }
}

/// Guess argument counts in the program image. Shared libraries keep known prototypes.
fn program_code(region: &Region) -> bool {
    let path = region.path.as_str();
    !path.is_empty() && !path.starts_with('[') && !path.contains(".so") && !path.contains("ld-linux")
}

fn append_call_args(text: &str, args: &str) -> String {
    if let Some((first, rest)) = text.split_once('\n') {
        format!("{first} {args}\n{rest}")
    } else {
        format!("{text} {args}")
    }
}

fn text_char_len(buf: &[u8], i: usize) -> Option<usize> {
    let b = *buf.get(i)?;
    if b == b' ' || b.is_ascii_graphic() {
        return Some(1);
    }
    if b < 0x80 {
        return None;
    }
    let width = match b {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    if i + width > buf.len() {
        return None;
    }
    let text = std::str::from_utf8(&buf[i..i + width]).ok()?;
    let ch = text.chars().next()?;
    if ch.is_control() {
        None
    } else {
        Some(width)
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn neighbor_start_walks_the_sorted_procedure_list() {
        let starts = [0x1000, 0x1100, 0x1200];
        assert_eq!(neighbor_start(&starts, 0x1000, true), Some(0x1100));
        assert_eq!(neighbor_start(&starts, 0x1050, true), Some(0x1100));
        assert_eq!(neighbor_start(&starts, 0x1050, false), Some(0x1000));
        assert_eq!(neighbor_start(&starts, 0x1100, false), Some(0x1000));
        assert_eq!(neighbor_start(&starts, 0x1200, true), None);
        assert_eq!(neighbor_start(&starts, 0x1000, false), None);
    }

    #[test]
    fn neighbor_start_walks_the_sorted_reference_list() {
        let sites = [0x2100, 0x2200, 0x2300];
        assert_eq!(neighbor_start(&sites, 0x2100, true), Some(0x2200));
        assert_eq!(neighbor_start(&sites, 0x2150, true), Some(0x2200));
        assert_eq!(neighbor_start(&sites, 0x2150, false), Some(0x2100));
        assert_eq!(neighbor_start(&sites, 0x2300, false), Some(0x2200));
        assert_eq!(neighbor_start(&sites, 0x2300, true), None);
        assert_eq!(neighbor_start(&sites, 0x2100, false), None);
    }

    #[test]
    fn two_forward_successors_use_different_columns() {
        let blocks = vec![
            (0x100, vec![0x110, 0x120]),
            (0x110, vec![0x130]),
            (0x120, vec![0x130]),
            (0x130, vec![]),
        ];
        let laid = layout_blocks(&blocks);
        assert_ne!(laid[&0x110].0, laid[&0x120].0);
        let mut seen = HashSet::new();
        for (addr, succ) in &blocks {
            assert!(seen.insert(laid[addr]), "shared position");
            for target in succ {
                assert!(laid.contains_key(target), "edge {target:#x} is not a block");
            }
        }
    }

    #[test]
    fn structure_fields_match_the_bytes_at_their_offsets() {
        let fields = vec![
            SField { name: "body".into(), offset: 0, size: 0, count: 1, nested: vec![
                SField { name: "lo".into(), offset: 0, size: 4, count: 1, nested: Vec::new() },
                SField { name: "hi".into(), offset: 4, size: 4, count: 1, nested: Vec::new() },
            ]},
            SField { name: "arr".into(), offset: 8, size: 1, count: 2, nested: Vec::new() },
        ];
        let mem = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01, 0x02];
        let text = format_struct(&fields, &mem).unwrap();
        assert!(text.contains("body.lo 0x44332211"), "{text}");
        assert!(text.contains("body.hi 0x88776655"), "{text}");
        assert!(text.contains("arr[0] 0x1"), "{text}");
        assert!(text.contains("arr[1] 0x2"), "{text}");
    }

    #[test]
    fn trace_compare_names_an_address_in_only_one_side() {
        let left = "0x1000  mov eax, 1\n0x1004  ret\n";
        let right = "0x1000  mov eax, 1\n0x2000  nop\n";
        let diff = compare_trace_text(left, right);
        assert!(diff.contains("only 0x1004"), "{diff}");
        assert!(diff.contains("only 0x2000"), "{diff}");
        assert!(!diff.contains("0x1000"), "{diff}");
    }

    #[test]
    fn system_paths_cover_loader_libraries_and_vdso() {
        assert!(system_library_path("/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(system_library_path("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"));
        assert!(system_library_path("/lib64/ld-linux-x86-64.so.2"));
        assert!(system_library_path("[vdso]"));
        assert!(system_library_path("linux-vdso.so.1"));
        assert!(!system_library_path("/tmp/loop"));
        assert!(!system_library_path("/home/me/plugin.so"));
        assert!(!system_library_path(""));
    }

    #[test]
    fn collector_keeps_ascii_and_utf8_runs() {
        let mut out = Vec::new();
        collect_strings(b"xx oliverdbg-ascii yy", 0x1000, &mut out);
        assert!(
            out.iter().any(|item| !item.wide && item.text.contains("oliverdbg-ascii")),
            "{out:?}"
        );
        let mut utf = b"zz ".to_vec();
        utf.extend_from_slice("oliverdbg-caf\u{e9}".as_bytes());
        utf.extend_from_slice(b" ww");
        let mut found = Vec::new();
        collect_strings(&utf, 0x2000, &mut found);
        assert!(
            found.iter().any(|item| !item.wide && item.text.contains("oliverdbg-caf\u{e9}")),
            "{found:?}"
        );
        assert!(
            found.iter().all(|item| !item.wide),
            "UTF-8 text was also collected as UTF-16: {found:?}"
        );
    }

    #[test]
    fn collector_keeps_utf16_runs() {
        let mut buf = b"pad ".to_vec();
        for unit in "oliverdbg-utf16-caf\u{e9}".encode_utf16() {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&[0, 0, b'z', b'z']);
        let mut out = Vec::new();
        collect_strings(&buf, 0x3000, &mut out);
        let hit = out
            .iter()
            .find(|item| item.wide && item.text.contains("oliverdbg-utf16-caf\u{e9}"))
            .unwrap_or_else(|| panic!("UTF-16 run missing: {out:?}"));
        assert_eq!(hit.addr, 0x3004, "{out:?}");
        assert_eq!(hit.text, "oliverdbg-utf16-caf\u{e9}");
        assert_eq!(hit.bytes, "oliverdbg-utf16-caf\u{e9}".encode_utf16().count() * 2);
        let mut ascii = Vec::new();
        collect_strings(b"oliverdbg-ascii-only", 0x4000, &mut ascii);
        assert!(
            ascii.iter().all(|item| !item.wide),
            "ASCII bytes were collected as UTF-16: {ascii:?}"
        );
        let mut padded = vec![0u8];
        padded.extend_from_slice(b"oliverdbg-xref-ascii");
        padded.push(0);
        let mut shifted = Vec::new();
        collect_strings(&padded, 0x5000, &mut shifted);
        assert!(
            shifted.iter().any(|item| !item.wide && item.text.contains("oliverdbg-xref-ascii")),
            "{shifted:?}"
        );
        assert!(
            shifted.iter().all(|item| !item.wide),
            "a leading NUL made ASCII look like UTF-16: {shifted:?}"
        );
    }

    #[test]
    fn imprecise_findasm_tokens_match_register_classes() {
        assert!(asm_match("mov edi,4e20h", "mov r32"));
        assert!(asm_match("mov ecx,0", "mov r32"));
        assert!(!asm_match("mov rbp,rsp", "mov r32"));
        assert!(!asm_match("mov [rbp-8],rax", "mov r32"));
        assert!(asm_match("mov rbp,rsp", "mov r64"));
        assert!(asm_match("mov rax,fs:[28h]", "mov r64"));
        assert!(!asm_match("mov edi,4e20h", "mov r64"));
        assert!(asm_match("mov rbp,rsp", "mov any"));
        assert!(asm_match("mov [rbp-8],rax", "mov any"));
        assert!(asm_match("mov rbp,rsp", "mov ?"));
        assert!(asm_match("mov rax,rsi", "mov rax,?"));
        assert!(asm_match("mov edi,4e20h", "mov edi"));
        assert!(asm_match("call 1005h usleep", "call usleep"));
        assert!(asm_match("mov ecx,0", "mov r32,const"));
        assert!(asm_match("xor eax,eax", "xor r32,r32"));
        assert!(asm_match("add al,1", "add r8,const"));
        assert!(asm_match("mov ax,1", "mov r16"));
        assert!(asm_match("lea rax,[rbp-10h]", "lea rax,[r64+const]"));
        assert!(asm_match("mov rax,[rbp-8]", "mov rax,[r64]"));
        assert!(asm_match("mov [rbp-8],rax", "mov [r64+const],r64"));
        assert!(!asm_match("lea rax,[1007h]", "lea rax,[r64]"));
        assert!(asm_match("lea rax,[1007h]", "lea rax,[const]"));
        assert!(!asm_match("xor eax,eax", "mov r32"));
        assert!(asm_match("push rbp", "push r64"));
        assert!(asm_match("mov rax,[r8+10h]", "mov rax,[r8]"));
        assert!(asm_match("je short 00001012h", "je const"));
        assert!(asm_match("je 00001016h", "je const"));
        assert!(!asm_match("jmp short 00001012h", "je const"));
    }

    #[test]
    fn mnemonic_classes_match_conditional_forms() {
        assert!(asm_match("je short 00001012h", "jcc"));
        assert!(asm_match("jne short 00001012h", "jcc"));
        assert!(asm_match("ja 00001016h", "jcc const"));
        assert!(asm_match("jle short 00001012h", "jcc const"));
        assert!(asm_match("jg short 00001012h", "jcc"));
        assert!(!asm_match("jmp short 00001012h", "jcc"));
        assert!(!asm_match("jmp 00001015h", "jcc const"));
        assert!(!asm_match("loop 00001012h", "jcc"));
        assert!(asm_match("je short 00001012h", "je"));
        assert!(!asm_match("jne short 00001012h", "je"));
        assert!(asm_match("sete al", "setcc"));
        assert!(asm_match("setne al", "setcc r8"));
        assert!(asm_match("sete r8b", "setcc r8"));
        assert!(asm_match("sete [r8+rdx+1ch]", "setcc"));
        assert!(!asm_match("sete [r8+rdx+1ch]", "setcc r8"));
        assert!(!asm_match("setne [rax]", "setcc r8"));
        assert!(asm_match("mov r8,rax", "mov r8"));
        assert!(!asm_match("mov rax,[r8+10h]", "mov r8"));
        assert!(asm_match("sete al", "sete"));
        assert!(!asm_match("setne al", "sete"));
        assert!(asm_match("cmove eax,ebx", "cmovcc"));
        assert!(asm_match("cmovne eax,ebx", "cmovcc r32,r32"));
        assert!(!asm_match("cmove rax,rbx", "cmovcc r32,r32"));
        assert!(asm_match("cmove rax,rbx", "cmovcc r64,r64"));
        assert!(asm_match("fcmovb st,st(1)", "fcmovcc"));
        assert!(!asm_match("fadd st,st(1)", "fcmovcc"));
        assert!(!asm_match("mov eax,ebx", "jcc"));
        assert!(!asm_match("mov eax,ebx", "setcc"));
        assert!(!asm_match("mov eax,ebx", "cmovcc"));
    }

    #[test]
    fn operand_classes_match_sse_fpu_mmx_seg_cr_and_dr() {
        assert!(asm_match("movq xmm0,rax", "movq ssereg"));
        assert!(asm_match("movq xmm0,rax", "movq ssereg,r64"));
        assert!(asm_match("movq xmm15,rax", "movq ssereg"));
        assert!(asm_match("pinsrq xmm0,rax,1", "pinsrq ssereg"));
        assert!(asm_match("movdqa xmm15,xmm0", "movdqa ssereg,ssereg"));
        assert!(asm_match("vmovaps xmm0,xmm1", "vmovaps ssereg"));
        assert!(!asm_match("vmovaps ymm0,ymm1", "vmovaps ssereg"));
        assert!(!asm_match("movq rax,xmm0", "movq ssereg"));
        assert!(!asm_match("movq [rax],xmm0", "movq ssereg"));
        assert!(!asm_match("movq xmm0,rax", "movq xmm1,rax"));
        assert!(asm_match("movq xmm0,rax", "movq xmm0,rax"));
        assert!(asm_match("vpgatherdd xmm0,[rax+xmm1*4],xmm2", "vpgatherdd ssereg"));
        assert!(asm_match("vpgatherdd xmm0,[rax+xmm1*4],xmm2", "vpgatherdd xmm0,[ssereg],ssereg"));
        assert!(!asm_match("vpscatterdd [rax+xmm1*4],xmm0", "vpscatterdd ssereg"));
        assert!(asm_match("fld st,st(1)", "fld fpureg"));
        assert!(asm_match("fld st,qword ptr [rbp-8]", "fld fpureg"));
        assert!(asm_match("fstp st(1),st", "fstp fpureg"));
        assert!(!asm_match("fstp qword ptr [rbp-8],st", "fstp fpureg"));
        assert!(asm_match("fadd st,st(1)", "fadd fpureg,fpureg"));
        assert!(asm_match("movq mm0,mm1", "movq mmxreg"));
        assert!(asm_match("movq mm7,[rax]", "movq mmxreg"));
        assert!(!asm_match("movq xmm0,rax", "movq mmxreg"));
        assert!(!asm_match("movq [rax],mm0", "movq mmxreg"));
        assert!(asm_match("mov rax,fs:[28h]", "mov seg"));
        assert!(asm_match("mov rax,fs:[28h]", "mov r64,seg"));
        assert!(asm_match("mov rax,fs:[28h]", "mov rax,seg:[const]"));
        assert!(asm_match("mov fs,ax", "mov seg"));
        assert!(asm_match("push fs", "push seg"));
        assert!(!asm_match("mov rax,[rbp-8]", "mov seg"));
        assert!(asm_match("mov cr0,rax", "mov crreg"));
        assert!(asm_match("mov cr7,rax", "mov crreg,r64"));
        assert!(!asm_match("mov rax,cr0", "mov crreg"));
        assert!(!asm_match("mov cr8,rax", "mov crreg"));
        assert!(asm_match("mov dr0,rax", "mov drreg"));
        assert!(asm_match("mov dr7,rax", "mov drreg,r64"));
        assert!(!asm_match("mov rax,dr0", "mov drreg"));
        assert!(!asm_match("mov eax,ebx", "mov ssereg"));
        assert!(!asm_match("mov eax,ebx", "mov fpureg"));
    }

    #[test]
    fn depending_findasm_registers_bind_the_same_register() {
        assert!(asm_match("xor eax,eax", "xor ra,ra"));
        assert!(asm_match("xor ecx,ecx", "xor ra,ra"));
        assert!(asm_match("xor edi,edi", "xor r32a,r32a"));
        assert!(!asm_match("xor eax,edx", "xor ra,ra"));
        assert!(!asm_match("xor rax,rax", "xor ra,ra"));
        assert!(asm_match("xor eax,edx", "xor ra,rb"));
        assert!(asm_match("xor ecx,edi", "xor r32a,r32b"));
        assert!(!asm_match("xor eax,eax", "xor ra,rb"));
        assert!(!asm_match("xor rax,rbx", "xor ra,rb"));
        assert!(!asm_match("xor rax,[rbp-8]", "xor ra,rb"));
        assert!(asm_match("xor al,al", "xor r8a,r8a"));
        assert!(asm_match("xor ax,cx", "xor r16a,r16b"));
        assert!(!asm_match("xor ax,ax", "xor r16a,r16b"));
        assert!(asm_match("xor rax,rax", "xor r64a,r64a"));
        assert!(asm_match("xor rax,rdx", "xor r64a,r64b"));
        assert!(!asm_match("xor rax,rax", "xor r64a,r64b"));
        assert!(asm_match("mov eax,[rbp-8]", "mov ra,[const]"));
        assert!(!asm_match("mov rax,[rbp-8]", "mov ra,[const]"));
        assert!(asm_match("mov eax,[ecx]", "mov ra,[rb]"));
        assert!(!asm_match("mov eax,[eax]", "mov ra,[rb]"));
        assert!(!asm_match("lea rax,[rbp-10h]", "lea r64a,[r64a+const]"));
        assert!(asm_match("lea rax,[rax-10h]", "lea r64a,[r64a+const]"));
        assert!(asm_match("mov edi,4e20h", "mov edi"));
        assert!(!asm_match("xor r32,r32", "xor r32"));
        assert!(asm_match("xor eax,eax", "xor r32,r32"));

        let mut same = DepBind::new();
        assert!(asm_match_bind("mov eax,[rbp-8]", "mov ra,[const]", &mut same));
        assert!(asm_match_bind("cmp eax,[rbp-0ch]", "cmp ra,[const]", &mut same));
        let mut split = DepBind::new();
        assert!(asm_match_bind("mov eax,[rbp-8]", "mov ra,[const]", &mut split));
        assert!(!asm_match_bind("cmp ecx,[rbp-0ch]", "cmp ra,[const]", &mut split));
        let mut pair = DepBind::new();
        assert!(asm_match_bind("mov eax,edx", "mov ra,rb", &mut pair));
        assert!(asm_match_bind("add eax,edx", "add ra,rb", &mut pair));
        assert!(!asm_match_bind("add eax,ecx", "add ra,rb", &mut pair));
    }

    #[test]
    fn findseq_ignore_skips_an_instruction_that_leaves_bound_registers_alone() {
        let mut binds = DepBind::new();
        assert!(asm_match_bind("mov eax,[rbx+68h]", "mov ra,[const]", &mut binds));
        let parts = vec!["mov ra,[const]".into(), "cmp ra,[const]".into()];
        let leave = disasm::disassemble(&[0x8b, 0x73, 0x6c], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("mov esi");
        assert!(seq_can_skip(&leave, &parts, 1, &binds), "{}", leave.text);
        let overwrite = disasm::disassemble(&[0xb8, 0x01, 0x00, 0x00, 0x00], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("mov eax");
        assert!(!seq_can_skip(&overwrite, &parts, 1, &binds), "{}", overwrite.text);
        let frame = disasm::disassemble(&[0x48, 0x89, 0xe5], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("mov rbp,rsp");
        let prologue = vec!["push rbp".into(), "sub rsp,const".into()];
        assert!(seq_can_skip(&frame, &prologue, 1, &DepBind::new()), "{}", frame.text);
        let call = disasm::disassemble(&[0xe8, 0x00, 0x00, 0x00, 0x00], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("call");
        assert!(!seq_can_skip(&call, &parts, 1, &binds), "{}", call.text);
        let jump = disasm::disassemble(&[0xe9, 0x00, 0x00, 0x00, 0x00], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("jmp");
        assert!(!seq_can_skip(&jump, &parts, 1, &binds), "{}", jump.text);
        let add = disasm::disassemble(&[0x83, 0xc6, 0x01], 0x1000, 1, 64)
            .into_iter()
            .next()
            .expect("add esi");
        let flags = vec!["cmp ra,const".into(), "je const".into()];
        assert!(!seq_can_skip(&add, &flags, 1, &binds), "{}", add.text);
        let nop = disasm::disassemble(&[0x90], 0x1000, 1, 64).into_iter().next().expect("nop");
        assert!(seq_can_skip(&nop, &flags, 1, &binds), "{}", nop.text);
        let class_flags = vec!["cmp ra,const".into(), "jcc const".into()];
        assert!(!seq_can_skip(&add, &class_flags, 1, &binds), "{}", add.text);
        assert!(seq_can_skip(&nop, &class_flags, 1, &binds), "{}", nop.text);
    }

    #[test]
    fn outside_jump_between_parts_is_rejected_only_from_outside() {
        let mut jumps = HashMap::new();
        jumps.insert(0x1004, vec![0x0ff0]);
        assert!(outside_jump_lands(&jumps, 0x1000, 0x1008));
        jumps.insert(0x1004, vec![0x1002]);
        assert!(!outside_jump_lands(&jumps, 0x1000, 0x1008));
        jumps.insert(0x1000, vec![0x0ff0]);
        assert!(!outside_jump_lands(&jumps, 0x1000, 0x1004));
        jumps.insert(0x1008, vec![0x0ff0]);
        assert!(!outside_jump_lands(&jumps, 0x1000, 0x1008));
    }
}
