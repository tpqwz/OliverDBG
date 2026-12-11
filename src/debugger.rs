use crate::asmtext::assemble_line;
use crate::backend::{HwSlot, RawKind, RawStop, Target};
use crate::disasm::{self, Flow};
use crate::error::{err, Result, MAX_DISASM, MAX_HITS, MAX_LOG, MAX_TRACE};
use crate::expr::{self, ExprEnv};
use crate::model::{RegSet, Region};
use crate::pattern::Pattern;
use crate::plugin::{self, GbdHost, LoadedPlugin};
use crate::scan::{self, Hit, ScanMode, ValueType};
use crate::session::{SavedBp, Session};
use crate::symbols::{self, Module};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::raw::{c_char, c_void};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};

const PAGE: u64 = 4096;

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
    /// Single-step until the source line changes.
    Source,
    /// Step over calls until the source line changes.
    SourceOver,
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
    pub is_bp: bool,
    pub is_ip: bool,
    pub hits: u32,
    pub proven: bool,
    pub bookmark: bool,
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
    pub symbol: String,
}

#[derive(Clone, Debug)]
pub struct Frame {
    pub addr: u64,
    pub symbol: String,
    pub via: &'static str,
}

#[derive(Clone, Debug)]
pub struct BpInfo {
    pub addr: u64,
    pub kind: String,
    pub enabled: bool,
    pub condition: String,
    pub temporary: bool,
    pub hits: u32,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct ThreadInfo {
    pub tid: i32,
    pub running: bool,
    pub current: bool,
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
    temporary: bool,
    once: bool,
    hits: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Soft,
    HwExec,
    HwWrite,
    HwAccess,
    PageWrite,
    PageAccess,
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
        }
    }
    fn is_hw(self) -> bool {
        matches!(self, Kind::HwExec | Kind::HwWrite | Kind::HwAccess)
    }
    fn is_page(self) -> bool {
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

struct Inner {
    target: Option<Target>,
    blocking: bool,
    running: bool,
    last: Option<StopInfo>,
    regs: Option<RegSet>,
    prev_regs: Option<RegSet>,
    bps: Vec<Bp>,
    until: Option<u64>,
    rearm_after_step: Option<u64>,
    pending_raw: Option<RawStop>,
    pending_signal: Option<i32>,
    need_rf: bool,
    maps: Vec<Region>,
    modules: Vec<Module>,
    labels: HashMap<u64, String>,
    label_names: HashMap<String, u64>,
    comments: HashMap<u64, String>,
    watches: Vec<String>,
    hits: Vec<Hit>,
    scan_ty: Option<ValueType>,
    freezes: Vec<(u64, Vec<u8>)>,
    patches: Vec<Patch>,
    trace: VecDeque<String>,
    trace_left: u32,
    trace_regs: Option<RegSet>,
    source_left: u32,
    source_from: String,
    source_over: bool,
    log: VecDeque<String>,
    plugins: Vec<LoadedPlugin>,
    xrefs: HashMap<u64, Vec<u64>>,
    dec_epoch: u64,
    dec_cache: HashMap<String, (u64, String)>,
    last_dec: String,
    last_graph: String,
    strings: Vec<(u64, String)>,
    funcs: HashSet<u64>,
    proven: HashMap<u64, u8>,
    exec_hits: HashMap<u64, u32>,
    prev_exec: Option<u64>,
    guards: Vec<Guard>,
    pending_bps: Vec<SavedBp>,
    dead: bool,
    launched: Option<(PathBuf, Vec<String>)>,
    bookmarks: HashSet<u64>,
}

impl Debugger {
    pub fn new() -> Self {
        Self {
            inner: RefCell::new(Inner::new()),
        }
    }

    pub fn set_blocking(&self, blocking: bool) {
        self.inner.borrow_mut().blocking = blocking;
    }

    pub fn launch(&self, path: &Path, args: &[String]) -> Result<StopInfo> {
        symbols::check_elf(path)?;
        let stop = self.inner.borrow_mut().launch(path, args)?;
        self.emit(plugin::EVENT_STOP, stop.rip);
        Ok(stop)
    }

    pub fn attach(&self, pid: i32) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().attach(pid)?;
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
        self.emit(plugin::EVENT_STOP, stop.rip);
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
            let more = stop.is_none() && inner.source_left > 0 && inner.running;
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
    pub fn threads(&self) -> Vec<ThreadInfo> {
        self.inner.borrow().thread_info()
    }
    pub fn watches(&self) -> Vec<(String, String)> {
        let g = self.inner.borrow();
        g.watches
            .iter()
            .map(|w| {
                let shown = g.eval(w).map(|v| format!("{v:#x}")).unwrap_or_else(|e| e.to_string());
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
    pub fn hittrace(&self) -> String {
        self.inner.borrow().hittrace_text()
    }
    pub fn last_decompile(&self) -> String {
        self.inner.borrow().last_dec.clone()
    }
    pub fn last_graph(&self) -> String {
        self.inner.borrow().last_graph.clone()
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
        self.inner.borrow().strings.clone()
    }

    pub fn symbol(&self, name: &str) -> Result<u64> {
        self.inner.borrow().resolve_name(name).ok_or_else(|| err(format!("unknown name {name}")))
    }
    pub fn eval(&self, expr: &str) -> Result<u64> {
        self.inner.borrow().eval(expr)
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
    pub fn registers(&self) -> Result<Vec<RegRow>> {
        self.inner.borrow().reg_rows()
    }
    pub fn disasm(&self, addr: u64, count: usize) -> Result<Vec<InsnView>> {
        self.inner.borrow().disasm(addr, count)
    }
    pub fn source_line(&self, addr: u64) -> Option<String> {
        symbols::source_line(&self.inner.borrow().modules, addr)
    }
    pub fn explain(&self) -> Result<String> {
        self.inner.borrow().explain_text()
    }
    pub fn locals(&self) -> Result<String> {
        self.inner.borrow().locals_text()
    }
    pub fn source_pane(&self) -> Option<symbols::SourcePane> {
        let inner = self.inner.borrow();
        let rip = inner.regs.as_ref()?.rip;
        symbols::source_pane(&inner.modules, rip)
    }
    pub fn stack(&self, count: usize) -> Result<Vec<StackWord>> {
        self.inner.borrow().stack(count)
    }
    pub fn callstack(&self) -> Result<Vec<Frame>> {
        self.inner.borrow().callstack()
    }
    pub fn basic_block(&self, addr: u64) -> Result<BlockView> {
        self.inner.borrow().basic_block(addr)
    }
    pub fn xrefs(&self, addr: u64) -> Vec<u64> {
        self.inner.borrow().xrefs.get(&addr).cloned().unwrap_or_default()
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
    pub fn set_soft_bp(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().add_soft(addr, None, false, None, false, false)
    }
    pub fn remove_bp_at(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().remove_at(addr)
    }
    pub fn set_soft_bp_full(
        &self,
        addr: u64,
        condition: Option<String>,
        log_only: bool,
        log_text: Option<String>,
        once: bool,
    ) -> Result<()> {
        self.inner
            .borrow_mut()
            .add_soft(addr, condition, log_only, log_text, false, once)
    }
    pub fn set_hw_bp(&self, addr: u64, kind: &str, len: u64) -> Result<()> {
        let kind = match kind {
            "x" | "exec" => Kind::HwExec,
            "w" | "write" => Kind::HwWrite,
            "rw" | "access" => Kind::HwAccess,
            other => return Err(err(format!("unknown hardware breakpoint kind {other}"))),
        };
        let len = if matches!(kind, Kind::HwExec) { 1 } else { len.max(1) };
        self.inner.borrow_mut().add_hw(addr, kind, len)
    }
    /// Hardware watch when the length is 1, 2, 4, or 8 and aligned. Otherwise a page guard.
    pub fn set_memory_bp(&self, addr: u64, access: &str, len: u64) -> Result<String> {
        let len = len.max(1);
        if matches!(access, "x" | "exec") {
            self.set_hw_bp(addr, "x", 1)?;
            return Ok(format!("hw exec at {addr:#x}"));
        }
        let write = matches!(access, "w" | "write");
        if !write && !matches!(access, "rw" | "access") {
            return Err(err("memory breakpoint access is w, rw, or x"));
        }
        let aligned = matches!(len, 1 | 2 | 4 | 8) && addr % len == 0;
        if aligned {
            let kind = if write { "w" } else { "rw" };
            self.set_hw_bp(addr, kind, len)?;
            return Ok(format!("hw {kind} {len} at {addr:#x}"));
        }
        self.inner.borrow_mut().add_page(addr, len, !write)?;
        Ok(format!(
            "page {} at {addr:#x}",
            if write { "write" } else { "access" }
        ))
    }
    pub fn set_bp_enabled(&self, addr: u64, enabled: bool) -> Result<()> {
        self.inner.borrow_mut().set_enabled(addr, enabled)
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
    pub fn assemble_at(&self, addr: u64, text: &str) -> Result<usize> {
        let bytes = assemble_line(text, addr)?;
        self.write_mem(addr, &bytes, true)?;
        Ok(bytes.len())
    }
    pub fn restore_patches(&self) -> Result<usize> {
        self.inner.borrow_mut().restore_patches()
    }
    pub fn signal_policy(&self, swallow: bool) -> Result<String> {
        self.inner.borrow_mut().signal_policy(swallow)
    }
    pub fn search_bytes(&self, needle: &[u8], limit: usize) -> Result<Vec<u64>> {
        self.inner.borrow().search_mem(needle, limit.min(64))
    }
    pub fn find_asm(&self, query: &str) -> Result<String> {
        self.inner.borrow().find_asm(query)
    }
    pub fn find_seq(&self, query: &str) -> Result<String> {
        self.inner.borrow().find_seq(query)
    }
    pub fn find_const(&self, query: &str) -> Result<String> {
        self.inner.borrow().find_const(query)
    }
    pub fn find_inter(&self, query: &str) -> Result<String> {
        self.inner.borrow().find_inter(query)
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
    pub fn save_session(&self, path: &Path) -> Result<()> {
        self.inner.borrow().save_session(path)
    }
    pub fn load_session(&self, path: &Path) -> Result<()> {
        self.inner.borrow_mut().load_session(path)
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
            last: None,
            regs: None,
            prev_regs: None,
            bps: Vec::new(),
            until: None,
            rearm_after_step: None,
            pending_raw: None,
            pending_signal: None,
            need_rf: false,
            maps: Vec::new(),
            modules: Vec::new(),
            labels: HashMap::new(),
            label_names: HashMap::new(),
            comments: HashMap::new(),
            watches: Vec::new(),
            hits: Vec::new(),
            scan_ty: None,
            freezes: Vec::new(),
            patches: Vec::new(),
            trace: VecDeque::new(),
            trace_left: 0,
            trace_regs: None,
            source_left: 0,
            source_from: String::new(),
            source_over: false,
            log: VecDeque::new(),
            plugins: Vec::new(),
            xrefs: HashMap::new(),
            dec_epoch: 0,
            dec_cache: HashMap::new(),
            last_dec: String::new(),
            last_graph: String::new(),
            strings: Vec::new(),
            funcs: HashSet::new(),
            proven: HashMap::new(),
            exec_hits: HashMap::new(),
            prev_exec: None,
            guards: Vec::new(),
            pending_bps: Vec::new(),
            dead: false,
            launched: None,
            bookmarks: HashSet::new(),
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
        let target = Target::launch(path, args)?;
        self.launched = Some((path.to_path_buf(), args.to_vec()));
        self.target = Some(target);
        self.dead = false;
        self.running = false;
        self.after_attach(StopReason::Entry)
    }

    fn restart(&mut self) -> Result<StopInfo> {
        let (path, args) = self
            .launched
            .clone()
            .ok_or_else(|| err("no program to restart"))?;
        if self.running {
            return Err(err("pause before restart"));
        }
        let session = self.user_session();
        if self.target.is_some() {
            self.kill()?;
        }
        self.reset_run();
        self.pending_bps = session.breakpoints;
        self.watches = session.watches;
        let stop = self.launch(&path, &args)?;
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
        self.apply_bookmarks(&session.bookmarks);
        self.log_line(format!("restarted {}", path.display()));
        Ok(stop)
    }

    fn reset_run(&mut self) {
        self.running = false;
        self.last = None;
        self.regs = None;
        self.prev_regs = None;
        self.bps.clear();
        self.until = None;
        self.rearm_after_step = None;
        self.pending_raw = None;
        self.pending_signal = None;
        self.need_rf = false;
        self.maps.clear();
        self.modules.clear();
        self.labels.clear();
        self.label_names.clear();
        self.comments.clear();
        self.hits.clear();
        self.scan_ty = None;
        self.freezes.clear();
        self.patches.clear();
        self.trace.clear();
        self.trace_left = 0;
        self.trace_regs = None;
        self.source_left = 0;
        self.source_from.clear();
        self.source_over = false;
        self.xrefs.clear();
        self.dec_epoch = self.dec_epoch.saturating_add(1);
        self.dec_cache.clear();
        self.last_dec.clear();
        self.last_graph.clear();
        self.strings.clear();
        self.funcs.clear();
        self.proven.clear();
        self.exec_hits.clear();
        self.prev_exec = None;
        self.guards.clear();
        self.pending_bps.clear();
        self.bookmarks.clear();
        self.dead = false;
    }

    fn attach(&mut self, pid: i32) -> Result<StopInfo> {
        self.target = Some(Target::attach(pid)?);
        self.dead = false;
        self.running = false;
        self.after_attach(StopReason::Entry)
    }

    fn after_attach(&mut self, reason: StopReason) -> Result<StopInfo> {
        self.capture()?;
        self.refresh()?;
        let rip = self.regs.as_ref().map(|r| r.rip).unwrap_or(0);
        let info = self.make_stop(reason, rip);
        self.last = Some(info.clone());
        self.log_line(format!("stopped at {} ({})", self.place(rip), reason_text(&info.reason)));
        Ok(info)
    }

    fn refresh(&mut self) -> Result<()> {
        let maps = self.tgt()?.maps()?;
        if maps == self.maps {
            return Ok(());
        }
        self.maps = maps;
        self.modules = symbols::modules_from_maps(&self.maps);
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
        if self.running {
            return Err(err("already running"));
        }
        self.apply_rf()?;
        self.sync_hw()?;
        self.source_left = 0;
        self.source_over = false;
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
                self.trace_left = n.max(1);
                self.trace_regs = self.regs.clone().or_else(|| self.target.as_ref().and_then(|t| t.regs().ok()));
                self.start_step()?;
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

    fn start_run(&mut self) -> Result<()> {
        if self.on_soft() {
            let addr = self.rip()?;
            self.disarm(addr)?;
            let stop = self.step_sync()?;
            self.arm_soft(addr)?;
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

    fn start_step(&mut self) -> Result<()> {
        if self.on_soft() {
            let addr = self.rip()?;
            self.disarm(addr)?;
            self.rearm_after_step = Some(addr);
        }
        let tid = self.tgt()?.current();
        self.tgt()?.step_one(tid)?;
        Ok(())
    }

    fn start_over(&mut self) -> Result<()> {
        let rip = self.rip()?;
        let insn = self.decode_one(rip)?;
        if insn.flow == Flow::Call {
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
        let rsp = self.regs.as_ref().unwrap().rsp;
        let at_rsp = self.read_u64(rsp).unwrap_or(0);
        let target = if self.is_exec(at_rsp) {
            at_rsp
        } else {
            let rbp = self.regs.as_ref().unwrap().rbp;
            let at_frame = self.read_u64(rbp.wrapping_add(8)).unwrap_or(0);
            if self.is_exec(at_frame) {
                at_frame
            } else {
                return Err(err("could not find a return address on the stack"));
            }
        };
        if self.on_soft() {
            self.disarm(rip)?;
            self.rearm_after_step = Some(rip);
        }
        self.arm_until(target)?;
        self.tgt()?.cont_all(None)?;
        Ok(())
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
        Ok(dr6 & 0xF == 0 && dr6 & (1 << 14) != 0)
    }

    fn wait_loop(&mut self) -> Result<StopInfo> {
        loop {
            if let Some(stop) = self.poll_once()? {
                return Ok(stop);
            }
            if !self.running {
                return self.last.clone().ok_or_else(|| err("not running"));
            }
            let raw = loop {
                match self.tgt()?.wait(false)? {
                    Some(raw) => break raw,
                    None => continue,
                }
            };
            self.settle(raw.tid)?;
            if let Some(stop) = self.finish_stop(raw)? {
                return Ok(stop);
            }
        }
    }

    fn poll_once(&mut self) -> Result<Option<StopInfo>> {
        if let Some(raw) = self.pending_raw.take() {
            self.settle(raw.tid)?;
            return self.finish_stop(raw);
        }
        if !self.running {
            if self.trace_left > 0 {
                self.start_step()?;
                self.running = true;
            }
            return Ok(None);
        }
        let Some(raw) = self.tgt()?.wait(true)? else {
            return Ok(None);
        };
        self.settle(raw.tid)?;
        self.finish_stop(raw)
    }

    fn settle(&mut self, primary: i32) -> Result<()> {
        let tids = self.tgt()?.thread_ids();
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
        if self.target.as_ref().is_some() {
            let _ = self.tgt()?.set_current(raw.tid);
        }
        if let Some(addr) = self.rearm_after_step.take() {
            let _ = self.arm_soft(addr);
        }
        match raw.kind {
            RawKind::Exited(code) => {
                self.source_left = 0;
                self.dead = true;
                let info = self.make_stop(StopReason::Exit { code }, 0);
                self.last = Some(info.clone());
                self.log_line(format!("exited {code}"));
                return Ok(Some(info));
            }
            RawKind::Signaled(sig) => {
                self.source_left = 0;
                self.dead = true;
                let info = self.make_stop(
                    StopReason::Signal { signo: sig, name: sig_name(sig).into() },
                    0,
                );
                self.last = Some(info.clone());
                return Ok(Some(info));
            }
            RawKind::Exec => {
                self.source_left = 0;
                self.capture()?;
                self.refresh()?;
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::Exec, rip);
                self.last = Some(info.clone());
                return Ok(Some(info));
            }
            RawKind::Interrupt => {
                self.source_left = 0;
                self.capture()?;
                let rip = self.rip().unwrap_or(0);
                self.drop_until();
                let info = self.make_stop(StopReason::Interrupt, rip);
                self.last = Some(info.clone());
                self.log_line(format!("interrupted at {rip:#x}"));
                return Ok(Some(info));
            }
            RawKind::Signal(sig) => return self.on_signal(raw.tid, sig),
            RawKind::NewThread => {
                self.source_left = 0;
                self.capture()?;
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::NewThread { tid: raw.tid }, rip);
                self.last = Some(info.clone());
                self.log_line(format!("new thread {} at {rip:#x}", raw.tid));
                return Ok(Some(info));
            }
        }
    }

    fn on_signal(&mut self, tid: i32, sig: i32) -> Result<Option<StopInfo>> {
        self.capture()?;
        let rip = self.rip()?;
        if sig == libc::SIGSEGV {
            let fault = self.target.as_ref().unwrap().fault_addr(tid).unwrap_or(0);
            if self.guard_covers(fault) {
                self.relax_guard(fault)?;
                let _ = self.step_sync();
                self.restrict_guard(fault)?;
                self.capture()?;
                let rip = self.rip()?;
                self.source_left = 0;
                self.record_trace_row();
                let info = self.make_stop(
                    StopReason::Breakpoint { addr: fault, kind: "page".into() },
                    rip,
                );
                self.last = Some(info.clone());
                self.log_line(format!("page breakpoint at {fault:#x}"));
                return Ok(Some(info));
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
            // int3 wins over a stale single-step bit left in DR6.
            let bp_addr = rip.wrapping_sub(1);
            if self.soft_enabled_at(bp_addr) {
                self.rewind(bp_addr)?;
                return self.consider(bp_addr, 0);
            }
            if dr6 & (1 << 14) != 0 {
                self.record_trace_row();
                if self.until == Some(rip) {
                    self.drop_until();
                    return self.show(StopReason::Step, rip);
                }
                if self.trace_left > 0 {
                    self.trace_left -= 1;
                    if self.trace_left > 0 {
                        self.start_step()?;
                        self.running = true;
                        return Ok(None);
                    }
                }
                if self.continue_source()? {
                    return Ok(None);
                }
                return self.show(StopReason::Step, rip);
            }
        }
        self.pending_signal = Some(sig);
        self.drop_until();
        self.show(
            StopReason::Signal { signo: sig, name: sig_name(sig).into() },
            rip,
        )
    }

    fn consider(&mut self, addr: u64, _cond_bits: u8) -> Result<Option<StopInfo>> {
        let rip = self.rip()?;
        if self.until == Some(addr) {
            let temporary = self
                .bps
                .iter()
                .any(|b| b.temporary && b.addr == addr);
            self.drop_until();
            if temporary {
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
            .map(|b| (b.condition.clone(), b.log_only, b.log_text.clone(), b.kind.name(), b.once, b.hits));
        if let Some((condition, log_only, log_text, kind, once, hits)) = condition {
            if let Some(expr) = condition {
                let pass = self.eval_named(&expr, &[("hits", u64::from(hits))]).unwrap_or(0) != 0;
                if !pass {
                    self.source_left = 0;
                    self.start_run()?;
                    self.running = true;
                    return Ok(None);
                }
            }
            if once {
                self.remove_at(addr)?;
            }
            if log_only {
                let text = log_text.unwrap_or_else(|| format!("breakpoint {addr:#x}"));
                self.log_line(text);
                self.source_left = 0;
                self.start_run()?;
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

    fn show(&mut self, reason: StopReason, rip: u64) -> Result<Option<StopInfo>> {
        self.source_left = 0;
        self.source_over = false;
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
        if !self.running {
            return Err(err("process is not running"));
        }
        let tids = self.tgt()?.thread_ids();
        for tid in tids {
            let _ = self.tgt()?.interrupt_one(tid);
        }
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
        }
        self.trace.push_back(format!("{rip:#x}  {text}{delta}"));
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
            temporary,
            once,
            hits: 0,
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
        for patch in patches {
            self.write_bytes(patch.addr, &patch.original, false)?;
        }
        Ok(n)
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

    fn find_asm(&self, query: &str) -> Result<String> {
        let query = query.trim().to_ascii_lowercase();
        if query.is_empty() {
            return Err(err("findasm needs a mnemonic"));
        }
        let mut hits = Vec::new();
        let mut seen = 0usize;
        for region in &self.maps {
            if !region.executable || !region.readable {
                continue;
            }
            if region.path.contains("[vdso]") || region.path.contains("[vsyscall]") || region.path.contains("[vvar]") {
                continue;
            }
            let len = ((region.end - region.start) as usize).min(1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            for insn in disasm::disassemble(&buf, region.start, 100_000, 64) {
                seen += 1;
                if seen > 200_000 {
                    break;
                }
                let (hay, extra) = self.insn_hay(&insn);
                if asm_match(&hay, &query) {
                    let line = if extra.is_empty() {
                        format!("{:#x}  {}", insn.addr, insn.text)
                    } else {
                        format!("{:#x}  {}  {extra}", insn.addr, insn.text)
                    };
                    hits.push(line);
                    if hits.len() >= 40 {
                        break;
                    }
                }
            }
            if hits.len() >= 40 || seen > 200_000 {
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
        let mut hits = Vec::new();
        let mut seen = 0usize;
        for region in &self.maps {
            if !region.executable || !region.readable {
                continue;
            }
            if region.path.contains("[vdso]") || region.path.contains("[vsyscall]") || region.path.contains("[vvar]") {
                continue;
            }
            let len = ((region.end - region.start) as usize).min(1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            let mut window = std::collections::VecDeque::new();
            for insn in disasm::disassemble(&buf, region.start, 100_000, 64) {
                seen += 1;
                if seen > 200_000 {
                    break;
                }
                let (hay, extra) = self.insn_hay(&insn);
                window.push_back((insn.addr, insn.text, extra, hay));
                if window.len() > parts.len() {
                    window.pop_front();
                }
                if window.len() == parts.len()
                    && window.iter().zip(&parts).all(|((_, _, _, hay), part)| asm_match(hay, part))
                {
                    let body = window
                        .iter()
                        .map(|(_, text, extra, _)| {
                            if extra.is_empty() {
                                text.clone()
                            } else {
                                format!("{text}  {extra}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ; ");
                    hits.push(format!("{:#x}  {body}", window[0].0));
                    if hits.len() >= 40 {
                        break;
                    }
                }
            }
            if hits.len() >= 40 || seen > 200_000 {
                break;
            }
        }
        if hits.is_empty() {
            Ok(format!("no sequence matches {}", parts.join(" ; ")))
        } else {
            Ok(hits.join("\n"))
        }
    }

    fn find_const(&self, query: &str) -> Result<String> {
        let query = query.trim();
        if query.is_empty() {
            return Err(err("findconst needs a number"));
        }
        let want = self.eval(query)?;
        let mut hits = Vec::new();
        let mut seen = 0usize;
        for region in &self.maps {
            if !region.executable || !region.readable {
                continue;
            }
            if region.path.contains("[vdso]") || region.path.contains("[vsyscall]") || region.path.contains("[vvar]") {
                continue;
            }
            let len = ((region.end - region.start) as usize).min(1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            for insn in disasm::disassemble(&buf, region.start, 100_000, 64) {
                seen += 1;
                if seen > 200_000 {
                    break;
                }
                if disasm::constants(&insn.bytes, insn.addr).contains(&want) {
                    hits.push(format!("{:#x}  {}", insn.addr, insn.text));
                    if hits.len() >= 40 {
                        break;
                    }
                }
            }
            if hits.len() >= 40 || seen > 200_000 {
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
        let main = self.modules.iter().find(|module| module.symbols.iter().any(|sym| sym.name == "main"));
        let mut hits = Vec::new();
        let mut seen = 0usize;
        for region in &self.maps {
            if !region.executable || !region.readable {
                continue;
            }
            if region.path.contains("[vdso]") || region.path.contains("[vsyscall]") || region.path.contains("[vvar]") {
                continue;
            }
            let len = ((region.end - region.start) as usize).min(1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            for insn in disasm::disassemble(&buf, region.start, 100_000, 64) {
                seen += 1;
                if seen > 200_000 {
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
                let Some(target) = insn.target else { continue };
                let Some(name) = self.plt_symbol(target) else { continue };
                if !query.is_empty() && !name.to_ascii_lowercase().contains(&query) {
                    continue;
                }
                hits.push(format!("{:#x}  {}  {name}", insn.addr, insn.text));
                if hits.len() >= 40 {
                    break;
                }
            }
            if hits.len() >= 40 || seen > 200_000 {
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
            if let Some(target) = insn.target {
                let name = self.plt_symbol(target).unwrap_or_else(|| self.name_of(target));
                if !name.is_empty() {
                    hay.push(' ');
                    hay.push_str(&name.to_ascii_lowercase());
                    if !insn.text.to_ascii_lowercase().contains(&name.to_ascii_lowercase()) {
                        extra = name;
                    }
                }
            }
        }
        (hay, extra)
    }

    fn search_mem(&self, needle: &[u8], limit: usize) -> Result<Vec<u64>> {
        if needle.is_empty() {
            return Err(err("empty search"));
        }
        if needle.len() > 256 {
            return Err(err("search pattern is longer than 256 bytes"));
        }
        let limit = limit.max(1);
        let overlap = needle.len() - 1;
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
                while i + needle.len() <= window.len() {
                    if &window[i..i + needle.len()] == needle {
                        found.push(base + i as u64);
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

    fn add_hw(&mut self, addr: u64, kind: Kind, len: u64) -> Result<()> {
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
            condition: None,
            log_only: false,
            log_text: None,
            temporary: false,
            once: false,
            hits: 0,
        });
        self.sync_hw()
    }

    fn add_page(&mut self, addr: u64, len: u64, access: bool) -> Result<()> {
        let page = addr & !(PAGE - 1);
        let region = self
            .maps
            .iter()
            .find(|r| r.contains(addr))
            .cloned()
            .ok_or_else(|| err("address is not mapped"))?;
        if region.executable {
            return Err(err(
                "that page is executable. Use a hardware execute breakpoint instead of a page guard.",
            ));
        }
        let original = region.prot();
        let restricted = if access { 0 } else { original & !2 };
        if self.guards.iter().any(|g| g.page == page) {
            return Err(err("that page is already guarded"));
        }
        self.tgt()?.remote_mprotect(page, PAGE, restricted)?;
        self.guards.push(Guard { page, original, restricted });
        self.bps.push(Bp {
            addr,
            kind: if access { Kind::PageAccess } else { Kind::PageWrite },
            len,
            enabled: true,
            armed: true,
            original: 0,
            condition: None,
            log_only: false,
            log_text: None,
            temporary: false,
            once: false,
            hits: 0,
        });
        let _ = len;
        Ok(())
    }

    fn guard_covers(&self, addr: u64) -> bool {
        let page = addr & !(PAGE - 1);
        self.guards.iter().any(|g| g.page == page)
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
        let wanted: Vec<u64> = self
            .bps
            .iter()
            .filter(|b| b.enabled && b.kind.is_page())
            .map(|b| b.addr & !(PAGE - 1))
            .collect();
        let old = std::mem::take(&mut self.guards);
        for g in old {
            if wanted.contains(&g.page) {
                self.guards.push(g);
            } else if let Some(target) = self.target.as_mut() {
                let _ = target.remote_mprotect(g.page, PAGE, g.original);
            }
        }
        Ok(())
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

    /// Record an instruction the program actually reached. `link` is set only
    /// when `rip` is the instruction immediately after `prev_exec` (a step or a
    /// trace row). A later breakpoint is not that edge.
    fn note_rip(&mut self, rip: u64, link: bool) {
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

    fn add_xref(&mut self, target: u64, from: u64) {
        let list = self.xrefs.entry(target).or_default();
        if !list.contains(&from) {
            list.push(from);
            self.dec_epoch = self.dec_epoch.saturating_add(1);
        }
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
        if let Some(addr) = parse_user_hex(query) {
            let module = self
                .modules
                .iter()
                .find(|m| m.contains(addr))
                .ok_or_else(|| err("address is not in a module"))?;
            let key = format!("{}\n{query}", module.name);
            return Ok((module.name.clone(), key));
        }
        for module in &self.modules {
            if module.symbols.iter().any(|sym| sym.name == query) {
                let key = format!("{}\n{query}", module.name);
                return Ok((module.name.clone(), key));
            }
        }
        Err(err(format!("no symbol {query}")))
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
        self.modules.iter().find_map(|m| m.symbols.iter().find(|s| s.name == query).map(|s| s.addr))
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
                if let Some(target) = d.target {
                    let sym = if d.flow == Flow::Call {
                        self.plt_symbol(target).unwrap_or_else(|| self.name_of(target))
                    } else {
                        self.name_of(target)
                    };
                    let note = if d.flow == Flow::Call {
                        crate::apilib::prototype(&sym).map(|p| p.to_string())
                    } else {
                        None
                    };
                    let note = note.unwrap_or(sym);
                    if !note.is_empty() {
                        if !comment.is_empty() {
                            comment.push_str("  ");
                        }
                        comment.push_str(&note);
                    }
                }
                let source = symbols::source_line(&self.modules, d.addr).unwrap_or_default();
                InsnView {
                    addr: d.addr,
                    bytes: d.bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
                    text: d.text,
                    comment,
                    source,
                    label: label.unwrap_or_default(),
                    branch: d.target,
                    is_bp: self.bps.iter().any(|b| b.enabled && b.addr == d.addr),
                    is_ip: rip == Some(d.addr),
                    hits: self.exec_hits.get(&d.addr).copied().unwrap_or(0),
                    proven: self.proven.contains_key(&d.addr),
                    bookmark: self.bookmarks.contains(&d.addr),
                }
            })
            .collect())
    }

    fn plt_symbol(&self, addr: u64) -> Option<String> {
        let bytes = self.read_vec(addr, 16).ok()?;
        let got = disasm::plt_got(&bytes, addr)?;
        self.modules.iter().find_map(|module| module.imports.get(&got).cloned())
    }

    fn name_of(&self, addr: u64) -> String {
        if let Some(name) = self.labels.get(&addr) {
            return name.clone();
        }
        symbols::symbolize(&self.modules, addr).unwrap_or_default()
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

    fn eval_named(&self, expr: &str, extra: &[(&str, u64)]) -> Result<u64> {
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
                symbols::find_name(&self.modules, name).or_else(|| symbols::source_addr(&self.modules, name))
            },
            mem: &|addr, n| {
                let mut buf = vec![0u8; n];
                target.read_mem(addr, &mut buf).ok()?;
                Some(buf)
            },
        };
        expr::eval(expr, &env)
    }

    fn reg_rows(&self) -> Result<Vec<RegRow>> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?;
        let prev = self.prev_regs.as_ref();
        let mut rows = Vec::new();
        for name in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"] {
            let value = regs.get(name).unwrap_or(0);
            let changed = prev.and_then(|p| p.get(name)).is_some_and(|old| old != value);
            let text = if name == "rip" {
                self.name_of(value)
            } else {
                String::new()
            };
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
        let mut out = Vec::new();
        for i in 0..count.min(64) {
            let addr = rsp.wrapping_add(i as u64 * 8);
            let Ok(value) = self.read_u64(addr) else { break };
            out.push(StackWord {
                addr,
                value,
                symbol: if self.is_exec(value) { self.name_of(value) } else { String::new() },
            });
        }
        Ok(out)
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

    fn callstack(&self) -> Result<Vec<Frame>> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?;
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
        if let Ok(text) = self.locals_text() {
            if !text.is_empty() {
                frames[0].symbol.push_str("  ");
                frames[0].symbol.push_str(&text.replace('\n', "  "));
            }
        }
        if !dwarf {
            self.frame_walk(&mut frames, regs.rsp, regs.rbp);
        }
        Ok(frames)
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

    fn explain_text(&self) -> Result<String> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?.clone();
        let bytes = self.read_vec(regs.rip, 15)?;
        let mut text = disasm::explain(
            &bytes,
            regs.rip,
            |name| regs.get(name),
            |addr| self.plt_symbol(addr).unwrap_or_else(|| self.name_of(addr)),
        )
        .ok_or_else(|| err("no instruction"))?;
        if let Some(called) = text.strip_prefix("calls ") {
            if let Some(proto) = crate::apilib::prototype(called) {
                text = format!("calls {proto}");
            }
        }
        Ok(text)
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
        let names = dwarf_locals(&obj, pc, cfa, regs.rip, regs.rsp, regs.rbp, |addr, n| {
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
        if name.is_empty() {
            format!("{addr:#x}")
        } else {
            format!("{name} {addr:#x}")
        }
    }

    fn graph_text(&self, addr: u64) -> Result<String> {
        let start = self.function_start(addr);
        let end = self.function_end(start);
        let mut queue = vec![start];
        let mut seen = HashSet::new();
        let mut blocks = Vec::new();
        while let Some(leader) = queue.pop() {
            if !seen.insert(leader) || leader < start || leader >= end || blocks.len() >= 48 {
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
                    if !succ.contains(&extra) {
                        succ.push(extra);
                    }
                }
                match insn.flow {
                    Flow::Cond => {
                        if !succ.contains(&insn.next) {
                            succ.push(insn.next);
                        }
                        if let Some(target) = insn.target {
                            if !succ.contains(&target) {
                                succ.push(target);
                            }
                        }
                        break;
                    }
                    Flow::Branch | Flow::Return => {
                        if let Some(target) = insn.target {
                            if !succ.contains(&target) {
                                succ.push(target);
                            }
                        }
                        break;
                    }
                    Flow::Call => {
                        if let Some(target) = insn.target {
                            calls.push(target);
                        }
                        cursor = insn.next;
                    }
                    _ => cursor = insn.next,
                }
                if cursor >= end {
                    break;
                }
            }
            for next in &succ {
                if *next >= start && *next < end {
                    queue.push(*next);
                }
            }
            blocks.push((leader, lines, succ, calls));
        }
        blocks.sort_by_key(|(leader, _, _, _)| *leader);
        let mut out = format!("procedure {}\n", self.show_addr(start));
        if blocks.is_empty() {
            out.push_str("no blocks\n");
            return Ok(out);
        }
        for (leader, lines, succ, calls) in blocks {
            out.push_str(&format!("block {leader:#x}\n"));
            for line in lines {
                out.push_str(&line);
                out.push('\n');
            }
            for call in calls {
                out.push_str(&format!("  call {}\n", self.show_addr(call)));
            }
            for next in succ {
                out.push_str(&format!("  -> {}\n", self.show_addr(next)));
            }
        }
        Ok(out)
    }

    fn thread_info(&self) -> Vec<ThreadInfo> {
        let Some(target) = self.target.as_ref() else { return Vec::new() };
        let current = target.current();
        target
            .thread_ids()
            .into_iter()
            .map(|tid| ThreadInfo {
                tid,
                running: target.is_running(tid),
                current: tid == current,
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
        self.xrefs.clear();
        self.funcs.clear();
        self.strings.clear();
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut insns = 0usize;
        let mut switch_cases = 0usize;
        for region in &regions {
            let len = ((region.end - region.start) as usize).min(2 * 1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            let decoded = disasm::disassemble(&buf, region.start, 200_000, 64);
            for insn in decoded {
                insns += 1;
                if let Some(target) = insn.target {
                    self.add_xref(target, insn.addr);
                    if insn.flow == Flow::Call {
                        self.funcs.insert(target);
                    }
                }
                if insns >= 200_000 {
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
            }
        }
        for (target, froms) in saved_xrefs {
            for from in froms {
                self.add_xref(target, from);
            }
        }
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
            let len = ((region.end - region.start) as usize).min(1024 * 1024);
            let mut buf = vec![0u8; len];
            if self.read_raw(region.start, &mut buf).is_err() {
                continue;
            }
            let mut run = 0usize;
            let mut start = 0usize;
            for (i, b) in buf.iter().enumerate() {
                if b.is_ascii_graphic() || *b == b' ' {
                    if run == 0 {
                        start = i;
                    }
                    run += 1;
                } else {
                    if run >= 6 {
                        let text = String::from_utf8_lossy(&buf[start..start + run]).into_owned();
                        self.strings.push((region.start + start as u64, text));
                        if self.strings.len() >= 4000 {
                            break;
                        }
                    }
                    run = 0;
                }
            }
        }
        Ok(format!(
            "{} functions, {} xrefs, {} strings, {insns} instructions, {switch_cases} switch cases",
            self.funcs.len(),
            self.xrefs.len(),
            self.strings.len()
        ))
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
            })
            .collect();
        Session {
            version: 1,
            labels,
            comments,
            breakpoints,
            watches: self.watches.clone(),
            bookmarks,
        }
    }

    fn save_session(&self, path: &Path) -> Result<()> {
        self.user_session().save(path)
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
        self.apply_bookmarks(&session.bookmarks);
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
                "hw exec" => self.add_hw(addr, Kind::HwExec, bp.len.max(1)).is_ok(),
                "hw write" => self.add_hw(addr, Kind::HwWrite, bp.len.max(1)).is_ok(),
                "hw access" => self.add_hw(addr, Kind::HwAccess, bp.len.max(1)).is_ok(),
                "page write" => self.add_page(addr, bp.len.max(1), false).is_ok(),
                "page access" => self.add_page(addr, bp.len.max(1), true).is_ok(),
                _ => false,
            };
            if applied && !bp.enabled {
                let _ = self.set_enabled(addr, false);
            }
        }
        self.pending_bps = keep;
    }
}

fn asm_match(hay: &str, query: &str) -> bool {
    let (mnem, rest) = query
        .split_once(char::is_whitespace)
        .map(|(word, rest)| (word, rest.trim()))
        .unwrap_or((query, ""));
    let Some(word) = hay.split_whitespace().next() else {
        return false;
    };
    if word != mnem {
        return false;
    }
    rest.is_empty() || hay.contains(rest)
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
    rip: u64,
    rsp: u64,
    rbp: u64,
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
            let Ok(Some(AttributeValue::Exprloc(expr))) = entry.attr_value(gimli::DW_AT_location) else {
                continue;
            };
            let Some(value) = eval_local(&expr, unit.encoding(), cfa, rip, rsp, rbp, &read, type_len(&unit, entry)) else {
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

fn eval_local(
    expr: &gimli::Expression<gimli::EndianSlice<gimli::LittleEndian>>,
    encoding: gimli::Encoding,
    cfa: u64,
    rip: u64,
    rsp: u64,
    rbp: u64,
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
                let value = dwarf_reg(register.0, rip, rsp, rbp)?;
                ev.resume_with_register(gimli::Value::Generic(value)).ok()?
            }
            _ => return None,
        };
    }
    let piece = ev.result().into_iter().next()?;
    let addr = match piece.location {
        gimli::Location::Address { address } => address,
        gimli::Location::Register { register } => return dwarf_reg(register.0, rip, rsp, rbp),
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
    ("assemble.full", "open"),
    ("graph.layout", "open"),
    ("speedhack", "open"),
    ("dwarf.lines", "core"),
    ("script.lua", "open"),
    ("seh", "open"),
    ("handles", "open"),
    ("backend.windows", "open"),
    ("backend.macos", "open"),
];
