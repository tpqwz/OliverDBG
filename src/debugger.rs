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
use std::path::Path;

const PAGE: u64 = 4096;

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
}

#[derive(Clone, Debug)]
pub struct InsnView {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    pub comment: String,
    pub label: String,
    pub branch: Option<u64>,
    pub is_bp: bool,
    pub is_ip: bool,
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
    log: VecDeque<String>,
    plugins: Vec<LoadedPlugin>,
    xrefs: HashMap<u64, Vec<u64>>,
    strings: Vec<(u64, String)>,
    funcs: HashSet<u64>,
    guards: Vec<Guard>,
    pending_bps: Vec<SavedBp>,
    dead: bool,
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

    pub fn begin(&self, how: Resume) -> Result<()> {
        self.inner.borrow_mut().begin(how)
    }

    pub fn wait(&self) -> Result<StopInfo> {
        let stop = self.inner.borrow_mut().wait_loop()?;
        self.emit(plugin::EVENT_STOP, stop.rip);
        Ok(stop)
    }

    pub fn poll(&self) -> Result<Option<StopInfo>> {
        let stop = self.inner.borrow_mut().poll_once()?;
        if let Some(stop) = &stop {
            self.emit(plugin::EVENT_STOP, stop.rip);
        }
        Ok(stop)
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
    pub fn select_thread(&self, tid: i32) -> Result<()> {
        let mut g = self.inner.borrow_mut();
        g.tgt()?.set_current(tid)?;
        g.capture()?;
        Ok(())
    }
    pub fn registers(&self) -> Result<Vec<RegRow>> {
        self.inner.borrow().reg_rows()
    }
    pub fn disasm(&self, addr: u64, count: usize) -> Result<Vec<InsnView>> {
        self.inner.borrow().disasm(addr, count)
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
    pub fn set_comment(&self, addr: u64, text: &str) {
        self.inner.borrow_mut().comments.insert(addr, text.to_string());
    }
    pub fn set_soft_bp(&self, addr: u64) -> Result<()> {
        self.inner.borrow_mut().add_soft(addr, None, false, None, false)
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
    ) -> Result<()> {
        self.inner
            .borrow_mut()
            .add_soft(addr, condition, log_only, log_text, false)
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
            log: VecDeque::new(),
            plugins: Vec::new(),
            xrefs: HashMap::new(),
            strings: Vec::new(),
            funcs: HashSet::new(),
            guards: Vec::new(),
            pending_bps: Vec::new(),
            dead: false,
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
        self.target = Some(Target::launch(path, args)?);
        self.dead = false;
        self.running = false;
        self.after_attach(StopReason::Entry)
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
        self.log_line(format!("stopped at {rip:#x} ({})", reason_text(&info.reason)));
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
                self.start_step()?;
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
                self.dead = true;
                let info = self.make_stop(StopReason::Exit { code }, 0);
                self.last = Some(info.clone());
                self.log_line(format!("exited {code}"));
                return Ok(Some(info));
            }
            RawKind::Signaled(sig) => {
                self.dead = true;
                let info = self.make_stop(
                    StopReason::Signal { signo: sig, name: sig_name(sig).into() },
                    0,
                );
                self.last = Some(info.clone());
                return Ok(Some(info));
            }
            RawKind::Exec => {
                self.capture()?;
                self.refresh()?;
                let rip = self.rip().unwrap_or(0);
                let info = self.make_stop(StopReason::Exec, rip);
                self.last = Some(info.clone());
                return Ok(Some(info));
            }
            RawKind::Interrupt => {
                self.capture()?;
                let rip = self.rip().unwrap_or(0);
                self.drop_until();
                let info = self.make_stop(StopReason::Interrupt, rip);
                self.last = Some(info.clone());
                self.log_line(format!("interrupted at {rip:#x}"));
                return Ok(Some(info));
            }
            RawKind::Signal(sig) => return self.on_signal(raw.tid, sig),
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
                return self.show(StopReason::Step, rip);
            }
        }
        let condition = self
            .bps
            .iter()
            .find(|b| b.enabled && b.addr == addr && !b.temporary)
            .map(|b| (b.condition.clone(), b.log_only, b.log_text.clone(), b.kind.name()));
        if let Some((condition, log_only, log_text, kind)) = condition {
            if let Some(expr) = condition {
                let pass = self.eval(&expr).unwrap_or(0) != 0;
                if !pass {
                    self.start_run()?;
                    self.running = true;
                    return Ok(None);
                }
            }
            if log_only {
                let text = log_text.unwrap_or_else(|| format!("breakpoint {addr:#x}"));
                self.log_line(text);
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

    fn show(&mut self, reason: StopReason, rip: u64) -> Result<Option<StopInfo>> {
        let _ = self.apply_freezes();
        let info = self.make_stop(reason.clone(), rip);
        self.last = Some(info.clone());
        self.log_line(format!("{rip:#x} {}", reason_text(&reason)));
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
        let text = self
            .decode_one(rip)
            .map(|d| d.text)
            .unwrap_or_else(|_| "?".into());
        if self.trace.len() >= MAX_TRACE {
            self.trace.pop_front();
        }
        self.trace.push_back(format!("{rip:#x}  {text}"));
    }

    fn add_soft(&mut self, addr: u64, condition: Option<String>, log_only: bool, log_text: Option<String>, temporary: bool) -> Result<()> {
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
            self.add_soft(addr, None, false, None, true)?;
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

    fn disasm(&self, addr: u64, count: usize) -> Result<Vec<InsnView>> {
        let count = count.min(MAX_DISASM);
        let bytes = self.read_vec(addr, count.saturating_mul(15).min(64 * 1024))?;
        let decoded = disasm::disassemble(&bytes, addr, count, 64);
        let rip = self.regs.as_ref().map(|r| r.rip);
        Ok(decoded
            .into_iter()
            .map(|d| {
                let label = self
                    .labels
                    .get(&d.addr)
                    .cloned()
                    .or_else(|| symbols::symbolize(&self.modules, d.addr).filter(|s| !s.contains('+')));
                let mut comment = self.comments.get(&d.addr).cloned().unwrap_or_default();
                if let Some(target) = d.target {
                    let sym = self.name_of(target);
                    if !sym.is_empty() {
                        if !comment.is_empty() {
                            comment.push_str("  ");
                        }
                        comment.push_str(&sym);
                    }
                }
                InsnView {
                    addr: d.addr,
                    bytes: d.bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
                    text: d.text,
                    comment,
                    label: label.unwrap_or_default(),
                    branch: d.target,
                    is_bp: self.bps.iter().any(|b| b.enabled && b.addr == d.addr),
                    is_ip: rip == Some(d.addr),
                }
            })
            .collect())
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
        symbols::find_name(&self.modules, name)
    }

    fn eval(&self, expr: &str) -> Result<u64> {
        let target = self.target.as_ref().ok_or_else(|| err("no process"))?;
        let regs = self.regs.clone().unwrap_or_default();
        let env = ExprEnv {
            lookup: &|name| {
                if let Some(v) = regs.get(name) {
                    return Some(v);
                }
                if let Some(v) = self.label_names.get(name) {
                    return Some(*v);
                }
                symbols::find_name(&self.modules, name)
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

    fn callstack(&self) -> Result<Vec<Frame>> {
        let regs = self.regs.as_ref().ok_or_else(|| err("no registers"))?;
        let mut frames = vec![Frame {
            addr: regs.rip,
            symbol: self.name_of(regs.rip),
            via: "rip",
        }];
        let mut rbp = regs.rbp;
        let mut last = 0u64;
        for _ in 0..32 {
            if rbp < regs.rsp || rbp % 8 != 0 || rbp == last {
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
                symbol: self.name_of(ret),
                via: "frame",
            });
            last = rbp;
            if next <= rbp {
                break;
            }
            rbp = next;
        }
        if frames.len() == 1 {
            if let Ok(ret) = self.read_u64(regs.rsp) {
                if self.is_exec(ret) {
                    frames.push(Frame {
                        addr: ret,
                        symbol: self.name_of(ret),
                        via: "stack",
                    });
                }
            }
        }
        Ok(frames)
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
                kind: b.kind.name().into(),
                enabled: b.enabled,
                condition: b.condition.clone().unwrap_or_default(),
                temporary: b.temporary,
            })
            .collect()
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
        self.xrefs.clear();
        self.funcs.clear();
        self.strings.clear();
        let regions: Vec<Region> = self.maps.iter().filter(|r| r.executable && r.readable).cloned().collect();
        let mut insns = 0usize;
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
                    self.xrefs.entry(target).or_default().push(insn.addr);
                    if insn.flow == Flow::Call {
                        self.funcs.insert(target);
                    }
                }
                if insns >= 200_000 {
                    break;
                }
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
            "{} functions, {} xrefs, {} strings, {insns} instructions",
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

    fn save_session(&self, path: &Path) -> Result<()> {
        let mut labels = Vec::new();
        for (addr, name) in &self.labels {
            labels.push((self.loc(*addr), name.clone()));
        }
        let mut comments = Vec::new();
        for (addr, text) in &self.comments {
            comments.push((self.loc(*addr), text.clone()));
        }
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
            })
            .collect();
        Session {
            version: 1,
            labels,
            comments,
            breakpoints,
            watches: self.watches.clone(),
        }
        .save(path)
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
            let kind = match bp.kind.as_str() {
                "soft" => {
                    let _ = self.add_soft(addr, bp.condition.clone(), bp.log_only, bp.log_text.clone(), false);
                    continue;
                }
                "hw exec" => Kind::HwExec,
                "hw write" => Kind::HwWrite,
                "hw access" => Kind::HwAccess,
                "page write" => {
                    let _ = self.add_page(addr, bp.len.max(1), false);
                    continue;
                }
                "page access" => {
                    let _ = self.add_page(addr, bp.len.max(1), true);
                    continue;
                }
                _ => continue,
            };
            let _ = self.add_hw(addr, kind, bp.len.max(1));
        }
        self.pending_bps = keep;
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
    ("trace", "core"),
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
    ("dwarf.lines", "open"),
    ("script.lua", "open"),
    ("seh", "open"),
    ("handles", "open"),
    ("backend.windows", "open"),
    ("backend.macos", "open"),
];
