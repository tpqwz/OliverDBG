//! Lua 5.4 scripting through `mlua`.
//!
//! Each debugger owns one interpreter, made on first use. Globals and
//! breakpoint callbacks live until `lua --reset`.

use crate::debugger::{Debugger, Resume, StopInfo, StopReason};
use crate::error::{err, Result, MAX_CSTR, MAX_READ};
use mlua::chunk::ChunkMode;
use mlua::{FromLuaMulti, Function, HookTriggers, IntoLuaMulti, Lua, MultiValue, RegistryKey, Scope, Table, Thread, Value, VmState};
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

type LResult<T> = mlua::Result<T>;

const HOST_KEY: &str = "oliverdbg.host";
const TICK: u32 = 2_000;
const MEMORY_LIMIT: usize = 256 * 1024 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_SCRIPT: u64 = 8 * 1024 * 1024;

const USAGE: &str = "lua <path> [args...] | lua -e <code> | lua --reset | lua --help";

const HELP: &str = "\
lua <path> [args...]   run a script file. args are in the global table arg
lua -e <code>          run one line of Lua
lua --reset            drop globals, callbacks, and breakpoints that scripts made

An <addr> is an integer or a debugger expression string such as \"main+10\".
command(line)                    run a debugger command and return its output
log(...), print(...)             write to the debugger log, or to the script output
dbg.eval(expr), dbg.symbol(name), dbg.name(addr), dbg.hex(n)
dbg.reg(name), dbg.set_reg(name, value), dbg.regs()
dbg.read(addr, len)              bytes as a string
dbg.read_bytes(addr, len)        bytes as a table
dbg.read_cstr(addr [, max])      string up to the first zero byte
dbg.write(addr, data)            data is a string or a table of bytes
dbg.read_u8 .. read_u64, read_i8 .. read_i64, read_f32, read_f64 (addr)
dbg.write_u8 .. write_u64, write_i8 .. write_i64, write_f32, write_f64 (addr, value)
dbg.breakpoint(addr [, fn [, opts]])
                                 opts: once, condition, kind (x, w, rw), len
                                 fn(hit) returns true to stop, else the run goes on
dbg.remove_breakpoint(addr), dbg.enable_breakpoint(addr, on), dbg.breakpoints()
dbg.run(), dbg.step(), dbg.step_over(), dbg.step_out(), dbg.run_to(addr)
dbg.status(), dbg.pid()
dbg.disasm(addr [, count]), dbg.modules(), dbg.threads(), dbg.callstack()";

fn fail(e: impl std::fmt::Display) -> mlua::Error {
    mlua::Error::runtime(e)
}

fn lua_err(e: mlua::Error) -> crate::Error {
    let text = match &e {
        mlua::Error::CallbackError { cause, traceback } => {
            let inner = lua_err((**cause).clone()).0;
            let inner = inner.strip_prefix("lua: ").unwrap_or(&inner).to_string();
            let at = traceback.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("stack traceback") && !l.starts_with("[C]") && !l.starts_with(PRELUDE_NAME) && !l.starts_with("(...tail"));
            match at {
                Some(at) if !matches!(**cause, mlua::Error::CallbackError { .. }) => format!("{inner} ({at})"),
                _ => inner,
            }
        }
        mlua::Error::RuntimeError(msg) => msg.split("\nstack traceback").next().unwrap_or(msg).to_string(),
        mlua::Error::SyntaxError { message, .. } => message.clone(),
        other => other.to_string(),
    };
    err(format!("lua: {text}"))
}

/// Run a script whose only debugger call is `command`.
pub fn run(source: &str, command: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let vm = Vm::new().map_err(lua_err)?;
    let command = RefCell::new(command);
    vm.exec(SCRIPT_LIMIT, |scope, api| {
        bind(scope, api, "command", |_, line: String| (command.borrow_mut())(&line).map_err(fail))
    }, |lua| load(lua, source, "=lua")?.call::<MultiValue>(()))
    .map_err(lua_err)
}

/// The `lua` command.
pub fn command(dbg: &Debugger, args: &[String], rest: &str) -> Result<String> {
    let host = dbg.script();
    let first = args.first().ok_or_else(|| err(USAGE))?;
    if first == "--help" {
        return Ok(HELP.into());
    }
    if host.active.get() || host.job.borrow().is_some() {
        return Err(err("lua: a script is already running"));
    }
    match first.as_str() {
        "--reset" => {
            host.reset(dbg);
            Ok("lua reset".into())
        }
        "-e" => {
            if rest.is_empty() {
                return Err(err(USAGE));
            }
            host.exec(dbg, rest, "=lua", None, &[])
        }
        path => {
            let size = std::fs::metadata(path).map_err(|e| err(format!("lua: {e}")))?.len();
            if size > MAX_SCRIPT {
                return Err(err("lua: script is larger than 8 MiB"));
            }
            let source = std::fs::read_to_string(path).map_err(|e| err(format!("lua: {e}")))?;
            host.exec(dbg, &source, &format!("@{path}"), Some(Path::new(path)), &args[1..])
        }
    }
}

fn load(lua: &Lua, source: &str, name: &str) -> LResult<Function> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    // Keep the newline so line numbers stay right.
    let source = if source.starts_with('#') { &source[source.find('\n').unwrap_or(source.len())..] } else { source };
    lua.load(source).set_name(name).set_mode(ChunkMode::Text).into_function()
}

fn bind<'s, A, R>(scope: &'s Scope<'s, '_>, api: &Table, name: &str, f: impl Fn(&Lua, A) -> LResult<R> + 's) -> LResult<()>
where
    A: FromLuaMulti,
    R: IntoLuaMulti,
{
    api.raw_set(name, scope.create_function(f)?)
}

fn show(value: &Value) -> LResult<String> {
    match value {
        Value::String(s) => Ok(s.to_string_lossy()),
        other => other.to_string(),
    }
}

fn join(args: &MultiValue) -> LResult<String> {
    Ok(args.iter().map(show).collect::<LResult<Vec<_>>>()?.join("\t"))
}

/// Active Lua time allowed. Waiting for the process does not count.
const SCRIPT_LIMIT: Duration = Duration::from_secs(10);
const CALLBACK_LIMIT: Duration = Duration::from_secs(1);
/// How long a window script runs before it hands back to the window.
const SLICE: Duration = Duration::from_millis(15);
/// Longest stretch a window script may run where it cannot yield.
const STUCK_LIMIT: Duration = Duration::from_secs(2);
const PRELUDE_NAME: &str = "oliverdbg";

/// Protected calls pass an abort on, and calls that wait for the process
/// yield to the driver.
const PRELUDE: &str = r#"
local call, check = ...
local pcall0, xpcall0, error = pcall, xpcall, error
local co = coroutine
local isyieldable = co.isyieldable
local yield, resume0, running, close = co.yield, co.resume, co.running, co.close
local root

local function guard(ok, ...)
  if not ok then check() end
  return ok, ...
end
pcall = function(f, ...) return guard(pcall0(f, ...)) end
xpcall = function(f, h, ...) return guard(xpcall0(f, h, ...)) end
co.resume = function(c, ...) return guard(resume0(c, ...)) end
co.close = function(c) return guard(close(c)) end
local function pass(...) return ... end
co.yield = function(...)
  if root and running() == root then error("attempt to yield from outside a coroutine", 2) end
  return pass(yield(...))
end

local function after(wait, ...)
  if wait == 1 then return pass(yield()) end
  if wait == 2 then yield() end
  return ...
end
local function wrap(name)
  return function(...)
    local free = root ~= nil and running() == root and isyieldable()
    return pass(after(call(name, free, ...)))
  end
end
local function start(c) root = c end
return wrap, start
"#;

/// Tracks how long the current entry has run.
struct Guard {
    since: Cell<Instant>,
    spent: Cell<Duration>,
    limit: Cell<Duration>,
    aborted: Cell<Option<String>>,
    /// The coroutine the window drives, or null.
    root: Cell<*mut mlua::ffi::lua_State>,
    /// The API call in progress may yield once it returns.
    free: Cell<bool>,
}

#[derive(Clone)]
struct Saved {
    since: Instant,
    spent: Duration,
    limit: Duration,
    aborted: Option<String>,
    root: *mut mlua::ffi::lua_State,
    free: bool,
}

impl Guard {
    fn new() -> Self {
        Guard {
            since: Cell::new(Instant::now()),
            spent: Cell::new(Duration::ZERO),
            limit: Cell::new(CALLBACK_LIMIT),
            aborted: Cell::new(None),
            root: Cell::new(std::ptr::null_mut()),
            free: Cell::new(false),
        }
    }

    fn save(&self) -> Saved {
        Saved { since: self.since.get(), spent: self.spent.get(), limit: self.limit.get(), aborted: self.aborted.take(), root: self.root.get(), free: self.free.get() }
    }

    fn restore(&self, s: Saved) {
        self.since.set(s.since);
        self.spent.set(s.spent);
        self.limit.set(s.limit);
        self.aborted.set(s.aborted);
        self.root.set(s.root);
        self.free.set(s.free);
    }

    fn begin(&self, limit: Duration, spent: Duration, root: *mut mlua::ffi::lua_State) -> Saved {
        let outer = self.save();
        self.restore(Saved { since: Instant::now(), spent, limit, aborted: None, root, free: false });
        outer
    }

    fn total(&self) -> Duration {
        self.spent.get() + self.since.get().elapsed()
    }

    /// Leave time spent inside the debugger out of the count.
    fn uncounted<R>(&self, f: impl FnOnce() -> R) -> R {
        let start = Instant::now();
        let out = f();
        self.since.set(self.since.get() + start.elapsed());
        out
    }

    fn abort(&self, why: String) -> mlua::Error {
        self.aborted.set(Some(why.clone()));
        fail(why)
    }

    fn check(&self) -> LResult<()> {
        if let Some(why) = self.aborted.take() {
            return Err(self.abort(why));
        }
        let limit = self.limit.get();
        if self.total() > limit {
            return Err(self.abort(format!("time limit of {} s reached", limit.as_secs_f32())));
        }
        if !self.root.get().is_null() && self.since.get().elapsed() > STUCK_LIMIT {
            return Err(self.abort(format!(
                "ran {} s without yielding (inside a coroutine, metamethod, or C callback)",
                STUCK_LIMIT.as_secs()
            )));
        }
        Ok(())
    }

    fn slice_over(&self) -> bool {
        !self.root.get().is_null() && self.since.get().elapsed() > SLICE
    }

    fn can_yield(&self, lua: &Lua) -> bool {
        let root = self.root.get();
        // SAFETY: `root` is the state of the thread being resumed right now.
        !root.is_null() && lua.current_thread().state() == root && unsafe { mlua::ffi::lua_isyieldable(root) } != 0
    }
}

struct Vm {
    lua: Lua,
    guard: Rc<Guard>,
    output: Rc<RefCell<String>>,
    /// Set by a call that has to wait for the process.
    waiting: Rc<Cell<bool>>,
    wrap: Function,
    start: Function,
}

fn host_call(lua: &Lua, name: &str, args: MultiValue) -> LResult<MultiValue> {
    let f = match lua.named_registry_value::<Option<Table>>(HOST_KEY)? {
        Some(api) => api.raw_get::<Option<Function>>(name)?,
        None => None,
    };
    f.ok_or_else(|| fail(format!("{name} is not available here")))?.call::<MultiValue>(args)
}

impl Vm {
    fn new() -> LResult<Self> {
        let lua = Lua::new();
        lua.set_memory_limit(MEMORY_LIMIT)?;
        let guard = Rc::new(Guard::new());
        let g = guard.clone();
        lua.set_global_hook(HookTriggers::new().every_nth_instruction(TICK), move |lua, _| {
            if g.slice_over() && g.can_yield(lua) {
                g.check()?;
                return Ok(VmState::Yield);
            }
            g.check()?;
            Ok(VmState::Continue)
        })?;
        let globals = lua.globals();
        let os: Table = globals.get("os")?;
        os.set("exit", lua.create_function(|_, _: MultiValue| -> LResult<()> { Err(fail("os.exit is disabled")) })?)?;
        let output: Rc<RefCell<String>> = Rc::default();
        let out = output.clone();
        globals.set("print", lua.create_function(move |_, args: MultiValue| {
            let line = join(&args)?;
            let mut out = out.borrow_mut();
            if out.len() + line.len() < MAX_OUTPUT {
                out.push_str(&line);
                out.push('\n');
            }
            Ok(())
        })?)?;
        let waiting: Rc<Cell<bool>> = Rc::default();
        let (g, w) = (guard.clone(), waiting.clone());
        let call = lua.create_function(move |lua, mut args: MultiValue| {
            g.check()?;
            let name = match args.pop_front() {
                Some(Value::String(s)) => s.to_string_lossy(),
                _ => String::new(),
            };
            g.free.set(args.pop_front() == Some(Value::Boolean(true)));
            let mut values = host_call(lua, &name, args)?;
            let wait = if w.replace(false) {
                1
            } else if g.slice_over() && g.free.get() {
                2
            } else {
                0
            };
            values.push_front(Value::Integer(wait));
            Ok(values)
        })?;
        let g = guard.clone();
        let check = lua.create_function(move |_, ()| g.check())?;
        let (wrap, start): (Function, Function) =
            lua.load(PRELUDE).set_name(format!("={PRELUDE_NAME}")).call((call, check))?;
        let vm = Vm { lua, guard, output, waiting, wrap, start };
        globals.set("command", vm.forward("command")?)?;
        Ok(vm)
    }

    /// A lasting function that calls whatever the current entry bound.
    fn forward(&self, name: &'static str) -> LResult<Function> {
        self.wrap.call(name)
    }

    fn invoke<'env, R>(
        &self,
        limit: Duration,
        binder: impl for<'s> FnOnce(&'s Scope<'s, 'env>, &Table) -> LResult<()>,
        body: impl FnOnce(&Lua) -> LResult<R>,
    ) -> LResult<R> {
        self.invoke_in(limit, Duration::ZERO, std::ptr::null_mut(), binder, body).0
    }

    /// Also returns the active time used so far.
    fn invoke_in<'env, R>(
        &self,
        limit: Duration,
        spent: Duration,
        root: *mut mlua::ffi::lua_State,
        binder: impl for<'s> FnOnce(&'s Scope<'s, 'env>, &Table) -> LResult<()>,
        body: impl FnOnce(&Lua) -> LResult<R>,
    ) -> (LResult<R>, Duration) {
        let outer: Option<Table> = match self.lua.named_registry_value(HOST_KEY) {
            Ok(t) => t,
            Err(e) => return (Err(e), spent),
        };
        let saved = self.guard.begin(limit, spent, root);
        let mut result = self.lua.scope(|scope| {
            let api = self.lua.create_table()?;
            binder(scope, &api)?;
            self.lua.set_named_registry_value(HOST_KEY, api)?;
            body(&self.lua)
        });
        if let Some(why) = self.guard.aborted.take() {
            result = Err(fail(why));
        }
        let total = self.guard.total();
        self.guard.restore(saved);
        if let Err(e) = self.lua.set_named_registry_value(HOST_KEY, outer) {
            result = Err(e);
        }
        (result, total)
    }

    fn finish(&self, values: Option<String>) -> String {
        let mut out = std::mem::take(&mut *self.output.borrow_mut());
        match values {
            Some(values) => out.push_str(&values),
            None => {
                if out.ends_with('\n') {
                    out.pop();
                }
            }
        }
        out
    }

    /// Run a chunk. The reply is what it printed, then what it returned.
    fn exec<'env>(
        &self,
        limit: Duration,
        binder: impl for<'s> FnOnce(&'s Scope<'s, 'env>, &Table) -> LResult<()>,
        body: impl FnOnce(&Lua) -> LResult<MultiValue>,
    ) -> LResult<String> {
        self.output.borrow_mut().clear();
        let result = self.invoke(limit, binder, |lua| returned(&body(lua)?));
        let out = self.finish(result.as_ref().ok().cloned().flatten());
        result.map(|_| out)
    }
}

fn returned(values: &MultiValue) -> LResult<Option<String>> {
    if values.is_empty() { Ok(None) } else { join(values).map(Some) }
}

struct Callback {
    /// `module+offset`, so it follows the breakpoint across `restart`.
    loc: String,
    func: Option<RegistryKey>,
    /// The script made this breakpoint.
    owned: bool,
    once: bool,
}

/// Script state of one debugger.
#[derive(Default)]
pub(crate) struct Host {
    /// Before `vm`, so the suspended coroutine is dropped first.
    job: RefCell<Option<Job>>,
    vm: RefCell<Option<Rc<Vm>>>,
    /// Run scripts in slices that the window drives.
    cooperative: Cell<bool>,
    pending: Cell<Option<Wait>>,
    limit: Cell<Option<Duration>>,
    callbacks: RefCell<Vec<Callback>>,
    active: Cell<bool>,
    in_callback: Cell<bool>,
    /// Where the current run-to or step-over ends.
    target: Cell<Option<u64>>,
}

/// Restores a flag when an entry ends.
struct Flag<'a>(&'a Cell<bool>, bool);

impl<'a> Flag<'a> {
    fn set(cell: &'a Cell<bool>) -> Self {
        Flag(cell, cell.replace(true))
    }
}

impl Drop for Flag<'_> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

struct Blocking<'a>(&'a Debugger, bool);

impl Drop for Blocking<'_> {
    fn drop(&mut self) {
        self.0.set_blocking(self.1);
    }
}

const API: &[&str] = &[
    "command", "log", "eval", "symbol", "name", "hex", "reg", "set_reg", "regs",
    "read", "read_bytes", "read_cstr", "write",
    "read_u8", "read_u16", "read_u32", "read_u64", "read_i8", "read_i16", "read_i32", "read_i64", "read_f32", "read_f64",
    "write_u8", "write_u16", "write_u32", "write_u64", "write_i8", "write_i16", "write_i32", "write_i64", "write_f32", "write_f64",
    "breakpoint", "remove_breakpoint", "enable_breakpoint", "breakpoints",
    "run", "step", "step_over", "step_out", "run_to", "status", "pid",
    "disasm", "modules", "threads", "callstack",
];

impl Host {
    fn vm(&self) -> LResult<Rc<Vm>> {
        if let Some(vm) = self.vm.borrow().as_ref() {
            return Ok(vm.clone());
        }
        let vm = Rc::new(Vm::new()?);
        let api = vm.lua.create_table()?;
        for name in API {
            api.raw_set(*name, vm.forward(name)?)?;
        }
        vm.lua.globals().set("log", vm.forward("log")?)?;
        vm.lua.globals().set("dbg", api)?;
        *self.vm.borrow_mut() = Some(vm.clone());
        Ok(vm)
    }

    fn script_limit(&self) -> Duration {
        self.limit.get().unwrap_or(SCRIPT_LIMIT)
    }

    fn callback_limit(&self) -> Duration {
        self.limit.get().unwrap_or(CALLBACK_LIMIT).min(CALLBACK_LIMIT)
    }

    fn exec(&self, dbg: &Debugger, source: &str, name: &str, path: Option<&Path>, args: &[String]) -> Result<String> {
        let vm = self.vm().map_err(lua_err)?;
        let chunk = prepare(&vm.lua, source, name, path, args).map_err(lua_err)?;
        if self.cooperative.get() {
            let thread = vm.lua.create_thread(chunk).map_err(lua_err)?;
            vm.start.call::<()>(thread.clone()).map_err(lua_err)?;
            vm.output.borrow_mut().clear();
            let first: MultiValue = args.iter().map(|a| vm_string(&vm, a.clone())).collect::<LResult<_>>().map_err(lua_err)?;
            let mut job = Job { thread, vm, spent: Duration::ZERO, wait: None, started: Instant::now(), left: None };
            return match self.drive(dbg, &mut job, first) {
                Some(done) => done,
                None => {
                    *self.job.borrow_mut() = Some(job);
                    Ok("lua script running".into())
                }
            };
        }
        let _active = Flag::set(&self.active);
        let _blocking = Blocking(dbg, dbg.blocking());
        dbg.set_blocking(true);
        vm.exec(self.script_limit(), |scope, api| self.bind_api(dbg, &vm, scope, api), |_| chunk.call::<MultiValue>(mlua::Variadic::from_iter(args.iter().cloned())))
            .map_err(lua_err)
    }

    /// Advance a window script. `Some` when it has ended.
    fn drive(&self, dbg: &Debugger, job: &mut Job, mut args: MultiValue) -> Option<Result<String>> {
        let _active = Flag::set(&self.active);
        let slice = Instant::now();
        let vm = job.vm.clone();
        // Gaps between computing slices count, so a slow window does not stretch the limit.
        if let Some(left) = job.left.take() {
            job.spent += left.elapsed();
        }
        loop {
            if let Some(wait) = job.wait {
                let stop = match poll_stop(dbg) {
                    Ok(Some(stop)) => stop,
                    Ok(None) => return None,
                    Err(e) => {
                        halt(dbg);
                        return Some(Err(err(format!("lua: {e}"))));
                    }
                };
                job.wait = None;
                let value = match wait {
                    Wait::Text => vm_string(&vm, crate::command::fmt_stop(dbg, &stop)),
                    Wait::Table => stop_table(&vm.lua, &stop).map(Value::Table),
                };
                match value {
                    Ok(v) => args = MultiValue::from_vec(vec![v]),
                    Err(e) => return Some(Err(lua_err(e))),
                }
            }
            if slice.elapsed() > SLICE && job.spent > Duration::ZERO {
                // Keep a reply that has not been delivered yet.
                if args.is_empty() {
                    job.left = Some(Instant::now());
                    return None;
                }
            }
            self.pending.set(None);
            let input = std::mem::take(&mut args);
            let (result, spent) = vm.invoke_in(self.script_limit(), job.spent, job.thread.state(), |scope, api| self.bind_api(dbg, &vm, scope, api), |_| {
                let values = job.thread.resume::<MultiValue>(input)?;
                if job.thread.is_resumable() { Ok(None) } else { returned(&values).map(Some) }
            });
            job.spent = spent;
            job.wait = self.pending.take();
            vm.waiting.set(false);
            match result {
                Ok(Some(values)) => return Some(Ok(vm.finish(values))),
                Ok(None) => {}
                Err(e) => {
                    if job.wait.is_some() {
                        halt(dbg);
                    }
                    return Some(Err(lua_err(e)));
                }
            }
        }
    }

    fn reset(&self, dbg: &Debugger) {
        for cb in self.callbacks.take() {
            if cb.owned && dbg.script_bp_exists(&cb.loc) {
                if let Some(addr) = dbg.script_resolve(&cb.loc) {
                    let _ = dbg.remove_bp_at(addr);
                }
            }
        }
        self.vm.take();
    }

    pub(crate) fn forget_callbacks(&self) {
        self.callbacks.borrow_mut().clear();
    }

    pub(crate) fn has_callbacks(&self) -> bool {
        !self.callbacks.borrow().is_empty()
    }

    pub(crate) fn set_target(&self, target: Option<u64>) {
        self.target.set(target);
    }

    pub(crate) fn guard_resume(&self) -> Result<()> {
        if self.in_callback.get() {
            return Err(err("a breakpoint callback cannot resume the process; return false to continue"));
        }
        Ok(())
    }

    /// Called by the command dispatcher with the parsed, lowercased name.
    /// A prefix comes back here once it has been resolved.
    pub(crate) fn guard_command(&self, cmd: &str, arg: Option<&str>) -> Result<()> {
        if !self.in_callback.get() {
            return Ok(());
        }
        let banned = match cmd {
            "launch" | "open" | "attach" | "detach" | "kill" | "restart" | "quit" | "q" | "exit"
            | "run" | "g" | "go" | "cont" | "pause" | "break"
            | "step" | "si" | "t" | "sti" | "ai" | "animate" | "ao"
            | "srcstep" | "ss" | "srcnext" | "sn" | "stepover" | "so" | "p" | "sto"
            | "stepout" | "rtr" | "runto" | "rt" | "unhit"
            | "only" | "thread" | "child" | "threadstart" | "mapalloc" | "mapprot"
            | "modbreak" | "forkfollow" | "entrypause" | "signal" | "plugin" => true,
            "trace" => !matches!(arg, Some("save" | "diff")),
            "children" | "threadbreak" | "speed" => arg.is_some(),
            _ => false,
        };
        if banned {
            return Err(err(format!("{cmd} is not allowed in a breakpoint callback")));
        }
        Ok(())
    }

    /// Drop callbacks whose breakpoint was removed outside the script.
    pub(crate) fn prune(&self, dbg: &Debugger) {
        self.callbacks.borrow_mut().retain(|cb| dbg.script_bp_exists(&cb.loc));
    }

    /// Run the callback for this stop. True when the process was resumed.
    pub(crate) fn on_stop(&self, dbg: &Debugger, stop: &StopInfo) -> Result<bool> {
        let StopReason::Breakpoint { addr, .. } = &stop.reason else {
            return Ok(false);
        };
        let addr = *addr;
        let loc = dbg.script_loc(addr);
        let Some(vm) = self.vm.borrow().clone() else { return Ok(false) };
        let (func, once) = {
            let callbacks = self.callbacks.borrow();
            let Some(cb) = callbacks.iter().find(|cb| cb.loc == loc) else { return Ok(false) };
            (cb.func.as_ref().map(|key| vm.lua.registry_value::<Function>(key)), cb.once)
        };
        let hits = dbg.breakpoints().iter().find(|bp| bp.addr == addr).map_or(1, |bp| bp.hits);
        let halt = match func {
            None => true,
            Some(func) => {
                let _active = Flag::set(&self.active);
                let _inside = Flag::set(&self.in_callback);
                let outer = vm.output.take();
                let result = vm.invoke(self.callback_limit(), |scope, api| self.bind_api(dbg, &vm, scope, api), |lua| {
                    let hit = stop_table(lua, stop)?;
                    hit.raw_set("hits", hits)?;
                    let value: Value = func?.call(hit)?;
                    Ok(!matches!(value, Value::Nil | Value::Boolean(false)))
                });
                for line in vm.output.replace(outer).lines() {
                    dbg.log_line(line.to_string());
                }
                result.unwrap_or_else(|e| {
                    dbg.log_line(format!("{} in callback at {addr:#x}", lua_err(e)));
                    true
                })
            }
        };
        if once {
            self.callbacks.borrow_mut().retain(|cb| cb.loc != loc);
            let _ = dbg.remove_bp_at(addr);
        }
        if halt || self.target.get() == Some(addr) {
            return Ok(false);
        }
        dbg.script_continue()?;
        Ok(true)
    }
}

#[derive(Clone, Copy)]
enum Wait {
    Text,
    Table,
}

/// A script the window runs a slice at a time.
struct Job {
    thread: Thread,
    vm: Rc<Vm>,
    spent: Duration,
    wait: Option<Wait>,
    started: Instant,
    /// When a computing script last handed back to the window.
    left: Option<Instant>,
}

fn vm_string(vm: &Vm, text: String) -> LResult<Value> {
    vm.lua.create_string(text).map(Value::String)
}

fn prepare(lua: &Lua, source: &str, name: &str, path: Option<&Path>, args: &[String]) -> LResult<Function> {
    let Some(path) = path else {
        return load(lua, &format!("return {source}"), name).or_else(|_| load(lua, source, name));
    };
    let chunk = load(lua, source, name)?;
    add_search_path(lua, path)?;
    let arg = lua.create_sequence_from(args.iter().map(String::as_str))?;
    arg.raw_set(0, path.to_string_lossy().into_owned())?;
    lua.globals().set("arg", arg)?;
    Ok(chunk)
}

fn busy(dbg: &Debugger) -> bool {
    dbg.is_running() || dbg.animating()
}

fn poll_stop(dbg: &Debugger) -> Result<Option<StopInfo>> {
    let start = Instant::now();
    loop {
        if let Some(stop) = dbg.poll()? {
            if !(dbg.animating() && stop.reason == StopReason::Step) {
                return Ok(Some(stop));
            }
        } else if !busy(dbg) {
            return dbg.stop().map(Some).ok_or_else(|| err("not running"));
        }
        if start.elapsed() > Duration::from_millis(5) {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// Stop the process a script left running.
fn halt(dbg: &Debugger) {
    dbg.script_halt();
}

/// Make `lua` commands return while a script is still going. The caller then
/// drives it with [`poll`] and may end it with [`interrupt`].
pub fn set_cooperative(dbg: &Debugger) {
    dbg.script().cooperative.set(true);
}

/// How long the driven script has run and whether it waits for the process.
pub fn running(dbg: &Debugger) -> Option<(Duration, bool)> {
    dbg.script().job.borrow().as_ref().map(|job| (job.started.elapsed(), job.wait.is_some()))
}

/// What the driven script has printed so far.
pub fn output(dbg: &Debugger) -> String {
    dbg.script().job.borrow().as_ref().map(|job| job.vm.output.borrow().clone()).unwrap_or_default()
}

/// Advance the driven script. `Some` with its result when it ends.
pub fn poll(dbg: &Debugger) -> Option<Result<String>> {
    let host = dbg.script();
    let mut job = host.job.take()?;
    let done = host.drive(dbg, &mut job, MultiValue::new());
    if done.is_none() {
        *host.job.borrow_mut() = Some(job);
    }
    done
}

/// End the driven script and pause the process if the script was waiting on it.
pub fn interrupt(dbg: &Debugger) -> String {
    let host = dbg.script();
    let Some(job) = host.job.take() else { return String::new() };
    if job.wait.is_some() {
        halt(dbg);
    }
    dbg.log_line("lua: interrupted".into());
    job.vm.finish(Some("lua: interrupted".into()))
}

fn add_search_path(lua: &Lua, path: &Path) -> LResult<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_string_lossy().into_owned(),
        _ => ".".into(),
    };
    let package: Table = lua.globals().get("package")?;
    let current: String = package.get("path")?;
    let entry = format!("{dir}/?.lua;");
    if !current.starts_with(&entry) {
        package.set("path", format!("{entry}{current}"))?;
    }
    Ok(())
}

/// Lua integers are signed. The same 64 bits are kept either way.
fn bits(value: &Value) -> LResult<u64> {
    match value {
        Value::Integer(n) => Ok(*n as u64),
        Value::Number(n) if n.fract() == 0.0 && *n >= -(2f64.powi(63)) && *n < 2f64.powi(64) => {
            Ok(if *n < 0.0 { *n as i64 as u64 } else { *n as u64 })
        }
        Value::Boolean(b) => Ok(u64::from(*b)),
        other => Err(fail(format!("expected an integer, got {}", other.type_name()))),
    }
}

fn size(value: &Value, max: usize) -> LResult<usize> {
    match bits(value)? {
        n if n <= max as u64 => Ok(n as usize),
        n => Err(fail(format!("length {} is outside 0..={max}", n as i64))),
    }
}

fn address(dbg: &Debugger, value: &Value) -> LResult<u64> {
    match value {
        Value::String(s) => dbg.eval(&s.to_string_lossy()).map_err(fail),
        Value::Boolean(_) => Err(fail("expected an address, got boolean")),
        other => bits(other),
    }
}

fn read(dbg: &Debugger, addr: &Value, len: usize) -> LResult<Vec<u8>> {
    dbg.read_mem(address(dbg, addr)?, len).map_err(fail)
}

fn write(dbg: &Debugger, addr: &Value, bytes: &[u8]) -> LResult<()> {
    if bytes.len() > MAX_READ {
        return Err(fail(format!("refusing to write {} bytes", bytes.len())));
    }
    dbg.write_mem(address(dbg, addr)?, bytes, true).map_err(fail)
}

fn read_cstr(dbg: &Debugger, addr: u64, max: usize) -> LResult<Vec<u8>> {
    let mut out = Vec::new();
    while out.len() < max {
        let at = addr.wrapping_add(out.len() as u64);
        // Stay inside one page so a string near the end of a mapping still reads.
        let room = (4096 - (at % 4096)) as usize;
        let chunk = dbg.read_mem(at, room.min(256).min(max - out.len())).map_err(fail)?;
        if let Some(end) = chunk.iter().position(|b| *b == 0) {
            out.extend_from_slice(&chunk[..end]);
            break;
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn stop_table(lua: &Lua, stop: &StopInfo) -> LResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("pid", stop.pid)?;
    t.raw_set("tid", stop.tid)?;
    t.raw_set("rip", stop.rip as i64)?;
    let reason = match &stop.reason {
        StopReason::Entry => "entry",
        StopReason::Breakpoint { addr, kind } => {
            t.raw_set("addr", *addr as i64)?;
            t.raw_set("kind", kind.as_str())?;
            "breakpoint"
        }
        StopReason::Step => "step",
        StopReason::Signal { signo, name } => {
            t.raw_set("signal", *signo)?;
            t.raw_set("name", name.as_str())?;
            "signal"
        }
        StopReason::Interrupt => "interrupt",
        StopReason::Exit { code } => {
            t.raw_set("code", *code)?;
            "exit"
        }
        StopReason::Exec => "exec",
        StopReason::NewThread { .. } => "thread",
        StopReason::NewModule { name } => {
            t.raw_set("name", name.as_str())?;
            "module"
        }
        StopReason::Unload { name } => {
            t.raw_set("name", name.as_str())?;
            "unload"
        }
        StopReason::Init { addr } => {
            t.raw_set("addr", *addr as i64)?;
            "init"
        }
        StopReason::Fork => "fork",
    };
    t.raw_set("reason", reason)?;
    Ok(t)
}

fn list<T>(lua: &Lua, items: impl IntoIterator<Item = T>, fill: impl Fn(&Table, T) -> LResult<()>) -> LResult<Table> {
    let out = lua.create_table()?;
    for (i, item) in items.into_iter().enumerate() {
        let row = lua.create_table()?;
        fill(&row, item)?;
        out.raw_set(i + 1, row)?;
    }
    Ok(out)
}

impl Host {
    fn add_breakpoint(&self, dbg: &Debugger, lua: &Lua, addr: u64, func: Option<Function>, opts: Option<Table>) -> LResult<()> {
        self.prune(dbg);
        let opts = match opts {
            Some(opts) => opts,
            None => lua.create_table()?,
        };
        for pair in opts.pairs::<String, Value>() {
            let (key, _) = pair?;
            if !matches!(key.as_str(), "once" | "condition" | "kind" | "len") {
                return Err(fail(format!("unknown breakpoint option {key}")));
            }
        }
        let once = opts.get::<Option<bool>>("once")?.unwrap_or(false);
        let condition: Option<String> = opts.get("condition")?;
        let kind: Option<String> = opts.get("kind")?;
        let len = match opts.get::<Value>("len")? {
            Value::Nil => 1,
            v => size(&v, 1 << 30)? as u64,
        };
        let loc = dbg.script_loc(addr);
        let exists = dbg.breakpoints().iter().any(|bp| bp.addr == addr);
        let previous = {
            let mut callbacks = self.callbacks.borrow_mut();
            callbacks.iter().position(|cb| cb.loc == loc).map(|i| callbacks.remove(i))
        };
        let owned = !exists || previous.as_ref().is_some_and(|cb| cb.owned);
        if !exists {
            match kind.as_deref() {
                None | Some("soft") => dbg.set_soft_bp_full(addr, condition, false, None, false),
                Some(kind) if condition.is_none() => dbg.set_memory_bp(addr, kind, len).map(drop),
                Some(_) => Err(err("condition needs a software breakpoint")),
            }
            .map_err(fail)?;
        } else if condition.is_some() || kind.is_some() {
            if let Some(cb) = previous {
                self.callbacks.borrow_mut().push(cb);
            }
            return Err(fail(format!("a breakpoint already exists at {addr:#x}")));
        }
        if func.is_some() || owned {
            let func = func.map(|f| lua.create_registry_value(f)).transpose()?;
            self.callbacks.borrow_mut().push(Callback { loc, func, owned, once });
        } else if once {
            return Err(fail("once needs a callback or a new breakpoint"));
        }
        Ok(())
    }

    /// True when the call should wait for the process without yielding.
    fn defer(&self, vm: &Vm, wait: Wait) -> LResult<bool> {
        if vm.guard.root.get().is_null() {
            return Ok(false);
        }
        if !vm.guard.free.get() {
            return Err(fail("cannot wait for the process inside a coroutine, metamethod, or C callback"));
        }
        self.pending.set(Some(wait));
        vm.waiting.set(true);
        Ok(true)
    }

    fn bind_api<'s>(&'s self, dbg: &'s Debugger, vm: &'s Vm, scope: &'s Scope<'s, '_>, api: &Table) -> LResult<()> {
        macro_rules! def {
            ($name:expr, |$lua:pat_param $(, $arg:ident : $ty:ty)*| $body:expr) => {
                bind(scope, api, $name, move |$lua, ($($arg,)*): ($($ty,)*)| $body)?;
            };
        }
        let resume = move |lua: &Lua, how: Resume| -> LResult<Option<Table>> {
            let deferred = self.defer(vm, Wait::Table)?;
            if let Err(e) = dbg.begin(how) {
                self.pending.set(None);
                vm.waiting.set(false);
                return Err(fail(e));
            }
            if deferred {
                return Ok(None);
            }
            stop_table(lua, &vm.guard.uncounted(|| dbg.wait()).map_err(fail)?).map(Some)
        };

        def!("command", |_, line: String| {
            let idle = !busy(dbg);
            let text = vm.guard.uncounted(|| dbg.command(&line)).map_err(fail)?;
            if idle && busy(dbg) {
                if let Err(e) = self.defer(vm, Wait::Text) {
                    halt(dbg);
                    return Err(e);
                }
            }
            Ok(text)
        });
        bind(scope, api, "log", move |_, args: MultiValue| {
            dbg.log_line(join(&args)?);
            Ok(())
        })?;
        def!("eval", |_, expr: String| dbg.eval(&expr).map(|v| v as i64).map_err(fail));
        def!("symbol", |_, name: String| dbg.symbol(&name).map(|v| v as i64).map_err(fail));
        def!("name", |_, addr: Value| Ok(dbg.script_name(address(dbg, &addr)?)));
        def!("hex", |_, n: Value| Ok(format!("{:#x}", bits(&n)?)));

        def!("reg", |_, name: String| dbg.script_reg(&name).map(|v| v as i64).map_err(fail));
        def!("set_reg", |_, name: String, value: Value| dbg.set_reg(&name, bits(&value)?).map_err(fail));
        def!("regs", |lua| {
            let rows = dbg.registers().map_err(fail)?;
            lua.create_table_from(rows.into_iter().map(|r| (r.name, r.value as i64)))
        });

        def!("read", |lua, addr: Value, len: Value| lua.create_string(read(dbg, &addr, size(&len, MAX_READ)?)?));
        def!("read_bytes", |lua, addr: Value, len: Value| lua.create_sequence_from(read(dbg, &addr, size(&len, MAX_READ)?)?));
        def!("read_cstr", |lua, addr: Value, max: Option<Value>| {
            let max = max.map_or(Ok(MAX_CSTR), |m| size(&m, MAX_READ))?;
            lua.create_string(read_cstr(dbg, address(dbg, &addr)?, max)?)
        });
        def!("write", |_, addr: Value, data: Value| match data {
            Value::String(s) => write(dbg, &addr, &s.as_bytes()),
            Value::Table(t) => {
                if t.raw_len() > MAX_READ {
                    return Err(fail("too many bytes"));
                }
                let mut bytes = Vec::with_capacity(t.raw_len());
                for v in t.sequence_values::<Value>() {
                    bytes.push(size(&v?, 255)? as u8);
                }
                write(dbg, &addr, &bytes)
            }
            other => Err(fail(format!("expected a string or table of bytes, got {}", other.type_name()))),
        });
        macro_rules! int {
            ($($r:literal $w:literal $t:ty),*) => {$(
                def!($r, |_, addr: Value| {
                    let b = read(dbg, &addr, size_of::<$t>())?;
                    Ok(<$t>::from_le_bytes(b.try_into().unwrap()) as i64)
                });
                def!($w, |_, addr: Value, v: Value| write(dbg, &addr, &(bits(&v)? as $t).to_le_bytes()));
            )*};
        }
        int!("read_u8" "write_u8" u8, "read_u16" "write_u16" u16, "read_u32" "write_u32" u32, "read_u64" "write_u64" u64,
             "read_i8" "write_i8" i8, "read_i16" "write_i16" i16, "read_i32" "write_i32" i32, "read_i64" "write_i64" i64);
        macro_rules! float {
            ($($r:literal $w:literal $t:ty),*) => {$(
                def!($r, |_, addr: Value| {
                    let b = read(dbg, &addr, size_of::<$t>())?;
                    Ok(f64::from(<$t>::from_le_bytes(b.try_into().unwrap())))
                });
                def!($w, |_, addr: Value, v: f64| write(dbg, &addr, &(v as $t).to_le_bytes()));
            )*};
        }
        float!("read_f32" "write_f32" f32, "read_f64" "write_f64" f64);

        def!("breakpoint", |lua, addr: Value, func: Value, opts: Option<Table>| {
            let addr = address(dbg, &addr)?;
            let (func, opts) = match func {
                Value::Nil => (None, opts),
                Value::Function(f) => (Some(f), opts),
                Value::Table(t) if opts.is_none() => (None, Some(t)),
                other => return Err(fail(format!("expected a callback function, got {}", other.type_name()))),
            };
            self.add_breakpoint(dbg, lua, addr, func, opts)?;
            Ok(addr as i64)
        });
        def!("remove_breakpoint", |_, addr: Value| {
            let addr = address(dbg, &addr)?;
            if !dbg.breakpoints().iter().any(|bp| bp.addr == addr) {
                return Err(fail(format!("no breakpoint at {addr:#x}")));
            }
            dbg.remove_bp_at(addr).map_err(fail)
        });
        def!("enable_breakpoint", |_, addr: Value, on: bool| dbg.set_bp_enabled(address(dbg, &addr)?, on).map_err(fail));
        def!("breakpoints", |lua| {
            self.prune(dbg);
            list(lua, dbg.breakpoints(), |t, bp| {
                let loc = dbg.script_loc(bp.addr);
                t.raw_set("addr", bp.addr as i64)?;
                t.raw_set("callback", self.callbacks.borrow().iter().any(|cb| cb.loc == loc && cb.func.is_some()))?;
                t.raw_set("kind", bp.kind)?;
                t.raw_set("enabled", bp.enabled)?;
                t.raw_set("condition", bp.condition)?;
                t.raw_set("hits", bp.hits)
            })
        });

        def!("run", |lua| resume(lua, Resume::Continue));
        def!("step", |lua| resume(lua, Resume::StepIn));
        def!("step_over", |lua| resume(lua, Resume::StepOver));
        def!("step_out", |lua| resume(lua, Resume::StepOut));
        def!("run_to", |lua, addr: Value| resume(lua, Resume::RunTo(address(dbg, &addr)?)));
        def!("status", |lua| dbg.stop().map(|s| stop_table(lua, &s)).transpose());
        def!("pid", |_| Ok(dbg.pid()));

        def!("disasm", |lua, addr: Value, count: Option<Value>| {
            let count = count.map_or(Ok(1), |c| size(&c, crate::error::MAX_DISASM))?;
            list(lua, dbg.disasm(address(dbg, &addr)?, count).map_err(fail)?, |t, i| {
                t.raw_set("addr", i.addr as i64)?;
                t.raw_set("text", i.text)?;
                t.raw_set("bytes", i.bytes)?;
                t.raw_set("label", i.label)?;
                t.raw_set("comment", i.comment)?;
                t.raw_set("target", i.branch.map(|b| b as i64))
            })
        });
        def!("modules", |lua| {
            let _ = dbg.refresh_maps();
            list(lua, dbg.modules(), |t, m| {
                t.raw_set("name", m.short())?;
                t.raw_set("base", m.base as i64)?;
                t.raw_set("limit", m.end as i64)?;
                t.raw_set("path", m.name)
            })
        });
        def!("threads", |lua| list(lua, dbg.threads(), |t, th| {
            t.raw_set("tid", th.tid)?;
            t.raw_set("current", th.current)
        }));
        def!("callstack", |lua| list(lua, dbg.callstack().map_err(fail)?, |t, f| {
            t.raw_set("addr", f.addr as i64)?;
            t.raw_set("symbol", f.symbol)
        }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_calls_the_function_it_names() {
        let one = run("return command(\"eval 2+2\")", |line| Ok(format!("ran {line}"))).unwrap();
        assert_eq!(one, "ran eval 2+2");
        let two = run("local x = command(\"regs\")\nreturn x", |line| Ok(format!("ran {line}"))).unwrap();
        assert_eq!(two, "ran regs");
        let err = run("return command(\"eval 2+2\")", |_| Err(err("no"))).unwrap_err();
        assert!(err.to_string().contains("no"), "{err}");
    }

    #[test]
    fn scripts_have_loops_functions_and_tables() {
        let source = r#"
            local function twice(n) return n * 2 end
            local seen = {}
            for i = 1, 5 do
                if i % 2 == 1 then seen[#seen + 1] = command(tostring(twice(i))) end
            end
            print("count", #seen)
            return table.concat(seen, ",")
        "#;
        assert_eq!(run(source, |l| Ok(l.into())).unwrap(), "count\t3\n2,6,10");
        assert_eq!(run("#!/usr/bin/lua\ncommand('x')", |l| Ok(l.into())).unwrap(), "");
        let caught = run("local ok, e = pcall(command, 'x') return tostring(ok) .. tostring(e)", |_| Err(err("boom"))).unwrap();
        assert!(caught.starts_with("false") && caught.contains("boom"), "{caught}");
        assert!(run("return (", |l| Ok(l.into())).unwrap_err().to_string().contains("lua:1"));
        assert!(run("os.exit(1)", |l| Ok(l.into())).unwrap_err().to_string().contains("disabled"));
    }

    #[test]
    fn a_runaway_loop_is_stopped() {
        let vm = Vm::new().unwrap();
        for source in [
            "while true do end",
            "while true do pcall(function() while true do end end) end",
            "while true do xpcall(function() while true do end end, function(e) return e end) end",
            "while true do coroutine.resume(coroutine.create(function() while true do end end)) end",
            "while true do pcall(coroutine.wrap(function() while true do end end)) end",
        ] {
            let start = Instant::now();
            let e = vm.exec(Duration::from_millis(50), |_, _| Ok(()), |lua| load(lua, source, "=lua")?.call(())).unwrap_err();
            assert!(lua_err(e).to_string().contains("time limit"), "{source}");
            assert!(start.elapsed() < Duration::from_secs(5), "{source}");
        }
    }

    #[test]
    fn a_nested_call_keeps_the_outer_call_yieldable() {
        let vm = Vm::new().unwrap();
        vm.guard.free.set(true);
        vm.invoke(CALLBACK_LIMIT, |scope, api| bind(scope, api, "command", |_, ()| Ok(())), |lua| {
            lua.load("command()").exec()
        })
        .unwrap();
        assert!(vm.guard.free.get());
    }

    fn drive_all(dbg: &Debugger) -> Result<String> {
        let start = Instant::now();
        loop {
            if let Some(done) = poll(dbg) {
                return done;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
        }
    }

    #[test]
    fn driven_scripts_yield_and_can_be_interrupted() {
        let dbg = Debugger::new();
        set_cooperative(&dbg);
        assert_eq!(dbg.command("lua -e 1 + 1").unwrap(), "2");
        assert!(running(&dbg).is_none());
        dbg.command("lua -e print('going') while true do end").unwrap();
        assert_eq!(running(&dbg).map(|r| r.1), Some(false));
        assert!(poll(&dbg).is_none());
        assert_eq!(output(&dbg), "going\n");
        assert!(dbg.command("lua -e 1").is_err());
        assert_eq!(interrupt(&dbg), "going\nlua: interrupted");
        assert!(running(&dbg).is_none());

        dbg.command("lua -e local t = os.clock() while os.clock() - t < 0.1 do end return 'done'").unwrap();
        assert_eq!(drive_all(&dbg).unwrap(), "done");
        dbg.script().limit.set(Some(Duration::from_millis(400)));
        let out = dbg.command("lua -e while true do pcall(function() while true do end end) end");
        let out = if running(&dbg).is_some() { drive_all(&dbg) } else { out };
        assert!(out.unwrap_err().to_string().contains("time limit"));
        assert!(dbg.command("lua -e do coroutine.yield() end").unwrap_err().to_string().contains("outside a coroutine"));
    }

    #[test]
    fn state_lasts_until_reset() {
        let dbg = Debugger::new();
        assert_eq!(dbg.command("lua -e 6 * 7").unwrap(), "42");
        assert_eq!(dbg.command("lua -e kept = 5; saved = command").unwrap(), "");
        assert_eq!(dbg.command("lua -e kept, saved('note x') == 'x'").unwrap(), "5\ttrue");
        assert_eq!(dbg.command("lua -e log('hello', 3)").unwrap(), "");
        assert!(dbg.log().iter().any(|l| l == "hello\t3"));
        assert!(dbg.command("lua -e command('lua --reset')").unwrap_err().to_string().contains("already running"));
        assert!(!dbg.blocking());
        dbg.command("lua --reset").unwrap();
        assert_eq!(dbg.command("lua -e return kept").unwrap(), "nil");
        assert!(dbg.command("lua --help").unwrap().contains("dbg.breakpoint"));
        assert!(dbg.command("lua").is_err());
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod live {
    use super::*;
    use std::path::PathBuf;

    /// Single-threaded, with fixed labels around the call, so the tests do
    /// not depend on compiler output or on thread start-up timing.
    const FIXTURE: &str = r#"
#include <pthread.h>
#include <stdint.h>
#include <unistd.h>
volatile uint32_t box = 0x11223344;
volatile uint64_t marker = 0x1122334455667788ULL;
const char tag[] = "oliverdbg-unique-string";
__attribute__((noinline)) void hit(void) { box += 1; }
__attribute__((noinline)) void wide(void) { marker += 1; }
__attribute__((noinline)) void leaf(void) { marker += 2; }
static void *idle(void *p) { for (;;) pause(); return p; }
int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) { pthread_t t; pthread_create(&t, 0, idle, 0); usleep(200000); }
    (void)*(volatile const char *)tag;
    leaf();
    wide();
    for (;;) {
        __asm__ volatile(".globl call_site, after_call\ncall_site: call hit\nafter_call: nop" ::: "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "memory", "cc");
        usleep(1000);
    }
}
"#;

    struct Live(Debugger, PathBuf);

    impl Drop for Live {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = std::fs::remove_file(&self.1);
        }
    }

    fn launched() -> Live {
        let name = std::thread::current().name().unwrap_or("t").replace(':', "_");
        let bin = PathBuf::from(env!("OUT_DIR")).join(format!("lua-{name}"));
        let src = bin.with_extension("c");
        std::fs::write(&src, FIXTURE).unwrap();
        let status = std::process::Command::new("gcc").args(["-O0", "-pthread", "-o"]).arg(&bin).arg(&src).status().unwrap();
        let _ = std::fs::remove_file(&src);
        assert!(status.success());
        let dbg = Debugger::new();
        dbg.launch(&bin, &[]).unwrap();
        Live(dbg, bin)
    }

    fn exec(dbg: &Debugger, source: &str) -> String {
        dbg.script().exec(dbg, source, "=test", None, &[]).unwrap()
    }

    #[test]
    fn file_scripts_take_args_and_require_neighbours() {
        let live = launched();
        let dir = std::env::temp_dir().join(format!("oliverdbg-lua-mod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("helper.lua"), "return { tag = 'h' }").unwrap();
        let main = dir.join("main.lua");
        std::fs::write(&main, "local a = ...\nreturn require('helper').tag .. a .. arg[2] .. command('eval 2+2')").unwrap();
        let got = live.0.command(&format!("lua {} one two", main.display()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.unwrap(), "honetwo0x4");
    }

    #[test]
    fn registers_and_memory() {
        let live = launched();
        let dbg = &live.0;
        let out = exec(dbg, r#"
            dbg.set_reg("r12", 0x1234)
            assert(dbg.reg("r12") == 0x1234 and dbg.regs().r12 == 0x1234)
            dbg.set_reg("r13", -1)
            assert(dbg.hex(dbg.reg("r13")) == "0xffffffffffffffff")
            dbg.set_reg("zf", true)
            assert(dbg.reg("zf") == 1)
            assert(not pcall(dbg.reg, "main"))

            local box = dbg.symbol("box")
            assert(dbg.eval("box+4") == box + 4)
            assert(dbg.read_u32(box) == 0x11223344)
            assert(dbg.read_u64("marker") == 0x1122334455667788)
            assert(dbg.read_cstr("tag") == "oliverdbg-unique-string")
            assert(dbg.read("tag", 6) == "oliver")
            assert(dbg.read_bytes(box, 2)[1] == 0x44)
            dbg.write_u32(box, 0xcafef00d)
            dbg.write_i64("marker", -5)
            assert(dbg.read_i64("marker") == -5)
            dbg.write_f64("marker", 2.5)
            assert(dbg.read_f64("marker") == 2.5)
            dbg.write("marker", {1, 2})
            dbg.write(dbg.symbol("marker") + 2, "\3")
            assert(dbg.read_u16("marker") == 0x0201 and dbg.read_u8(dbg.eval("marker+2")) == 3)
            assert(not pcall(dbg.read, 0, 8))
            assert(not pcall(dbg.read, box, -1))
            assert(#dbg.modules() > 0 and #dbg.threads() == 1)
            assert(dbg.disasm("hit", 2)[1].addr == dbg.symbol("hit"))
            return dbg.pid()
        "#);
        assert_eq!(out, dbg.pid().unwrap().to_string());
        assert_eq!(dbg.read_mem(dbg.symbol("box").unwrap(), 4).unwrap(), 0xcafef00du32.to_le_bytes());
    }

    #[test]
    fn callbacks_fire_inside_and_after_a_script() {
        let live = launched();
        let dbg = &live.0;
        let out = exec(dbg, r#"
            seen = 0
            local note = log
            dbg.breakpoint("hit", function(hit)
                seen = seen + 1
                assert(hit.hits == seen and hit.rip == hit.addr and hit.reason == "breakpoint")
                assert(not pcall(dbg.step))
                assert(not pcall(command, "g"))
                assert(not pcall(command, "kill"))
                command("r")
                note("hit " .. seen)
                print("printed " .. seen)
                dbg.write_u32("box", 100 * seen)
                return seen % 3 == 0
            end)
            assert(dbg.breakpoints()[1].callback)
            local stop = dbg.run()
            assert(stop.reason == "breakpoint" and stop.addr == dbg.symbol("hit"))
            assert(#dbg.callstack() > 0)
            return seen
        "#);
        assert_eq!(out, "3");
        assert!(dbg.log().iter().any(|l| l == "hit 2") && dbg.log().iter().any(|l| l == "printed 2"));

        // The window drives the process with begin and poll.
        dbg.begin(Resume::Continue).unwrap();
        let start = std::time::Instant::now();
        let stop = loop {
            if let Some(stop) = dbg.poll().unwrap() {
                break stop;
            }
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert_eq!(stop.rip, dbg.symbol("hit").unwrap());
        dbg.wait().unwrap();
        assert_eq!(exec(dbg, "return seen, dbg.read_u32('box')"), "6\t600");

        // A step over the call to hit still ends after that call.
        exec(dbg, r#"
            dbg.run_to("hit")
            assert(seen == 7)
            dbg.run_to("call_site")
            local stop = dbg.step_over()
            assert(seen == 8 and stop.rip == dbg.symbol("after_call") and stop.reason == "step")
        "#);
    }

    fn drive_until_done(dbg: &Debugger) -> Result<String> {
        let start = Instant::now();
        loop {
            if let Some(done) = poll(dbg) {
                return done;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
        }
    }

    #[test]
    fn driven_scripts_wait_for_the_process() {
        let live = launched();
        let dbg = &live.0;
        set_cooperative(dbg);
        for line in ["lua -e command('g')", "lua -e dbg.run()"] {
dbg.command(line).unwrap();
            assert_eq!(running(dbg).map(|r| r.1), Some(true));
            assert!(dbg.is_running());
            assert!(poll(dbg).is_none());
            assert_eq!(interrupt(dbg), "lua: interrupted");
            assert!(!dbg.is_running());
        }
        let start = |src: &str| {
            let out = exec(dbg, src);
            if running(dbg).is_some() { drive_until_done(dbg).unwrap() } else { out }
        };
        let out = start(r#"
            n = 0
            dbg.breakpoint("hit", function(hit) n = n + 1; return n == 3 end)
            local ok, text = pcall(command, "g")
            assert(ok and text:find("breakpoint"), text)
            dbg.remove_breakpoint("hit")
            for _ = 1, 20 do assert(dbg.step().reason == "step") end
            command("ai 5")
            local co = coroutine.wrap(function() return pcall(command, "g") end)
            assert(not co())
            return n
        "#);
        assert_eq!(out, "3");
        assert!(!dbg.is_running());

        // A runaway callback stops the process.
        start("dbg.breakpoint('hit', function() while true do end end)");
        dbg.script().limit.set(Some(Duration::from_millis(200)));
        dbg.begin(Resume::Continue).unwrap();
        let stop = dbg.wait().unwrap();
        assert_eq!(stop.rip, dbg.symbol("hit").unwrap());
        assert!(dbg.log().iter().any(|l| l.contains("time limit") && l.contains("callback")));
    }

    #[test]
    fn interrupting_leaves_other_threads_runnable() {
        let live = launched();
        let dbg = &live.0;
        // Retry setup if the backend touches a new thread before its first stop.
        for attempt in 0..5 {
            dbg.kill().unwrap();
            dbg.launch(&live.1, &["thread".into()]).unwrap();
            dbg.begin(Resume::RunTo(dbg.symbol("hit").unwrap())).unwrap();
            match dbg.wait() {
                Ok(_) => break,
                Err(e) if attempt < 4 && e.to_string().contains("ESRCH") => {}
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(dbg.threads().len(), 2);
        set_cooperative(dbg);
        for _ in 0..3 {
            dbg.command("lua -e command('g')").unwrap();
            std::thread::sleep(Duration::from_millis(30));
            assert!(poll(dbg).is_none());
            interrupt(dbg);
            assert!(!dbg.is_running());
        }
        let out = exec(dbg, "return dbg.run_to('hit').reason");
        let out = if running(dbg).is_some() { drive_until_done(dbg).unwrap() } else { out };
        assert_eq!(out, "step");
    }

    #[test]
    fn callbacks_cannot_control_execution() {
        let live = launched();
        let dbg = &live.0;
        let pid = dbg.pid();
        let out = exec(dbg, r#"
            local tid = dbg.pid()
            local banned = {
                "'restart'", '"restart"', "re'st'art", "  RESTART", "'resta'",
                "launch /bin/true", "open /bin/true", "attach 1", "detach", "kill", "'kill'", "quit", "q", "exit",
                "run", "g", "'g'", "go", "cont", "pause", "break",
                "step", "si", "t", "sti", "ai 2", "animate 2", "ao 2",
                "srcstep", "ss", "srcnext", "sn", "stepover", "so", "p", "sto", "stepout", "rtr",
                "runto main", "rt main", "trace 2", "trace over 2", "unhit",
                "only " .. tid, "'only' " .. tid, "onl " .. tid, "thread " .. tid, "child 1",
                "threadstart main", "mapalloc 1000", "mapprot box r",
                "modbreak", "forkfollow", "entrypause on", "children on", "threadbreak on",
                "signal 10 pass", "speed 2", "plugin load x.so",
            }
            local allowed = { "r", "'regs'", "eval 1", "threads", "bl", "threadbreak", "speed", "children" }
            local wrong = {}
            dbg.breakpoint("hit", function()
                for _, line in ipairs(banned) do
                    local ok, e = pcall(command, line)
                    if ok or not tostring(e):find("not allowed in a breakpoint callback") then
                        wrong[#wrong + 1] = line .. ": " .. tostring(e)
                    end
                end
                for _, line in ipairs(allowed) do
                    local ok, e = pcall(command, line)
                    if not ok then wrong[#wrong + 1] = line .. ": " .. tostring(e) end
                end
                checked = true
                return true
            end)
            dbg.run()
            assert(checked)
            command("'speed' 1")
            return table.concat(wrong, "\n")
        "#);
        assert_eq!(out, "");
        assert_eq!(dbg.pid(), pid);
        assert!(!dbg.is_running());
    }

    #[test]
    fn callback_lifetime_and_errors() {
        let live = launched();
        let dbg = &live.0;
        exec(dbg, r#"
            count = 0
            dbg.breakpoint("wide", function() count = count + 100 end, { once = true })
            dbg.breakpoint("hit", function() count = count + 1; return true end)
            dbg.run()
            assert(count == 101 and #dbg.breakpoints() == 1)
            command("restart")
            dbg.run()
            assert(count == 102)
            command("bc *")
            command("bp hit")
            dbg.run()
            assert(count == 102)
            dbg.breakpoint("hit", function() error("bad callback") end)
            assert(dbg.run().reason == "breakpoint")
            dbg.remove_breakpoint("hit")
            dbg.breakpoint("box", function(hit) wrote = hit.kind; return true end, { kind = "w", len = 4 })
            dbg.run()
            assert(wrote == "hw write", wrote)
            dbg.breakpoint("main")
        "#);
        assert!(dbg.log().iter().any(|l| l.contains("bad callback")));
        let leaf = dbg.symbol("leaf").unwrap();
        dbg.set_soft_bp(leaf).unwrap();
        exec(dbg, "dbg.breakpoint('leaf', function() end)");
        dbg.command("lua --reset").unwrap();
        let left: Vec<u64> = dbg.breakpoints().iter().map(|bp| bp.addr).collect();
        assert_eq!(left, vec![leaf]);
    }
}
