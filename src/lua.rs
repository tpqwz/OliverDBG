//! Lua 5.4 scripting through `mlua`.
//!
//! Each debugger owns one interpreter, made on first use. Globals and
//! breakpoint callbacks live until `lua --reset`.

use crate::debugger::{Debugger, Resume, StopInfo, StopReason};
use crate::error::{err, Result, MAX_CSTR, MAX_READ};
use mlua::chunk::ChunkMode;
use mlua::{FromLuaMulti, Function, HookTriggers, IntoLuaMulti, Lua, MultiValue, RegistryKey, Scope, Table, Value, VmState};
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

type LResult<T> = mlua::Result<T>;

const HOST_KEY: &str = "oliverdbg.host";
const TICK: u32 = 10_000;
const SCRIPT_BUDGET: u64 = 1_000_000_000;
const CALLBACK_BUDGET: u64 = 100_000_000;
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
            let at = traceback.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("stack traceback") && !l.starts_with("[C]"));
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
    vm.exec(SCRIPT_BUDGET, |scope, api| {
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
    if host.active.get() {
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

struct Vm {
    lua: Lua,
    /// Hook ticks left in the current entry.
    ticks: Rc<Cell<u64>>,
    output: Rc<RefCell<String>>,
}

impl Vm {
    fn new() -> LResult<Self> {
        let lua = Lua::new();
        lua.set_memory_limit(MEMORY_LIMIT)?;
        let ticks = Rc::new(Cell::new(0u64));
        let left = ticks.clone();
        lua.set_global_hook(HookTriggers::new().every_nth_instruction(TICK), move |_, _| {
            let n = left.get();
            if n == 0 {
                return Err(fail("instruction limit reached"));
            }
            left.set(n - 1);
            Ok(VmState::Continue)
        })?;
        let vm = Vm { lua, ticks, output: Rc::default() };
        let globals = vm.lua.globals();
        let os: Table = globals.get("os")?;
        os.set("exit", vm.lua.create_function(|_, _: MultiValue| -> LResult<()> { Err(fail("os.exit is disabled")) })?)?;
        let output = vm.output.clone();
        globals.set("print", vm.lua.create_function(move |_, args: MultiValue| {
            let line = join(&args)?;
            let mut out = output.borrow_mut();
            if out.len() + line.len() < MAX_OUTPUT {
                out.push_str(&line);
                out.push('\n');
            }
            Ok(())
        })?)?;
        globals.set("command", vm.forward("command")?)?;
        Ok(vm)
    }

    /// A lasting function that calls whatever the current entry bound.
    fn forward(&self, name: &'static str) -> LResult<Function> {
        self.lua.create_function(move |lua, args: MultiValue| {
            let f = match lua.named_registry_value::<Option<Table>>(HOST_KEY)? {
                Some(api) => api.raw_get::<Option<Function>>(name)?,
                None => None,
            };
            f.ok_or_else(|| fail(format!("{name} is not available here")))?.call::<MultiValue>(args)
        })
    }

    fn invoke<'env, R>(
        &self,
        budget: u64,
        binder: impl for<'s> FnOnce(&'s Scope<'s, 'env>, &Table) -> LResult<()>,
        body: impl FnOnce(&Lua) -> LResult<R>,
    ) -> LResult<R> {
        let outer: Option<Table> = self.lua.named_registry_value(HOST_KEY)?;
        let outer_ticks = self.ticks.replace(budget / u64::from(TICK));
        let result = self.lua.scope(|scope| {
            let api = self.lua.create_table()?;
            binder(scope, &api)?;
            self.lua.set_named_registry_value(HOST_KEY, api)?;
            body(&self.lua)
        });
        self.ticks.set(outer_ticks);
        self.lua.set_named_registry_value(HOST_KEY, outer)?;
        result
    }

    /// Run a chunk. The reply is what it printed, then what it returned.
    fn exec<'env>(
        &self,
        budget: u64,
        binder: impl for<'s> FnOnce(&'s Scope<'s, 'env>, &Table) -> LResult<()>,
        body: impl FnOnce(&Lua) -> LResult<MultiValue>,
    ) -> LResult<String> {
        self.output.borrow_mut().clear();
        let result = self.invoke(budget, binder, |lua| {
            let values = body(lua)?;
            if values.is_empty() { Ok(None) } else { join(&values).map(Some) }
        });
        let mut out = std::mem::take(&mut *self.output.borrow_mut());
        match result? {
            Some(values) => out.push_str(&values),
            None => {
                if out.ends_with('\n') {
                    out.pop();
                }
            }
        }
        Ok(out)
    }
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
    vm: RefCell<Option<Rc<Vm>>>,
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

    fn exec(&self, dbg: &Debugger, source: &str, name: &str, path: Option<&Path>, args: &[String]) -> Result<String> {
        let _active = Flag::set(&self.active);
        let _blocking = Blocking(dbg, dbg.blocking());
        dbg.set_blocking(true);
        let vm = self.vm().map_err(lua_err)?;
        vm.exec(SCRIPT_BUDGET, |scope, api| self.bind_api(dbg, scope, api), |lua| {
            let chunk = match path {
                Some(path) => {
                    let chunk = load(lua, source, name)?;
                    add_search_path(lua, path)?;
                    let arg = lua.create_sequence_from(args.iter().map(String::as_str))?;
                    arg.raw_set(0, path.to_string_lossy().into_owned())?;
                    lua.globals().set("arg", arg)?;
                    chunk
                }
                None => match load(lua, &format!("return {source}"), name) {
                    Ok(chunk) => chunk,
                    Err(_) => load(lua, source, name)?,
                },
            };
            chunk.call::<MultiValue>(mlua::Variadic::from_iter(args.iter().cloned()))
        })
        .map_err(lua_err)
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
                let result = vm.invoke(CALLBACK_BUDGET, |scope, api| self.bind_api(dbg, scope, api), |lua| {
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

    fn bind_api<'s>(&'s self, dbg: &'s Debugger, scope: &'s Scope<'s, '_>, api: &Table) -> LResult<()> {
        macro_rules! def {
            ($name:expr, |$lua:pat_param $(, $arg:ident : $ty:ty)*| $body:expr) => {
                bind(scope, api, $name, move |$lua, ($($arg,)*): ($($ty,)*)| $body)?;
            };
        }
        let resume = move |lua: &Lua, how: Resume| -> LResult<Table> {
            dbg.begin(how).map_err(fail)?;
            stop_table(lua, &dbg.wait().map_err(fail)?)
        };

        def!("command", |_, line: String| {
            if self.in_callback.get() {
                let word = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                let banned = ["launch", "open", "attach", "detach", "kill", "restart", "threadstart", "mapalloc", "mapprot"];
                let full = crate::command::complete(&word);
                if banned.contains(&word.as_str()) || banned.contains(&full.as_str()) {
                    return Err(fail(format!("{word} is not allowed in a breakpoint callback")));
                }
            }
            dbg.command(&line).map_err(fail)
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
        let e = vm.exec(1_000_000, |_, _| Ok(()), |lua| load(lua, "while true do end", "=lua")?.call(())).unwrap_err();
        assert!(lua_err(e).to_string().contains("instruction limit"));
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
#include <stdint.h>
#include <unistd.h>
volatile uint32_t box = 0x11223344;
volatile uint64_t marker = 0x1122334455667788ULL;
const char tag[] = "oliverdbg-unique-string";
__attribute__((noinline)) void hit(void) { box += 1; }
__attribute__((noinline)) void wide(void) { marker += 1; }
__attribute__((noinline)) void leaf(void) { marker += 2; }
int main(void) {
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
        let status = std::process::Command::new("gcc").args(["-O0", "-o"]).arg(&bin).arg(&src).status().unwrap();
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
