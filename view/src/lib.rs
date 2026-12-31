//! Panels for the OliverDBG window. The host loads this as a shared library and
//! reloads it when the source changes. The debug session stays in the host.
//! Keep `GbdView` / `GbdViewApi` in sync with `include/gbd_view.h`.

use serde::Deserialize;
use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};

// `horizontal` calls back into an `extern "C" fn`, which cannot capture the
// row it should draw. The row waits here for that re-entry. One thread draws.
thread_local! {
    static LINE: RefCell<Line> = const { RefCell::new(Line::Empty) };
    static DISASM: RefCell<Option<DisasmPaint>> = const { RefCell::new(None) };
    static HEX: RefCell<Option<HexPaint>> = const { RefCell::new(None) };
    static FLAGS: RefCell<String> = const { RefCell::new(String::new()) };
}

#[derive(Clone)]
struct DisasmPaint {
    addr_text: String,
    body_text: String,
    addr_rgb: u32,
    body_rgb: u32,
    selected: bool,
    addr: u64,
}

#[derive(Clone)]
struct HexPaint {
    at: u64,
    addr: String,
    bytes: String,
    ascii: String,
}

enum Line {
    Empty,
    Bp {
        addr: u64,
        enabled: bool,
        kind: String,
        condition: String,
        log: String,
        hits: u32,
        source: String,
    },
    Thr {
        tid: i32,
        running: bool,
        current: bool,
        held: bool,
        priority: i64,
        nice: i64,
        name: String,
        fs_base: u64,
    },
    Watch {
        expr: String,
        value: String,
    },
    Patch {
        index: usize,
        addr: u64,
        original: String,
        current: String,
    },
    Hit {
        addr: u64,
        value: String,
        width: u64,
    },
}

const ABI: u64 = 1;
const AMBER: u32 = 0x00D6_A854;
const RED: u32 = 0x00DC_6056;
const GREEN: u32 = 0x0096_D68C;
const BLUE: u32 = 0x008C_B4D6;
const HIT: u32 = 0x006E_A8D6;
const DIM: u32 = 0x00BE_BEB4;

fn dimmer(rgb: u32) -> u32 {
    let scale = |channel: u32| (channel & 0xff) * 3 / 4;
    let r = scale(rgb >> 16);
    let g = scale(rgb >> 8);
    let b = scale(rgb);
    (r << 16) | (g << 8) | b
}

#[repr(C)]
struct ViewApi {
    abi: u64,
    user: *mut std::ffi::c_void,
    label: extern "C" fn(*mut std::ffi::c_void, *const c_char, u32),
    button: extern "C" fn(*mut std::ffi::c_void, *const c_char) -> i32,
    selectable: extern "C" fn(*mut std::ffi::c_void, *const c_char, i32, u32) -> i32,
    text_edit: extern "C" fn(*mut std::ffi::c_void, *const c_char, *const c_char, f32) -> i32,
    #[allow(dead_code)]
    separator: extern "C" fn(*mut std::ffi::c_void),
    horizontal: extern "C" fn(*mut std::ffi::c_void, Option<extern "C" fn(*const ViewApi)>),
    scroll: extern "C" fn(
        *mut std::ffi::c_void,
        *const c_char,
        i32,
        f32,
        Option<extern "C" fn(*const ViewApi)>,
    ),
    query: extern "C" fn(*mut std::ffi::c_void, *const c_char) -> *mut c_char,
    command: extern "C" fn(*mut std::ffi::c_void, *const c_char) -> *mut c_char,
    free_str: extern "C" fn(*mut c_char),
    text_get: extern "C" fn(*mut std::ffi::c_void, *const c_char, *mut c_char, usize) -> i32,
    text_set: extern "C" fn(*mut std::ffi::c_void, *const c_char, *const c_char),
    get_num: extern "C" fn(*mut std::ffi::c_void, *const c_char) -> u64,
    set_num: extern "C" fn(*mut std::ffi::c_void, *const c_char, u64),
    key_pressed: extern "C" fn(*mut std::ffi::c_void, *const c_char) -> i32,
}

// SAFETY: the only shared ViewApi is the test stub. Its user pointer is null
// and its functions do not read that pointer. A live api is used on one thread.
unsafe impl Sync for ViewApi {}

#[repr(C)]
struct GbdView {
    abi: u64,
    toolbar: extern "C" fn(*const ViewApi),
    tab: extern "C" fn(*const ViewApi, *const c_char),
    keys: extern "C" fn(*const ViewApi),
    bottom: extern "C" fn(*const ViewApi),
}

static VIEW: GbdView = GbdView {
    abi: ABI,
    toolbar,
    tab,
    keys,
    bottom,
};

// SAFETY: this is the exported vtable. It only contains function pointers.
// The Rust type stays private; the host loads the symbol as a C pointer.
#[allow(private_interfaces)]
#[unsafe(no_mangle)]
pub extern "C" fn oliver_view() -> *const GbdView {
    &VIEW
}

fn cstring(text: &str) -> CString {
    match CString::new(text.replace('\0', "")) {
        Ok(c) => c,
        // Empty bytes contain no nul, so this only fails if CString rejects empty, which it does not.
        Err(_) => CString::new(Vec::new()).unwrap(),
    }
}

fn separator(api: *const ViewApi) {
    if api.is_null() {
        return;
    }
    unsafe { ((*api).separator)((*api).user) }
}

fn label(api: *const ViewApi, text: &str, rgb: u32) {
    if api.is_null() || text.is_empty() {
        return;
    }
    let c = cstring(text);
    unsafe { ((*api).label)((*api).user, c.as_ptr(), rgb) }
}

fn button(api: *const ViewApi, text: &str) -> bool {
    if api.is_null() {
        return false;
    }
    let c = cstring(text);
    unsafe { ((*api).button)((*api).user, c.as_ptr()) == 1 }
}

fn btn(api: *const ViewApi, title: &str, salt: &str) -> bool {
    button(api, &format!("{title}##{salt}"))
}

fn selectable(api: *const ViewApi, text: &str, on: bool, rgb: u32) -> i32 {
    if api.is_null() {
        return 0;
    }
    let c = cstring(text);
    unsafe { ((*api).selectable)((*api).user, c.as_ptr(), i32::from(on), rgb) }
}

fn text_edit(api: *const ViewApi, id: &str, hint: &str, width: f32) -> i32 {
    if api.is_null() {
        return 0;
    }
    let i = cstring(id);
    let h = cstring(hint);
    unsafe { ((*api).text_edit)((*api).user, i.as_ptr(), h.as_ptr(), width) }
}

fn horizontal(api: *const ViewApi, body: extern "C" fn(*const ViewApi)) {
    if !api.is_null() {
        unsafe { ((*api).horizontal)((*api).user, Some(body)) }
    }
}

fn scroll(
    api: *const ViewApi,
    id: &str,
    stick: bool,
    max_h: f32,
    body: extern "C" fn(*const ViewApi),
) {
    if api.is_null() {
        return;
    }
    let i = cstring(id);
    unsafe { ((*api).scroll)((*api).user, i.as_ptr(), i32::from(stick), max_h, Some(body)) }
}

fn take_str(api: *const ViewApi, ptr: *mut c_char) -> String {
    if api.is_null() || ptr.is_null() {
        return String::new();
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ((*api).free_str)(ptr) }
    text
}

fn query_text(api: *const ViewApi, what: &str) -> String {
    if api.is_null() {
        return String::new();
    }
    let w = cstring(what);
    take_str(api, unsafe { ((*api).query)((*api).user, w.as_ptr()) })
}

fn query_value(api: *const ViewApi, what: &str) -> serde_json::Value {
    let text = query_text(api, what);
    serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
}

fn command(api: *const ViewApi, line: &str) -> String {
    if api.is_null() || line.trim().is_empty() {
        return String::new();
    }
    let c = cstring(line);
    take_str(api, unsafe { ((*api).command)((*api).user, c.as_ptr()) })
}

fn text_of(api: *const ViewApi, id: &str) -> String {
    if api.is_null() {
        return String::new();
    }
    let mut buf = [0u8; 4096];
    let i = cstring(id);
    let n = unsafe {
        ((*api).text_get)(
            (*api).user,
            i.as_ptr(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
        )
    };
    if n <= 0 {
        return String::new();
    }
    let n = (n as usize).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn text_set(api: *const ViewApi, id: &str, value: &str) {
    if api.is_null() {
        return;
    }
    let i = cstring(id);
    let v = cstring(value);
    unsafe { ((*api).text_set)((*api).user, i.as_ptr(), v.as_ptr()) }
}

fn get_num(api: *const ViewApi, key: &str) -> u64 {
    if api.is_null() {
        return 0;
    }
    let k = cstring(key);
    unsafe { ((*api).get_num)((*api).user, k.as_ptr()) }
}

fn set_num(api: *const ViewApi, key: &str, value: u64) {
    if api.is_null() {
        return;
    }
    let k = cstring(key);
    unsafe { ((*api).set_num)((*api).user, k.as_ptr(), value) }
}

fn key_pressed(api: *const ViewApi, name: &str) -> bool {
    if api.is_null() {
        return false;
    }
    let n = cstring(name);
    unsafe { ((*api).key_pressed)((*api).user, n.as_ptr()) == 1 }
}

fn show_err(api: *const ViewApi, value: &serde_json::Value) -> bool {
    if let Some(err) = value.get("error").and_then(|e| e.as_str()) {
        label(api, err, RED);
        true
    } else {
        false
    }
}

fn list<T: for<'de> Deserialize<'de>>(api: *const ViewApi, what: &str) -> Result<Vec<T>, ()> {
    let value = query_value(api, what);
    if value.is_null() {
        label(api, "no reply", RED);
        return Err(());
    }
    if show_err(api, &value) {
        return Err(());
    }
    match serde_json::from_value(value) {
        Ok(rows) => Ok(rows),
        Err(e) => {
            label(api, &e.to_string(), RED);
            Err(())
        }
    }
}

fn quote_arg(text: &str) -> String {
    if text.contains([' ', '\t', '"']) {
        format!("\"{}\"", text.replace('"', ""))
    } else {
        text.to_string()
    }
}

fn launch_command(path: &str, args: &str, cwd: &str) -> String {
    let cwd = cwd.trim();
    let cwd = if cwd.is_empty() { "inherit" } else { cwd };
    let mut line = format!("launch --cwd {} {}", quote_arg(cwd), quote_arg(path));
    let args = args.trim();
    if !args.is_empty() {
        line.push(' ');
        line.push_str(args);
    }
    line
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn loaded_modules(api: *const ViewApi) -> Vec<Mod> {
    serde_json::from_value(query_value(api, "modules")).unwrap_or_default()
}

fn loc_in(mods: &[Mod], addr: u64) -> String {
    if let Some(m) = mods
        .iter()
        .find(|m| m.contains(addr) && !m.name.starts_with('['))
    {
        format!("{}+{:#x}", m.name, addr - m.base)
    } else {
        format!("{addr:x}")
    }
}

fn loc_text(api: *const ViewApi, addr: u64) -> String {
    loc_in(&loaded_modules(api), addr)
}

fn parse_loc(mods: &[Mod], text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(addr) = parse_hex(text) {
        return Some(addr);
    }
    let (name, off) = text.split_once('+')?;
    let off = off.trim().trim_start_matches("0x").trim_start_matches("0X");
    let off = u64::from_str_radix(off, 16).ok()?;
    let m = mods.iter().find(|m| m.name == name)?;
    Some(m.base.wrapping_add(off))
}

fn parse_addr(api: *const ViewApi, text: &str) -> Option<u64> {
    parse_loc(&loaded_modules(api), text).or_else(|| {
        let reply = command(api, &format!("eval {}", text.trim()));
        reply.split_whitespace().last().and_then(parse_hex)
    })
}

fn selected(api: *const ViewApi) -> Option<u64> {
    if get_num(api, "has_sel") == 1 {
        Some(get_num(api, "sel"))
    } else {
        None
    }
}

fn select(api: *const ViewApi, addr: u64) {
    set_num(api, "sel", addr);
    set_num(api, "has_sel", 1);
}

fn follow_addr(api: *const ViewApi, addr: u64) {
    select(api, addr);
    let text = loc_text(api, addr);
    text_set(api, "disasm", &text);
    text_set(api, "hex_at", &text);
    set_num(api, "disasm_n", 0);
}

fn disasm_count(api: *const ViewApi) -> usize {
    let n = get_num(api, "disasm_n");
    if n == 0 {
        96
    } else {
        n.clamp(48, 512) as usize
    }
}

fn listing(api: *const ViewApi) -> Option<(u64, Vec<Insn>)> {
    let at = text_of(api, "disasm");
    let addr = parse_addr(api, &at)?;
    let rows = list::<Insn>(api, &format!("disasm {addr:x} {}", disasm_count(api))).ok()?;
    Some((addr, rows))
}

fn move_sel(api: *const ViewApi, delta: i32) {
    let Some((mut origin, mut rows)) = listing(api) else {
        return;
    };
    if rows.is_empty() {
        return;
    }
    let current = selected(api).unwrap_or(rows[0].addr);
    if rows.iter().all(|row| row.addr != current) {
        select(api, rows[0].addr);
        return;
    }
    let step = delta.signum();
    if step == 0 {
        return;
    }
    let mut left = delta.abs();
    let mut addr = current;
    while left > 0 {
        let Some(i) = rows.iter().position(|row| row.addr == addr) else {
            break;
        };
        if step > 0 {
            if i + 1 < rows.len() {
                addr = rows[i + 1].addr;
                left -= 1;
                continue;
            }
            let n = disasm_count(api).saturating_add(16).min(512);
            if n == disasm_count(api) {
                break;
            }
            set_num(api, "disasm_n", n as u64);
            let Some((_, more)) = listing(api) else {
                break;
            };
            rows = more;
            continue;
        }
        if i > 0 {
            addr = rows[i - 1].addr;
            left -= 1;
            continue;
        }
        let prev = query_value(api, &format!("insnprev {origin:x}"));
        let Some(prev_addr) = prev.get("addr").and_then(|v| v.as_u64()) else {
            break;
        };
        origin = prev_addr;
        text_set(api, "disasm_nav", &loc_text(api, origin));
        let n = disasm_count(api).saturating_add(1).min(512);
        set_num(api, "disasm_n", n as u64);
        let Some((_, more)) = listing(api) else {
            break;
        };
        rows = more;
        addr = origin;
        left -= 1;
    }
    select(api, addr);
}

fn jump_proc(api: *const ViewApi, cmd: &str) {
    let origin = selected(api).or_else(|| listing(api).map(|(addr, _)| addr));
    let line = match origin {
        Some(addr) => format!("{cmd} {addr:x}"),
        None => cmd.to_string(),
    };
    let reply = command(api, &line);
    if let Some(addr) = reply.split_whitespace().next().and_then(parse_hex) {
        follow_addr(api, addr);
    }
}

fn follow_selected(api: *const ViewApi) {
    let Some((_, rows)) = listing(api) else {
        return;
    };
    let Some(addr) = selected(api).or_else(|| rows.first().map(|row| row.addr)) else {
        return;
    };
    let reply = query_value(api, &format!("follow {addr:x}"));
    if let Some(target) = reply.get("target").and_then(|v| v.as_u64()) {
        follow_addr(api, target);
        return;
    }
    if let Some(row) = rows.iter().find(|row| row.addr == addr) {
        if let Some(target) = row.branch.or(row.mem) {
            follow_addr(api, target);
        }
    }
}

fn toggle_bp(api: *const ViewApi, addr: u64) {
    let exists = list::<Bp>(api, "bps")
        .unwrap_or_default()
        .iter()
        .any(|bp| bp.addr == addr);
    if exists {
        command(api, &format!("bc {addr:x}"));
    } else {
        command(api, &format!("bp {addr:x}"));
    }
}

#[derive(Deserialize)]
struct Insn {
    addr: u64,
    bytes: String,
    text: String,
    comment: String,
    #[serde(default)]
    source: String,
    label: String,
    is_bp: bool,
    is_ip: bool,
    #[serde(default)]
    hits: u32,
    #[serde(default)]
    proven: bool,
    #[serde(default)]
    bookmark: bool,
    #[serde(default)]
    class: String,
    #[serde(default)]
    gutter: String,
    #[serde(default)]
    branch: Option<u64>,
    #[serde(default)]
    mem: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    next: u64,
}

#[derive(Deserialize)]
struct Reg {
    name: String,
    text: String,
    value: u64,
    changed: bool,
}

#[derive(Deserialize)]
struct Bp {
    addr: u64,
    kind: String,
    enabled: bool,
    condition: String,
    #[serde(default)]
    log: String,
    #[serde(default)]
    hits: u32,
    #[serde(default)]
    source: String,
}

#[derive(Deserialize)]
struct Word {
    addr: u64,
    value: u64,
    symbol: String,
}

#[derive(Deserialize)]
struct Mod {
    base: u64,
    #[serde(default)]
    end: u64,
    name: String,
}

impl Mod {
    fn contains(&self, addr: u64) -> bool {
        self.end != 0 && addr >= self.base && addr < self.end
    }
}

#[derive(Deserialize)]
struct Name {
    addr: u64,
    module: String,
    name: String,
}

#[derive(Deserialize)]
struct Comment {
    addr: u64,
    name: String,
    text: String,
}

#[derive(Deserialize)]
struct Switch {
    addr: u64,
    name: String,
    cases: usize,
}

#[derive(Deserialize)]
struct Cascade {
    addr: u64,
    name: String,
    cases: usize,
}

#[derive(Deserialize)]
struct LoopItem {
    addr: u64,
    name: String,
    end: u64,
    depth: u32,
    #[serde(default)]
    var: String,
}

#[derive(Deserialize)]
struct Map {
    start: u64,
    end: u64,
    perms: String,
    path: String,
}

#[derive(Deserialize)]
struct Thr {
    tid: i32,
    running: bool,
    current: bool,
    #[serde(default)]
    held: bool,
    #[serde(default)]
    priority: i64,
    #[serde(default)]
    nice: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    fs_base: u64,
}

#[derive(Deserialize)]
struct Hit {
    addr: u64,
    value: String,
}

#[derive(Deserialize)]
struct Watch {
    expr: String,
    value: String,
}

#[derive(Deserialize)]
struct Patch {
    addr: u64,
    original: String,
    current: String,
}

#[derive(Deserialize)]
struct Frame {
    addr: u64,
    via: String,
    symbol: String,
}

#[derive(Deserialize)]
struct Cap {
    name: String,
    state: String,
}

#[derive(Deserialize)]
struct Mem {
    base: u64,
    bytes: Vec<u8>,
}

extern "C" fn toolbar(api: *const ViewApi) {
    horizontal(api, run_row);
    status_line(api);
    horizontal(api, launch_row);
}

extern "C" fn run_row(api: *const ViewApi) {
    if button(api, "F7 in") {
        command(api, "step");
    }
    if button(api, "F8 over") {
        command(api, "stepover");
    }
    if button(api, "out") {
        command(api, "rtr");
    }
    if button(api, "user") {
        command(api, "rtu");
    }
    if button(api, "ss line") {
        command(api, "srcstep");
    }
    if button(api, "sn over") {
        command(api, "srcnext");
    }
    if button(api, "ai") {
        command(api, "ai 40");
    }
    if button(api, "ao") {
        command(api, "ao 40");
    }
    if button(api, "F9 run") {
        command(api, "g");
    }
    if button(api, "F12 pause") {
        command(api, "pause");
    }
    if button(api, "Restart") {
        command(api, "restart");
    }
    let status = query_value(api, "status");
    if let Some(view) = status.get("view").and_then(|v| v.as_str()) {
        if !view.is_empty() {
            label(api, view, DIM);
        }
    }
}

extern "C" fn status_line(api: *const ViewApi) {
    let status = query_value(api, "status");
    if let Some(text) = status.get("text").and_then(|v| v.as_str()) {
        if !text.is_empty() {
            label(api, text, 0);
        }
    }
    if get_num(api, "cmd_focus") != 0 {
        label(api, "F7, F8, F9, and F12 wait while the command line is focused", DIM);
    }
}

extern "C" fn launch_row(api: *const ViewApi) {
    if button(api, "Open") {
        command(api, "dialog open");
    }
    text_edit(api, "path", "program", 220.0);
    text_edit(api, "args", "arguments", 160.0);
    text_edit(api, "cwd", "working directory", 160.0);
    if button(api, "Launch") {
        let path = text_of(api, "path");
        let args = text_of(api, "args");
        let cwd = text_of(api, "cwd");
        command(api, &launch_command(&path, &args, &cwd));
    }
    if button(api, "Processes") {
        command(api, "dialog procs");
    }
    text_edit(api, "pid", "pid", 72.0);
    if button(api, "Attach") {
        command(api, &format!("attach {}", text_of(api, "pid").trim()));
    }
    if button(api, "Detach") {
        command(api, "detach");
    }
    if button(api, "Kill") {
        command(api, "kill");
    }
}

extern "C" fn tab(api: *const ViewApi, name: *const c_char) {
    if api.is_null() || name.is_null() {
        return;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    match name.as_ref() {
        "disasm" => {
            horizontal(api, disasm_bar);
            scroll(api, "disasm-lines", false, 0.0, disasm_lines);
        }
        "registers" => {
            horizontal(api, regs_bar);
            let flags = eflags_text(api);
            if !flags.is_empty() {
                FLAGS.with(|c| *c.borrow_mut() = flags);
                horizontal(api, flag_bits);
            }
            scroll(api, "regs", false, 0.0, regs_lines);
        }
        "hex" => {
            horizontal(api, hex_bar);
            horizontal(api, hex_int_bar);
            scroll(api, "hex", false, 0.0, hex_lines);
        }
        "stack" => scroll(api, "stack", false, 0.0, stack_body),
        "log" => scroll(api, "log", true, 0.0, log_body),
        "breakpoints" => {
            horizontal(api, bp_bar);
            scroll(api, "bps", false, 0.0, bp_body);
        }
        "modules" => scroll(api, "mods", false, 0.0, mods_body),
        "names" => {
            horizontal(api, names_bar);
            scroll(api, "names", false, 0.0, names_body);
        }
        "comments" => scroll(api, "comments", false, 0.0, comments_body),
        "switches" => scroll(api, "switches", false, 0.0, switches_body),
        "cascades" => scroll(api, "cascades", false, 0.0, cascades_body),
        "loops" => scroll(api, "loops", false, 0.0, loops_body),
        "references" => scroll(api, "references", false, 0.0, refs_body),
        "maps" => scroll(api, "maps", false, 0.0, maps_body),
        "threads" => scroll(api, "threads", false, 0.0, threads_body),
        "scanner" => {
            horizontal(api, scan_bar);
            scroll(api, "scan", false, 0.0, scan_lines);
        }
        "watches" => {
            horizontal(api, watch_bar);
            scroll(api, "watches", false, 0.0, watch_lines);
        }
        "patches" => scroll(api, "patches", false, 0.0, patch_body),
        "trace" => scroll(api, "trace", true, 0.0, trace_body),
        "profile" => scroll(api, "profile", false, 0.0, profile_body),
        "graph" => scroll(api, "graph", false, 0.0, graph_body),
        "source" => scroll(api, "source", false, 0.0, source_body),
        "decompile" => scroll(api, "dec", false, 0.0, dec_body),
        "call stack" => scroll(api, "k", false, 0.0, k_body),
        "capabilities" => scroll(api, "caps", false, 0.0, caps_body),
        other => label(api, other, DIM),
    }
}

extern "C" fn disasm_lines(api: *const ViewApi) {
    let at = text_of(api, "disasm");
    let Some(addr) = parse_addr(api, &at) else {
        label(api, "address is hex or module+offset", DIM);
        return;
    };
    let rows = match list::<Insn>(api, &format!("disasm {addr:x} {}", disasm_count(api))) {
        Ok(rows) => rows,
        Err(()) => return,
    };
    if rows.is_empty() {
        label(api, "no instructions", DIM);
        return;
    }
    let explain = match selected(api) {
        Some(addr) => format!("explain {addr:x}"),
        None => "explain".into(),
    };
    if let Some(text) = query_value(api, &explain).get("text").and_then(|v| v.as_str()) {
        for line in text.lines() {
            if !line.is_empty() {
                label(api, line, BLUE);
            }
        }
    }
    let sel = selected(api);
    let modules = loaded_modules(api);
    let mut shown_source = String::new();
    for row in rows {
        if !row.source.is_empty() && row.source != shown_source {
            label(api, &row.source, BLUE);
            shown_source = row.source.clone();
        }
        // A label that is only the module file name is repeated on every line
        // that has no nearby symbol. Real names still show.
        let module_name = modules.iter().any(|m| m.name == row.label);
        if !row.label.is_empty() && !module_name {
            label(api, &format!("{}:", row.label), BLUE);
        }
        let mark = if row.hits > 0 {
            format!("{:>4} ", row.hits)
        } else {
            "     ".into()
        };
        let star = if row.bookmark { "*" } else { " " };
        let rgb = if row.is_ip {
            GREEN
        } else if row.class == "breakpoint" || row.is_bp {
            RED
        } else if row.class == "patched" {
            0x00C0_60C0
        } else if row.class == "call" {
            0x0060_C0FF
        } else if row.class == "jump" {
            0x00FF_C040
        } else if row.class == "const" {
            0x00E0_E080
        } else if mentions_reg(&row.text, &text_of(api, "reg_name")) {
            BLUE
        } else if row.proven {
            HIT
        } else {
            AMBER
        };
        let gutter = match row.gutter.as_str() {
            "back" => "<",
            "forward" => ">",
            "loop" => "L",
            depth if depth.len() == 1 && depth.as_bytes()[0].is_ascii_digit() => depth,
            _ => " ",
        };
        let selected = sel == Some(row.addr);
        DISASM.with(|c| {
            *c.borrow_mut() = Some(DisasmPaint {
                addr_text: format!(
                    "{gutter}{mark}{star}{:<16}  ##dmenu-{:x}-a",
                    loc_in(&modules, row.addr),
                    row.addr
                ),
                body_text: format!("{:<22} {}##dmenu-{:x}-b", row.bytes, row.text, row.addr),
                addr_rgb: dimmer(rgb),
                body_rgb: rgb,
                selected,
                addr: row.addr,
            });
        });
        horizontal(api, disasm_row);
        if !row.comment.is_empty() {
            label(api, &row.comment, DIM);
        }
    }
}

fn mentions_reg(text: &str, reg: &str) -> bool {
    let reg = reg.trim();
    if reg.len() < 2 {
        return false;
    }
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case(reg))
}

extern "C" fn disasm_row(api: *const ViewApi) {
    let Some(paint) = DISASM.with(|c| c.borrow().clone()) else {
        return;
    };
    let hit = selectable(api, &paint.addr_text, paint.selected, paint.addr_rgb)
        | selectable(api, &paint.body_text, paint.selected, paint.body_rgb);
    if hit & 2 != 0 {
        toggle_bp(api, paint.addr);
    } else if hit & 1 != 0 {
        select(api, paint.addr);
    }
}

extern "C" fn hex_row(api: *const ViewApi) {
    let Some(paint) = HEX.with(|c| c.borrow().clone()) else {
        return;
    };
    selectable(
        api,
        &format!("{}##hmenu-{:x}", paint.addr, paint.at),
        false,
        dimmer(AMBER),
    );
    label(api, &paint.bytes, AMBER);
    label(api, &paint.ascii, DIM);
}

extern "C" fn disasm_bar(api: *const ViewApi) {
    label(api, "at", 0);
    text_edit(api, "disasm", "hex", 150.0);
    if button(api, "back") {
        command(api, "back");
    }
    if button(api, "fwd") {
        command(api, "fwd");
    }
    if button(api, "cip") {
        let status = query_value(api, "status");
        let rip = status.get("rip").and_then(|v| v.as_u64()).unwrap_or(0);
        if rip != 0 {
            text_set(api, "disasm", &loc_text(api, rip));
        }
    }
    text_edit(api, "goto", "symbol or expr", 140.0);
    if button(api, "go") {
        let expr = text_of(api, "goto");
        let reply = command(api, &format!("eval {}", expr.trim()));
        if let Some(hex) = reply.split_whitespace().last() {
            if let Some(addr) = parse_hex(hex) {
                follow_addr(api, addr);
            }
        }
    }
    let follow = get_num(api, "follow") != 0;
    if button(api, if follow { "follow" } else { "stay" }) {
        set_num(api, "follow", u64::from(!follow));
    }
    label(api, "Enter follows. arrows move. F2 or double-click toggles a breakpoint", DIM);
}

fn eflags_text(api: *const ViewApi) -> String {
    let value = query_value(api, "regs");
    if value.is_null() || value.get("error").is_some() {
        return String::new();
    }
    let Ok(rows) = serde_json::from_value::<Vec<Reg>>(value) else {
        return String::new();
    };
    rows.into_iter()
        .find(|row| row.name == "eflags")
        .map(|row| row.text)
        .unwrap_or_default()
}

extern "C" fn regs_lines(api: *const ViewApi) {
    let Ok(rows) = list::<Reg>(api, "regs") else {
        return;
    };
    let show_xmm = get_num(api, "show_xmm") != 0;
    for row in rows {
        if row.name.starts_with("xmm") && !show_xmm {
            continue;
        }
        let body = if row.name == "eflags" || row.text.is_empty() {
            format!("{:x}", row.value)
        } else if row.name.starts_with("xmm") {
            row.text.clone()
        } else {
            format!("{:x}  {}", row.value, row.text)
        };
        let line = format!("{:<8} {body}##rmenu-{}", row.name, row.name);
        let rgb = if row.changed { RED } else { 0 };
        let hit = selectable(api, &line, false, rgb);
        if hit & 1 != 0 {
            text_set(api, "reg_name", &row.name);
            text_set(api, "reg_value", &format!("{:x}", row.value));
        }
    }
}

extern "C" fn flag_bits(api: *const ViewApi) {
    let open = get_num(api, "show_xmm") != 0;
    if button(api, if open { "xmm on" } else { "xmm" }) {
        set_num(api, "show_xmm", u64::from(!open));
    }
    let text = FLAGS.with(|c| c.borrow().clone());
    for bit in text.split_whitespace() {
        let key = bit.to_ascii_lowercase();
        let on = bit.chars().next().is_some_and(|c| c.is_ascii_uppercase());
        let label = format!("{bit}##flag-{key}");
        if selectable(api, &label, false, if on { GREEN } else { DIM }) & 1 != 0 {
            command(api, &format!("flag {key}"));
        }
    }
}

extern "C" fn regs_bar(api: *const ViewApi) {
    text_edit(api, "reg_name", "rax", 72.0);
    text_edit(api, "reg_value", "hex", 150.0);
    if button(api, "set") {
        let name = text_of(api, "reg_name");
        let value = text_of(api, "reg_value");
        command(api, &format!("set {} {}", name.trim(), value.trim()));
    }
}

extern "C" fn hex_lines(api: *const ViewApi) {
    let at = text_of(api, "hex_at");
    let Some(addr) = parse_addr(api, &at) else {
        label(api, "address is hex or module+offset", DIM);
        return;
    };
    let mode = text_of(api, "hex_mode");
    if mode == "dis" {
        let text = command(api, &format!("dump dis {addr:x}"));
        let text = text.trim();
        if text.is_empty() {
            label(api, "no instructions", DIM);
            return;
        }
        for line in text.lines().take(32) {
            label(api, line, AMBER);
        }
        return;
    }
    let value = query_value(api, &format!("mem {addr:x} 256"));
    if show_err(api, &value) {
        return;
    }
    let mem: Mem = match serde_json::from_value(value) {
        Ok(mem) => mem,
        Err(e) => {
            label(api, &e.to_string(), RED);
            return;
        }
    };
    if mem.bytes.is_empty() {
        label(api, "unreadable", DIM);
        return;
    }
    let mods = loaded_modules(api);
    for (i, chunk) in mem.bytes.chunks(16).enumerate() {
        let hex: String = match mode.as_str() {
            "addr" => chunk.chunks(8).map(|word| {
                let mut buf = [0u8; 8];
                buf[..word.len()].copy_from_slice(word);
                format!("{:016x} ", u64::from_le_bytes(buf))
            }).collect(),
            "f32" => chunk.chunks(4).map(|word| {
                let mut buf = [0u8; 4];
                buf[..word.len()].copy_from_slice(word);
                format!("{} ", f32::from_bits(u32::from_le_bytes(buf)))
            }).collect(),
            "f64" => chunk.chunks(8).map(|word| {
                let mut buf = [0u8; 8];
                buf[..word.len()].copy_from_slice(word);
                format!("{} ", f64::from_bits(u64::from_le_bytes(buf)))
            }).collect(),
            "f80" | "ld" | "tbyte" => {
                let mut out = String::new();
                for word in chunk.chunks(10) {
                    if word.len() < 10 {
                        for b in word {
                            out.push_str(&format!("{b:02x} "));
                        }
                        break;
                    }
                    let mut buf = [0u8; 10];
                    buf.copy_from_slice(word);
                    out.push_str(&format_f80(buf));
                    out.push(' ');
                }
                out
            }
            "utf16" => {
                let units: Vec<u16> = chunk.chunks(2).map(|c| if c.len() == 2 { u16::from_le_bytes([c[0], c[1]]) } else { 0 }).collect();
                String::from_utf16_lossy(&units)
            }
            other => format_hex_ints(other, chunk).unwrap_or_else(|| chunk.iter().map(|b| format!("{b:02x} ")).collect()),
        };
        let ascii: String = if mode == "ascii" {
            chunk.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect()
        } else {
            chunk.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect()
        };
        let addr = mem.base + i as u64 * 16;
        HEX.with(|c| {
            *c.borrow_mut() = Some(HexPaint {
                at: addr,
                addr: format!("{:<16}  ", loc_in(&mods, addr)),
                bytes: format!("{hex:<48} "),
                ascii,
            });
        });
        horizontal(api, hex_row);
    }
}

fn format_f80(bytes: [u8; 10]) -> String {
    format!("{}", f80_to_f64(bytes))
}

fn f80_to_f64(bytes: [u8; 10]) -> f64 {
    let sig = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let se = u16::from_le_bytes([bytes[8], bytes[9]]);
    let sign = se & 0x8000 != 0;
    let exp = (se & 0x7fff) as i32;
    let signed = |bits: u64| f64::from_bits(bits | if sign { 1 << 63 } else { 0 });

    if exp == 0x7fff {
        if sig == 0x8000_0000_0000_0000 {
            return signed(0x7ff0_0000_0000_0000);
        }
        return f64::NAN;
    }
    if sig == 0 {
        return signed(0);
    }

    let mut mant = sig;
    let mut unbiased = if exp == 0 { -16382 } else { exp - 16383 };
    while mant & 0x8000_0000_0000_0000 == 0 {
        mant <<= 1;
        unbiased -= 1;
        if unbiased < -16446 {
            return signed(0);
        }
    }

    let frac = mant & 0x7fff_ffff_ffff_ffff;
    let mut fexp = unbiased + 1023;
    if fexp >= 0x7ff {
        return signed(0x7ff0_0000_0000_0000);
    }
    if fexp <= 0 {
        let shift = (12 - fexp) as u32;
        if shift >= 64 {
            return signed(0);
        }
        let extra = if shift == 0 { 0 } else { mant & ((1u64 << shift) - 1) };
        let kept = mant >> shift;
        let halfway = if shift == 0 { 0 } else { 1u64 << (shift - 1) };
        let mut rounded = kept;
        if extra > halfway || (extra == halfway && kept & 1 == 1) {
            rounded += 1;
        }
        if rounded >= 1 << 52 {
            return signed(1 << 52);
        }
        return signed(rounded);
    }

    let discarded = frac & 0x7ff;
    let mut frac52 = frac >> 11;
    if discarded > 0x400 || (discarded == 0x400 && frac52 & 1 == 1) {
        frac52 += 1;
        if frac52 == 1 << 52 {
            frac52 = 0;
            fexp += 1;
            if fexp >= 0x7ff {
                return signed(0x7ff0_0000_0000_0000);
            }
        }
    }
    signed(((fexp as u64) << 52) | frac52)
}

fn format_hex_ints(mode: &str, chunk: &[u8]) -> Option<String> {
    let view = mode.chars().next()?;
    if view != 'u' && view != 'i' && view != 'x' {
        return None;
    }
    let width = match &mode[1..] {
        "8" => 1usize,
        "16" => 2,
        "32" => 4,
        "64" => 8,
        _ => return None,
    };
    let mut out = String::new();
    for word in chunk.chunks(width) {
        if word.len() < width {
            for b in word {
                out.push_str(&format!("{b:02x} "));
            }
            break;
        }
        let mut buf = [0u8; 8];
        buf[..width].copy_from_slice(word);
        let value = u64::from_le_bytes(buf);
        let text = match view {
            'i' => match width {
                1 => format!("{}", value as i8),
                2 => format!("{}", value as i16),
                4 => format!("{}", value as i32),
                _ => format!("{}", value as i64),
            },
            'x' => format!("{:0width$x}", value, width = width * 2),
            _ => format!("{value}"),
        };
        out.push_str(&text);
        out.push(' ');
    }
    Some(out)
}

extern "C" fn hex_bar(api: *const ViewApi) {
    label(api, "at", 0);
    text_edit(api, "hex_at", "hex", 150.0);
    for mode in ["hex", "addr", "ascii", "utf16", "f32", "f64", "f80", "dis"] {
        if button(api, mode) {
            text_set(api, "hex_mode", mode);
        }
    }
    label(api, "write", 0);
    text_edit(api, "hex_write", "90 90", 180.0);
    if button(api, "patch") {
        let addr = text_of(api, "hex_at");
        let bytes = text_of(api, "hex_write");
        command(api, &format!("eb {} {}", addr.trim(), bytes.trim()));
    }
}

extern "C" fn hex_int_bar(api: *const ViewApi) {
    label(api, "int", 0);
    for mode in [
        "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "x8", "x16", "x32", "x64",
    ] {
        if button(api, mode) {
            text_set(api, "hex_mode", mode);
        }
    }
}

extern "C" fn stack_body(api: *const ViewApi) {
    let decoded = query_value(api, "stackdecode");
    if let Some(text) = decoded.get("text").and_then(|value| value.as_str()) {
        if !text.is_empty() {
            label(api, text, AMBER);
        }
    }
    let Ok(rows) = list::<Word>(api, "stack") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no stack", DIM);
        return;
    }
    let mods = loaded_modules(api);
    for row in rows {
        let line = format!(
            "{:<16}  {:<16}  {}",
            loc_in(&mods, row.addr),
            loc_in(&mods, row.value),
            row.symbol
        );
        if selectable(api, &line, false, 0) & 1 != 0 {
            let dest = if row.value != 0 { row.value } else { row.addr };
            follow_addr(api, dest);
        }
    }
}

extern "C" fn log_body(api: *const ViewApi) {
    let Ok(lines) = list::<String>(api, "log") else {
        return;
    };
    for line in lines {
        label(api, &line, 0);
    }
}

extern "C" fn bp_bar(api: *const ViewApi) {
    if button(api, "enable all") {
        command(api, "be *");
    }
    if button(api, "disable all") {
        command(api, "bd *");
    }
    if button(api, "remove all") {
        command(api, "bc *");
    }
}

extern "C" fn bp_body(api: *const ViewApi) {
    let Ok(rows) = list::<Bp>(api, "bps") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no breakpoints. F2 or double-click a line.", DIM);
        return;
    }
    for bp in rows {
        LINE.with(|c| {
            *c.borrow_mut() = Line::Bp {
                addr: bp.addr,
                enabled: bp.enabled,
                kind: bp.kind,
                condition: bp.condition,
                log: bp.log,
                hits: bp.hits,
                source: bp.source,
            }
        });
        horizontal(api, bp_line);
    }
}

extern "C" fn bp_line(api: *const ViewApi) {
    let Line::Bp {
        addr,
        enabled,
        kind,
        condition,
        log,
        hits,
        source,
    } = LINE.with(|c| take_line(&c))
    else {
        return;
    };
    let mark = if enabled { "on " } else { "off" };
    let source = if source.is_empty() {
        String::new()
    } else {
        format!("  {source}")
    };
    let log = if log.is_empty() {
        String::new()
    } else {
        format!("  {log}")
    };
    let line = format!(
        "{mark} {}  hits {hits}  {kind}  {condition}{log}{source}##bmenu-{addr:x}",
        loc_text(api, addr)
    );
    if selectable(
        api,
        &line,
        selected(api) == Some(addr),
        if enabled { RED } else { DIM },
    ) & 1
        != 0
    {
        follow_addr(api, addr);
    }
    let word = if enabled { "disable" } else { "enable" };
    if btn(api, word, &format!("bp-{addr:x}")) {
        let cmd = if enabled { "bd" } else { "be" };
        command(api, &format!("{cmd} {addr:x}"));
    }
    if btn(api, "remove", &format!("rm-{addr:x}")) {
        command(api, &format!("bc {addr:x}"));
    }
}

fn take_line(cell: &RefCell<Line>) -> Line {
    std::mem::replace(&mut *cell.borrow_mut(), Line::Empty)
}

extern "C" fn names_bar(api: *const ViewApi) {
    text_edit(api, "names_filter", "name", 180.0);
}

extern "C" fn refs_body(api: *const ViewApi) {
    let value = query_value(api, "results");
    if show_err(api, &value) {
        return;
    }
    let kind = value.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let rows = value
        .get("rows")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let history = value
        .get("history")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if rows.is_empty() && history.is_empty() {
        label(api, "no search or reference list", DIM);
        return;
    }
    if !history.is_empty() {
        label(api, "kept searches", BLUE);
        for item in &history {
            let n = item.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if n == 0 || name.is_empty() {
                continue;
            }
            let shown = format!("{n}  {name}##hist-{n}");
            if selectable(api, &shown, false, 0) & 1 != 0 {
                command(api, &format!("searchhist {n}"));
            }
        }
        if !rows.is_empty() {
            separator(api);
        }
    }
    if rows.is_empty() {
        if history.is_empty() {
            label(api, "no search or reference list", DIM);
        }
        return;
    }
    if !kind.is_empty() {
        label(api, kind, BLUE);
    }
    for (i, row) in rows.iter().enumerate() {
        let addr = row.get("addr").and_then(|v| v.as_u64()).unwrap_or(0);
        let text = row.get("text").and_then(|v| v.as_str()).unwrap_or("");
        if text.is_empty() {
            continue;
        }
        let shown = format!("{text}##ref-{i}-{addr:x}");
        if selectable(api, &shown, selected(api) == Some(addr), 0) & 1 != 0 {
            follow_addr(api, addr);
        }
    }
}

extern "C" fn comments_body(api: *const ViewApi) {
    let Ok(rows) = list::<Comment>(api, "comments") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no comments", DIM);
        return;
    }
    for row in rows {
        let line = if row.name.is_empty() {
            format!("{:#x}  {}", row.addr, row.text)
        } else {
            format!("{:#x}  {}  {}", row.addr, row.name, row.text)
        };
        let shown = format!("{line}##cmt-{:x}", row.addr);
        if selectable(api, &shown, selected(api) == Some(row.addr), 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn switches_body(api: *const ViewApi) {
    let Ok(rows) = list::<Switch>(api, "switches") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no switches", DIM);
        return;
    }
    for row in rows {
        let line = if row.name.is_empty() {
            format!("{:#x}  {} cases", row.addr, row.cases)
        } else {
            format!("{:#x}  {}  {} cases", row.addr, row.name, row.cases)
        };
        let shown = format!("{line}##sw-{:x}", row.addr);
        if selectable(api, &shown, selected(api) == Some(row.addr), 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn cascades_body(api: *const ViewApi) {
    let Ok(rows) = list::<Cascade>(api, "cascades") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no cascades", DIM);
        return;
    }
    for row in rows {
        let line = if row.name.is_empty() {
            format!("{:#x}  {} cases", row.addr, row.cases)
        } else {
            format!("{:#x}  {}  {} cases", row.addr, row.name, row.cases)
        };
        let shown = format!("{line}##cas-{:x}", row.addr);
        if selectable(api, &shown, selected(api) == Some(row.addr), 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn loops_body(api: *const ViewApi) {
    let Ok(rows) = list::<LoopItem>(api, "loops") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no loops", DIM);
        return;
    }
    for row in rows {
        let mut line = if row.name.is_empty() {
            format!("{:#x}  {:#x}  depth {}", row.addr, row.end, row.depth)
        } else {
            format!("{:#x}  {}  {:#x}  depth {}", row.addr, row.name, row.end, row.depth)
        };
        if !row.var.is_empty() {
            line.push_str("  ");
            line.push_str(&row.var);
        }
        let shown = format!("{line}##loop-{:x}", row.addr);
        if selectable(api, &shown, selected(api) == Some(row.addr), 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn names_body(api: *const ViewApi) {
    let Ok(rows) = list::<Name>(api, "names") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no names", DIM);
        return;
    }
    for row in rows {
        let line = format!("{:016x}  {}  {}", row.addr, row.module, row.name);
        if selectable(api, &line, false, 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn mods_body(api: *const ViewApi) {
    let Ok(rows) = list::<Mod>(api, "modules") else {
        return;
    };
    for m in rows {
        let line = format!("{:016x}  {}", m.base, m.name);
        if selectable(api, &line, false, 0) & 1 != 0 {
            follow_addr(api, m.base);
        }
    }
}

extern "C" fn maps_body(api: *const ViewApi) {
    let Ok(rows) = list::<Map>(api, "maps") else {
        return;
    };
    for r in rows {
        let line = format!("{} {:016x}-{:016x} {} {}", map_kind(&r.path), r.start, r.end, r.perms, r.path);
        if selectable(api, &line, false, 0) & 1 != 0 {
            text_set(api, "hex_at", &loc_text(api, r.start));
        }
    }
}

extern "C" fn threads_body(api: *const ViewApi) {
    let Ok(rows) = list::<Thr>(api, "threads") else {
        return;
    };
    for t in rows {
        LINE.with(|c| {
            *c.borrow_mut() = Line::Thr {
                tid: t.tid,
                running: t.running,
                current: t.current,
                held: t.held,
                priority: t.priority,
                nice: t.nice,
                name: t.name,
                fs_base: t.fs_base,
            }
        });
        horizontal(api, thread_line);
    }
}

extern "C" fn thread_line(api: *const ViewApi) {
    let Line::Thr {
        tid,
        running,
        current,
        held,
        priority,
        nice,
        name,
        fs_base,
    } = LINE.with(|c| take_line(&c))
    else {
        return;
    };
    let mark = if current { "*" } else { " " };
    let state = if held {
        "held"
    } else if running {
        "running"
    } else {
        "suspended"
    };
    label(
        api,
        &format!("{mark}{tid} {state} priority {priority} nice {nice} {name} fs {fs_base:#x}"),
        0,
    );
    if btn(api, "select", &format!("tid-{tid}")) {
        command(api, &format!("thread {tid}"));
    }
    if held {
        if btn(api, "resume", &format!("resume-{tid}")) {
            command(api, &format!("resume {tid}"));
        }
    } else if btn(api, "suspend", &format!("suspend-{tid}")) {
        command(api, &format!("suspend {tid}"));
    }
}

extern "C" fn scan_lines(api: *const ViewApi) {
    let value = query_value(api, "hits");
    if show_err(api, &value) {
        return;
    }
    let width = value.get("width").and_then(|v| v.as_u64()).unwrap_or(4);
    let hits = value
        .get("hits")
        .cloned()
        .unwrap_or(serde_json::Value::Array(Vec::new()));
    let rows: Vec<Hit> = match serde_json::from_value(hits) {
        Ok(rows) => rows,
        Err(e) => {
            label(api, &e.to_string(), RED);
            return;
        }
    };
    for hit in rows {
        LINE.with(|c| {
            *c.borrow_mut() = Line::Hit {
                addr: hit.addr,
                value: hit.value,
                width,
            }
        });
        horizontal(api, hit_line);
    }
}

extern "C" fn hit_line(api: *const ViewApi) {
    let Line::Hit { addr, value, width } = LINE.with(|c| take_line(&c)) else {
        return;
    };
    let line = format!("{addr:#x}  {value}##hit-{addr:x}");
    if selectable(api, &line, false, AMBER) & 1 != 0 {
        follow_addr(api, addr);
    }
    if btn(api, "freeze", &format!("fr-{addr:x}")) {
        command(api, &format!("freeze {addr:x} {width}"));
    }
    if btn(api, "unfreeze", &format!("uf-{addr:x}")) {
        command(api, &format!("unfreeze {addr:x}"));
    }
    if btn(api, "dump", &format!("dmp-{addr:x}")) {
        text_set(api, "hex_at", &format!("{addr:x}"));
    }
}

extern "C" fn scan_bar(api: *const ViewApi) {
    text_edit(api, "scan_type", "u32", 52.0);
    text_edit(api, "scan_mode", "eq", 64.0);
    text_edit(api, "scan_value", "decimal or 0x", 130.0);
    text_edit(api, "scan_hi", "hi", 70.0);
    if button(api, "first") {
        command(
            api,
            &format!(
                "scan {} {} {} {}",
                text_of(api, "scan_type").trim(),
                text_of(api, "scan_mode").trim(),
                text_of(api, "scan_value").trim(),
                text_of(api, "scan_hi").trim()
            ),
        );
    }
    if button(api, "next") {
        command(
            api,
            &format!(
                "nextscan {} {} {}",
                text_of(api, "scan_mode").trim(),
                text_of(api, "scan_value").trim(),
                text_of(api, "scan_hi").trim()
            ),
        );
    }
}

extern "C" fn watch_lines(api: *const ViewApi) {
    let Ok(rows) = list::<Watch>(api, "watches") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no watches", DIM);
        return;
    }
    for w in rows {
        LINE.with(|c| {
            *c.borrow_mut() = Line::Watch {
                expr: w.expr,
                value: w.value,
            }
        });
        horizontal(api, watch_line);
    }
}

extern "C" fn watch_line(api: *const ViewApi) {
    let Line::Watch { expr, value } = LINE.with(|c| take_line(&c)) else {
        return;
    };
    label(api, &format!("{expr} = {value}"), 0);
    if btn(api, "remove", &format!("w-{expr}")) {
        command(api, &format!("unwatch {expr}"));
    }
}

extern "C" fn watch_bar(api: *const ViewApi) {
    text_edit(api, "watch", "expression", 220.0);
    if button(api, "add") {
        let expr = text_of(api, "watch");
        command(api, &format!("watch {}", expr.trim()));
    }
}

extern "C" fn patch_body(api: *const ViewApi) {
    if button(api, "restore all") {
        command(api, "restore");
    }
    let Ok(rows) = list::<Patch>(api, "patches") else {
        return;
    };
    for (i, p) in rows.into_iter().enumerate() {
        LINE.with(|c| {
            *c.borrow_mut() = Line::Patch {
                index: i,
                addr: p.addr,
                original: p.original,
                current: p.current,
            }
        });
        horizontal(api, patch_line);
    }
}

extern "C" fn patch_line(api: *const ViewApi) {
    let Line::Patch { index, addr, original, current } = LINE.with(|c| take_line(&c)) else {
        return;
    };
    label(api, &format!("{addr:#x}  {original} -> {current}"), AMBER);
    if btn(api, "restore", &format!("patch-{index}-{addr:x}")) {
        command(api, &format!("restore {addr:x}"));
    }
}

extern "C" fn profile_body(api: *const ViewApi) {
    let value = query_value(api, "profile");
    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
    if text.is_empty() {
        label(api, "no profile yet", DIM);
        return;
    }
    for line in text.lines() {
        if selectable(api, line, false, 0) & 1 != 0 {
            if let Some(addr) = line.split_whitespace().find_map(parse_hex) {
                follow_addr(api, addr);
            }
        }
    }
}

extern "C" fn trace_body(api: *const ViewApi) {
    let Ok(lines) = list::<String>(api, "trace") else {
        return;
    };
    let selected = query_value(api, "tracesel").as_u64();
    for line in lines {
        let index = line.split_whitespace().next().and_then(|tok| tok.parse::<u64>().ok());
        let on = selected.is_some() && index == selected;
        let shown = format!("{line}##trace-{}", index.unwrap_or(0));
        if selectable(api, &shown, on, if on { GREEN } else { DIM }) & 1 != 0 {
            if let Some(index) = index {
                command(api, &format!("traceview {index}"));
            }
        }
    }
}

fn pane_note(value: &serde_json::Value) -> &str {
    value
        .get("note")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("no source for this address")
}

extern "C" fn source_body(api: *const ViewApi) {
    let value = query_value(api, "source");
    let file = value.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let path = value.get("path").and_then(|v| v.as_str()).unwrap_or(file);
    if let Some(files) = value.get("files").and_then(|v| v.as_array()) {
        for entry in files {
            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let file_path = entry.get("path").and_then(|v| v.as_str()).unwrap_or(name);
            if name.is_empty() {
                continue;
            }
            let shown = format!("{name}##srcfile-{file_path}");
            let current = file_path == path || name == file;
            let hit = selectable(api, &shown, current, if current { BLUE } else { 0 });
            if hit & 1 != 0 || hit & 2 != 0 {
                command(api, &format!("source {file_path}"));
            }
        }
    }
    let Some(rows) = value.get("rows").and_then(|v| v.as_array()) else {
        label(api, pane_note(&value), DIM);
        return;
    };
    if file.is_empty() || rows.is_empty() {
        label(api, pane_note(&value), DIM);
        return;
    }
    label(api, file, BLUE);
    for row in rows {
        let line = row.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
        let text = row.get("text").and_then(|v| v.as_str()).unwrap_or("");
        let current = row.get("current").and_then(|v| v.as_bool()).unwrap_or(false);
        let shown = format!("{line:<4} {text}##smenu-{line}-{file}");
        let hit = selectable(api, &shown, current, if current { GREEN } else { 0 });
        if hit & 1 != 0 || hit & 2 != 0 {
            command(api, &format!("rt {file}:{line}"));
        }
    }
}

extern "C" fn graph_body(api: *const ViewApi) {
    let value = query_value(api, "graph");
    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
    if text.is_empty() {
        label(api, "no graph. command: graph <symbol>", DIM);
        return;
    }
    for line in text.lines() {
        let shown = line.trim_end();
        if shown.is_empty() {
            continue;
        }
        let (indent, rgb) = if let Some(rest) = shown.strip_prefix("block ") {
            let x = rest.split("pos ").nth(1).and_then(|p| p.split(',').next()).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
            (x / 8, BLUE)
        } else if shown.trim_start().starts_with("edge ") || shown.trim_start().starts_with("call ") {
            (2, GREEN)
        } else if shown.starts_with("procedure ") {
            (0, BLUE)
        } else {
            (1, 0)
        };
        let shown = format!("{}{shown}", " ".repeat(indent));
        if selectable(api, &shown, false, rgb) & 1 != 0 {
            if let Some(addr) = shown.split_whitespace().find_map(parse_hex) {
                follow_addr(api, addr);
            }
        }
    }
}

extern "C" fn dec_body(api: *const ViewApi) {
    let value = query_value(api, "decompile");
    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
    if text.is_empty() {
        label(api, "no decompilation. command: dec <symbol>", DIM);
        return;
    }
    for line in text.lines() {
        let shown = line.trim_end();
        if shown.is_empty() {
            continue;
        }
        let addr = shown.split_whitespace().next().and_then(parse_hex);
        if selectable(api, shown, false, 0) & 1 != 0 {
            if let Some(addr) = addr {
                follow_addr(api, addr);
            }
        }
    }
}

extern "C" fn k_body(api: *const ViewApi) {
    let Ok(rows) = list::<Frame>(api, "callstack") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no stack", DIM);
        return;
    }
    let mods = loaded_modules(api);
    for row in rows {
        let line = format!("{:<16}  {}  {}", loc_in(&mods, row.addr), row.via, row.symbol);
        if selectable(api, &line, false, 0) & 1 != 0 {
            follow_addr(api, row.addr);
        }
    }
}

extern "C" fn caps_body(api: *const ViewApi) {
    let Ok(rows) = list::<Cap>(api, "caps") else {
        return;
    };
    for row in rows {
        label(api, &format!("{}\t{}", row.state, row.name), 0);
    }
}

extern "C" fn keys(api: *const ViewApi) {
    if key_pressed(api, "F7") {
        command(api, "step");
    } else if key_pressed(api, "F8") {
        command(api, "stepover");
    } else if key_pressed(api, "F9") {
        command(api, "g");
    } else if key_pressed(api, "F12") {
        command(api, "pause");
    } else if key_pressed(api, "F2") {
        if let Some(addr) = selected(api) {
            toggle_bp(api, addr);
        }
    } else if key_pressed(api, "F4") {
        if let Some(addr) = selected(api) {
            command(api, &format!("runto {addr:x}"));
        }
    } else if key_pressed(api, "Ctrl+ArrowDown") {
        jump_proc(api, "nproc");
    } else if key_pressed(api, "Ctrl+ArrowUp") {
        jump_proc(api, "pproc");
    } else if key_pressed(api, "Alt+F8") {
        jump_proc(api, "nref");
    } else if key_pressed(api, "Alt+F7") {
        jump_proc(api, "pref");
    } else if key_pressed(api, "ArrowUp") {
        move_sel(api, -1);
    } else if key_pressed(api, "ArrowDown") {
        move_sel(api, 1);
    } else if key_pressed(api, "PageUp") {
        move_sel(api, -16);
    } else if key_pressed(api, "PageDown") {
        move_sel(api, 16);
    } else if key_pressed(api, "Enter") {
        follow_selected(api);
    }
}

extern "C" fn bottom(api: *const ViewApi) {
    let status = query_value(api, "status");
    let output = status.get("output").and_then(|v| v.as_str()).unwrap_or("");
    if !output.is_empty() {
        scroll(api, "output", true, 120.0, output_body);
    }
    match text_edit(api, "cmd", "command. expressions are hex. try help", -1.0) {
        1 => {
            let line = text_of(api, "cmd");
            text_set(api, "cmd", "");
            command(api, line.trim());
        }
        3 => complete_cmd(api),
        _ => {}
    }
}

fn complete_cmd(api: *const ViewApi) {
    let line = text_of(api, "cmd");
    let prefix = line.trim();
    if prefix.is_empty() || prefix.contains(char::is_whitespace) {
        return;
    }
    let reply = command(api, &format!("complete {prefix}"));
    let reply = reply.trim();
    if !reply.is_empty() && !reply.contains(' ') && !reply.starts_with("no command") {
        text_set(api, "cmd", reply);
    }
}

fn map_kind(path: &str) -> &'static str {
    if path == "[stack]" || path.starts_with("[stack:") {
        "stack"
    } else if path == "[heap]" {
        "heap"
    } else if path.is_empty() {
        "anonymous"
    } else if path.starts_with('[') {
        "other"
    } else {
        "image"
    }
}

extern "C" fn output_body(api: *const ViewApi) {
    let status = query_value(api, "status");
    let output = status.get("output").and_then(|v| v.as_str()).unwrap_or("");
    let listed = status.get("listed").and_then(|v| v.as_bool()).unwrap_or(false);
    if listed {
        let value = query_value(api, "results");
        let rows = value.get("rows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if !rows.is_empty() {
            // Keep the command text, including a count line, and make each hit a click.
            let mut next = 0usize;
            for (i, line) in output.lines().enumerate().take(40) {
                let row = rows.get(next);
                let text = row.and_then(|row| row.get("text")).and_then(|v| v.as_str()).unwrap_or("");
                if !text.is_empty() && text == line {
                    let addr = row.and_then(|row| row.get("addr")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let shown = format!("{text}##out-{i}-{addr:x}");
                    if selectable(api, &shown, selected(api) == Some(addr), DIM) & 1 != 0 {
                        follow_addr(api, addr);
                    }
                    next += 1;
                } else {
                    label(api, line, DIM);
                }
            }
            return;
        }
    }
    for line in output.lines().take(40) {
        label(api, line, DIM);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::ffi::c_void;

    struct FieldSim {
        tab: i32,
        cmd: String,
        ran: Vec<String>,
        set: String,
        labels: Vec<String>,
        hex_mode: String,
        dump_dis: String,
        mem: String,
        texts: std::collections::HashMap<String, String>,
        nums: std::collections::HashMap<String, u64>,
        key: String,
        disasm: String,
        follow: String,
        prev: String,
        queries: Vec<String>,
        click: bool,
        trace: String,
        tracesel: String,
        output: String,
        listed: bool,
        results: String,
        hits: String,
        source: String,
        comments: String,
        switches: String,
        cascades: String,
        loops: String,
    }

    thread_local! {
        static FIELD: RefCell<FieldSim> = RefCell::new(FieldSim {
            tab: 0,
            cmd: String::new(),
            ran: Vec::new(),
            set: String::new(),
            labels: Vec::new(),
            hex_mode: String::new(),
            dump_dis: String::new(),
            mem: String::new(),
            texts: std::collections::HashMap::new(),
            nums: std::collections::HashMap::new(),
            key: String::new(),
            disasm: String::new(),
            follow: String::new(),
            prev: String::new(),
            queries: Vec::new(),
            click: false,
            trace: String::new(),
            tracesel: String::new(),
            output: String::new(),
            listed: false,
            results: String::new(),
            hits: String::new(),
            source: String::new(),
            comments: String::new(),
            switches: String::new(),
            cascades: String::new(),
            loops: String::new(),
        });
    }

    static API: ViewApi = ViewApi {
        abi: ABI,
        user: std::ptr::null_mut(),
        label: stub_label,
        button: stub_button,
        selectable: stub_selectable,
        text_edit: stub_text,
        separator: stub_sep,
        horizontal: stub_horizontal,
        scroll: stub_scroll,
        query: stub_query,
        command: stub_command,
        free_str: stub_free,
        text_get: stub_text_get,
        text_set: stub_text_set,
        get_num: stub_get_num,
        set_num: stub_set_num,
        key_pressed: stub_key,
    };

    extern "C" fn stub_label(_: *mut c_void, text: *const c_char, _: u32) {
        let text = unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
        FIELD.with(|field| field.borrow_mut().labels.push(text));
    }
    extern "C" fn stub_button(_: *mut c_void, text: *const c_char) -> i32 {
        let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
        FIELD.with(|field| {
            i32::from(field.borrow().click && (text == "Launch" || text == "out" || text == "user"))
        })
    }
    extern "C" fn stub_selectable(_: *mut c_void, text: *const c_char, _: i32, _: u32) -> i32 {
        let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
        FIELD.with(|field| {
            let sim = field.borrow();
            i32::from(
                sim.click
                    && (text.contains("##trace-")
                        || text.contains("##ref-")
                        || text.contains("##out-")
                        || text.contains("##hit-")
                        || text.contains("##srcfile-")
                        || text.contains("##cmt-")
                        || text.contains("##sw-")
                        || text.contains("##cas-")
                        || text.contains("##loop-")
                        || text.contains("##hist-")),
            )
        })
    }
    extern "C" fn stub_text(_: *mut c_void, id: *const c_char, _: *const c_char, _: f32) -> i32 {
        let id = unsafe { CStr::from_ptr(id) }.to_string_lossy();
        if id == "cmd" {
            FIELD.with(|field| field.borrow().tab)
        } else {
            0
        }
    }
    extern "C" fn stub_sep(_: *mut c_void) {}
    extern "C" fn stub_horizontal(_: *mut c_void, body: Option<extern "C" fn(*const ViewApi)>) {
        if let Some(body) = body {
            body(&API);
        }
    }
    extern "C" fn stub_scroll(
        _: *mut c_void,
        _: *const c_char,
        _: i32,
        _: f32,
        body: Option<extern "C" fn(*const ViewApi)>,
    ) {
        if let Some(body) = body {
            body(&API);
        }
    }
    extern "C" fn stub_query(_: *mut c_void, what: *const c_char) -> *mut c_char {
        let what = unsafe { CStr::from_ptr(what) }.to_string_lossy().into_owned();
        FIELD.with(|field| field.borrow_mut().queries.push(what.clone()));
        let json = if what.starts_with("status") {
            FIELD.with(|field| {
                let sim = field.borrow();
                format!(
                    r#"{{"text":"idle","output":{},"view":"test","running":false,"rip":0,"listed":{}}}"#,
                    serde_json::to_string(&sim.output).unwrap(),
                    sim.listed
                )
            })
        } else if what.starts_with("mem") {
            let custom = FIELD.with(|field| field.borrow().mem.clone());
            if custom.is_empty() {
                r#"{"base":0,"bytes":[]}"#.into()
            } else {
                custom
            }
        } else if what.starts_with("hits") {
            let custom = FIELD.with(|field| field.borrow().hits.clone());
            if custom.is_empty() {
                r#"{"hits":[],"width":4}"#.into()
            } else {
                custom
            }
        } else if what == "results" {
            let custom = FIELD.with(|field| field.borrow().results.clone());
            if custom.is_empty() {
                r#"{"kind":"","text":"","rows":[]}"#.into()
            } else {
                custom
            }
        } else if what == "comments" {
            let custom = FIELD.with(|field| field.borrow().comments.clone());
            if custom.is_empty() {
                "[]".into()
            } else {
                custom
            }
        } else if what == "switches" {
            let custom = FIELD.with(|field| field.borrow().switches.clone());
            if custom.is_empty() {
                "[]".into()
            } else {
                custom
            }
        } else if what == "cascades" {
            let custom = FIELD.with(|field| field.borrow().cascades.clone());
            if custom.is_empty() {
                "[]".into()
            } else {
                custom
            }
        } else if what == "loops" {
            let custom = FIELD.with(|field| field.borrow().loops.clone());
            if custom.is_empty() {
                "[]".into()
            } else {
                custom
            }
        } else if what == "source" {
            let custom = FIELD.with(|field| field.borrow().source.clone());
            if custom.is_empty() {
                r#"{"file":"","rows":[],"files":[]}"#.into()
            } else {
                custom
            }
        } else if what.starts_with("disasm") {
            let custom = FIELD.with(|field| field.borrow().disasm.clone());
            if custom.is_empty() { "[]".into() } else { custom }
        } else if what.starts_with("follow") {
            let custom = FIELD.with(|field| field.borrow().follow.clone());
            if custom.is_empty() {
                r#"{"error":"no follow target"}"#.into()
            } else {
                custom
            }
        } else if what.starts_with("insnprev") {
            let custom = FIELD.with(|field| field.borrow().prev.clone());
            if custom.is_empty() {
                r#"{"error":"no previous instruction"}"#.into()
            } else {
                custom
            }
        } else if what == "trace" {
            let custom = FIELD.with(|field| field.borrow().trace.clone());
            if custom.is_empty() { "[]".into() } else { custom }
        } else if what == "tracesel" {
            let custom = FIELD.with(|field| field.borrow().tracesel.clone());
            if custom.is_empty() { "null".into() } else { custom }
        } else {
            "[]".into()
        };
        CString::new(json).unwrap().into_raw()
    }
    extern "C" fn stub_command(_: *mut c_void, line: *const c_char) -> *mut c_char {
        let line = unsafe { CStr::from_ptr(line) }.to_string_lossy().into_owned();
        let reply = if line == "complete profi" {
            "profile".to_string()
        } else if line.starts_with("dump dis") {
            FIELD.with(|field| field.borrow().dump_dis.clone())
        } else if line.starts_with("nproc") {
            "0x3000  hit".into()
        } else if line.starts_with("pproc") {
            "0x2000  main".into()
        } else if line.starts_with("nref") {
            "0x3100  box".into()
        } else if line.starts_with("pref") {
            "0x2100  box".into()
        } else {
            String::new()
        };
        FIELD.with(|field| field.borrow_mut().ran.push(line));
        CString::new(reply).unwrap().into_raw()
    }
    extern "C" fn stub_free(ptr: *mut c_char) {
        if !ptr.is_null() {
            drop(unsafe { CString::from_raw(ptr) });
        }
    }
    extern "C" fn stub_text_get(
        _: *mut c_void,
        id: *const c_char,
        buf: *mut c_char,
        cap: usize,
    ) -> i32 {
        let id = unsafe { CStr::from_ptr(id) }.to_string_lossy();
        let owned = if id == "cmd" {
            Some(FIELD.with(|field| field.borrow().cmd.clone()))
        } else if id == "hex_mode" {
            Some(FIELD.with(|field| field.borrow().hex_mode.clone()))
        } else {
            FIELD.with(|field| field.borrow().texts.get(id.as_ref()).cloned())
        };
        let value = match id.as_ref() {
            "disasm" | "hex_at" => "401000",
            "scan_type" => "u32",
            "scan_mode" => "eq",
            "cmd" => "",
            _ => "",
        };
        let bytes = owned.as_deref().unwrap_or(value).as_bytes();
        let n = bytes.len().min(cap.saturating_sub(1));
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
            *buf.add(n) = 0;
        }
        n as i32
    }
    extern "C" fn stub_text_set(_: *mut c_void, id: *const c_char, value: *const c_char) {
        let id = unsafe { CStr::from_ptr(id) }.to_string_lossy();
        let value = unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned();
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            if id == "cmd" {
                sim.set = value.clone();
            }
            sim.texts.insert(id.into_owned(), value);
        });
    }
    extern "C" fn stub_get_num(_: *mut c_void, key: *const c_char) -> u64 {
        let key = unsafe { CStr::from_ptr(key) }.to_string_lossy();
        FIELD.with(|field| {
            let sim = field.borrow();
            if let Some(value) = sim.nums.get(key.as_ref()) {
                *value
            } else if key == "follow" {
                1
            } else {
                0
            }
        })
    }
    extern "C" fn stub_set_num(_: *mut c_void, key: *const c_char, value: u64) {
        let key = unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned();
        FIELD.with(|field| {
            field.borrow_mut().nums.insert(key, value);
        });
    }
    extern "C" fn stub_key(_: *mut c_void, name: *const c_char) -> i32 {
        let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
        FIELD.with(|field| i32::from(field.borrow().key == name))
    }

    #[test]
    fn every_panel_draws_against_a_stub_host() {
        let view = unsafe { &*oliver_view() };
        assert_eq!(view.abi, ABI);
        (view.toolbar)(&API);
        (view.keys)(&API);
        (view.bottom)(&API);
        for name in [
            "disasm",
            "registers",
            "hex",
            "stack",
            "log",
            "breakpoints",
            "modules",
            "names",
            "comments",
            "switches",
            "cascades",
            "loops",
            "references",
            "maps",
            "threads",
            "scanner",
            "watches",
            "patches",
            "trace",
            "profile",
            "graph",
            "source",
            "call stack",
            "capabilities",
            "nope",
        ] {
            let c = CString::new(name).unwrap();
            (view.tab)(&API, c.as_ptr());
        }
    }

    #[test]
    fn launch_button_sends_arguments_and_working_directory() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.ran.clear();
            sim.texts.insert("path".into(), "/tmp/my app".into());
            sim.texts.insert("args".into(), "argone two".into());
            sim.texts.insert("cwd".into(), "/tmp/work dir".into());
        });
        let view = unsafe { &*oliver_view() };
        (view.toolbar)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(
                sim.ran.iter().any(|line| line == "launch --cwd \"/tmp/work dir\" \"/tmp/my app\" argone two"),
                "{:?}",
                sim.ran
            );
            sim.click = false;
            sim.texts.clear();
            sim.ran.clear();
        });
    }

    #[test]
    fn command_field_tab_inserts_profile_and_does_not_run_it() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.tab = 3;
            sim.cmd = "profi".into();
            sim.ran.clear();
            sim.set.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.bottom)(&API);
        FIELD.with(|field| {
            let sim = field.borrow();
            assert_eq!(sim.set, "profile");
            assert_eq!(sim.ran, vec!["complete profi".to_string()]);
        });
    }

    #[test]
    fn hex_dis_mode_shows_dump_dis_instructions() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode = "dis".into();
            sim.dump_dis = "401000  endbr64\n401004  push rbp".into();
            sim.labels.clear();
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("hex").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(sim.ran.iter().any(|line| line.starts_with("dump dis 401000")), "{:?}", sim.ran);
            assert!(sim.labels.iter().any(|line| line.contains("endbr64")), "{:?}", sim.labels);
            assert!(sim.labels.iter().any(|line| line.contains("push rbp")), "{:?}", sim.labels);
            assert!(sim.labels.iter().all(|line| !line.contains("90 90")), "{:?}", sim.labels);
        });
        FIELD.with(|field| field.borrow_mut().hex_mode.clear());
    }

    #[test]
    fn hex_u32_mode_shows_the_dword() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode = "u32".into();
            sim.mem = r#"{"base":4198400,"bytes":[68,51,34,17,0,0,0,0,0,0,0,0,0,0,0,0]}"#.into();
            sim.labels.clear();
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("hex").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(
                sim.labels.iter().any(|line| line.contains("287454020")),
                "{:?}",
                sim.labels
            );
            assert!(
                sim.labels.iter().all(|line| !line.contains("44 33 22 11")),
                "{:?}",
                sim.labels
            );
        });
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode.clear();
            sim.mem.clear();
        });
    }

    #[test]
    fn hex_f64_mode_shows_the_double() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode = "f64".into();
            sim.mem = r#"{"base":4198400,"bytes":[0,0,0,0,0,0,244,63,0,0,0,0,0,0,0,0]}"#.into();
            sim.labels.clear();
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("hex").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(
                sim.labels.iter().any(|line| line.split_whitespace().any(|word| word == "1.25")),
                "{:?}",
                sim.labels
            );
            assert!(
                sim.labels.iter().all(|line| !line.contains("00 00 00 00 00 00 f4 3f")),
                "{:?}",
                sim.labels
            );
        });
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode.clear();
            sim.mem.clear();
        });
    }

    #[test]
    fn hex_f80_mode_shows_the_long_double() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode = "f80".into();
            sim.mem = r#"{"base":4198400,"bytes":[0,0,0,0,0,0,0,128,255,63,0,0,0,0,0,0]}"#.into();
            sim.labels.clear();
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("hex").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(
                sim.labels.iter().any(|line| line.split_whitespace().any(|word| word == "1")),
                "{:?}",
                sim.labels
            );
            assert!(
                sim.labels.iter().all(|line| !line.contains("00 00 00 00 00 00 00 80")),
                "{:?}",
                sim.labels
            );
        });
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.hex_mode.clear();
            sim.mem.clear();
        });
    }

    fn sample_listing() -> String {
        r#"[
          {"addr":4096,"bytes":"E8","text":"call 2000h","comment":"","label":"","is_bp":false,"is_ip":true,"branch":8192,"mem":null,"next":4101},
          {"addr":4101,"bytes":"90","text":"nop","comment":"","label":"","is_bp":false,"is_ip":false,"branch":null,"mem":null,"next":4102},
          {"addr":4102,"bytes":"48 8D 05 00 00 00 00","text":"lea rax,[1007h]","comment":"","label":"","is_bp":false,"is_ip":false,"branch":null,"mem":4109,"next":4109}
        ]"#
        .into()
    }

    #[test]
    fn arrows_move_the_disassembly_selection() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.disasm = sample_listing();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 4096);
            sim.key = "ArrowDown".into();
            sim.texts.insert("disasm".into(), "1000".into());
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let sim = field.borrow();
            assert_eq!(sim.nums.get("sel").copied(), Some(4101));
            assert_eq!(sim.nums.get("has_sel").copied(), Some(1));
        });
        FIELD.with(|field| field.borrow_mut().key = "ArrowUp".into());
        (view.keys)(&API);
        FIELD.with(|field| {
            assert_eq!(field.borrow().nums.get("sel").copied(), Some(4096));
            field.borrow_mut().key.clear();
            field.borrow_mut().disasm.clear();
        });
    }

    #[test]
    fn enter_follows_the_selected_call() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.disasm = sample_listing();
            sim.follow = r#"{"target":8192}"#.into();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 4096);
            sim.key = "Enter".into();
            sim.texts.insert("disasm".into(), "1000".into());
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let sim = field.borrow();
            assert_eq!(sim.nums.get("sel").copied(), Some(8192));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("2000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("2000"));
        });
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.key.clear();
            sim.disasm.clear();
            sim.follow.clear();
        });
    }

    #[test]
    fn listing_asks_explain_for_the_selected_instruction() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.queries.clear();
            sim.texts.insert("disasm".into(), "1000".into());
            sim.disasm = sample_listing();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 4101);
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("disasm").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(
                sim.queries.iter().any(|q| q == "explain 1005"),
                "{:?}",
                sim.queries
            );
        });
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.disasm.clear();
            sim.queries.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn listing_asks_for_more_than_the_old_48_row_window() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.queries.clear();
            sim.texts.insert("disasm".into(), "1000".into());
            sim.disasm = sample_listing();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("disasm").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let sim = field.borrow();
            assert!(
                sim.queries.iter().any(|q| q.starts_with("disasm 1000 ") && !q.ends_with(" 48")),
                "{:?}",
                sim.queries
            );
            assert!(
                sim.queries.iter().any(|q| q == "disasm 1000 96"),
                "{:?}",
                sim.queries
            );
        });
        FIELD.with(|field| {
            field.borrow_mut().disasm.clear();
            field.borrow_mut().queries.clear();
        });
    }

    #[test]
    fn user_button_runs_until_user_code() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.toolbar)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "rtu"), "{:?}", sim.ran);
            sim.click = false;
            sim.ran.clear();
        });
    }

    #[test]
    fn out_button_runs_until_return() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.ran.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.toolbar)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "rtr"), "{:?}", sim.ran);
            sim.click = false;
            sim.ran.clear();
        });
    }

    #[test]
    fn ctrl_down_goes_to_the_next_procedure() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.ran.clear();
            sim.key = "Ctrl+ArrowDown".into();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 0x2368);
            sim.texts.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "nproc 2368"), "{:?}", sim.ran);
            assert_eq!(sim.nums.get("sel").copied(), Some(0x3000));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("3000"));
            sim.key.clear();
            sim.ran.clear();
            sim.nums.clear();
            sim.texts.clear();
        });
    }

    #[test]
    fn alt_f8_goes_to_the_next_reference() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.ran.clear();
            sim.key = "Alt+F8".into();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 0x2368);
            sim.texts.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "nref 2368"), "{:?}", sim.ran);
            assert_eq!(sim.nums.get("sel").copied(), Some(0x3100));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("3100"));
            sim.key.clear();
            sim.ran.clear();
            sim.nums.clear();
            sim.texts.clear();
        });
    }

    #[test]
    fn alt_f7_goes_to_the_previous_reference() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.ran.clear();
            sim.key = "Alt+F7".into();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 0x2368);
            sim.texts.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "pref 2368"), "{:?}", sim.ran);
            assert_eq!(sim.nums.get("sel").copied(), Some(0x2100));
            sim.key.clear();
            sim.ran.clear();
            sim.nums.clear();
            sim.texts.clear();
        });
    }

    #[test]
    fn ctrl_up_goes_to_the_previous_procedure() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.ran.clear();
            sim.key = "Ctrl+ArrowUp".into();
            sim.nums.insert("has_sel".into(), 1);
            sim.nums.insert("sel".into(), 0x2368);
            sim.texts.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.ran.iter().any(|line| line == "pproc 2368"), "{:?}", sim.ran);
            assert_eq!(sim.nums.get("sel").copied(), Some(0x2000));
            sim.key.clear();
            sim.ran.clear();
            sim.nums.clear();
            sim.texts.clear();
        });
    }

    #[test]
    fn existing_step_shortcut_still_runs() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.ran.clear();
            sim.key = "F7".into();
        });
        let view = unsafe { &*oliver_view() };
        (view.keys)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.ran, vec!["step".to_string()]);
            sim.key.clear();
        });
    }

    #[test]
    fn search_result_click_follows_the_address() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.listed = true;
            sim.output = "2 shown\n0x2000\n0x2010".into();
            sim.results = r#"{"kind":"scanlist","text":"2 shown\n0x2000\n0x2010","rows":[{"addr":8192,"text":"0x2000"},{"addr":8208,"text":"0x2010"}]}"#.into();
            sim.labels.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        (view.bottom)(&API);
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(8208));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("2010"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("2010"));
            assert!(sim.labels.iter().any(|line| line == "2 shown"), "{:?}", sim.labels);
            sim.click = false;
            sim.listed = false;
            sim.output.clear();
            sim.results.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn reference_row_click_follows_the_address() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.results = r#"{"kind":"xref","text":"0x3000","rows":[{"addr":12288,"text":"0x3000"}]}"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("references").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(12288));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("3000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("3000"));
            sim.click = false;
            sim.results.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn kept_search_click_recalls_that_list() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.results = r#"{"kind":"findasm","text":"0x3000  call usleep","rows":[{"addr":12288,"text":"0x3000  call usleep"}],"history":[{"n":1,"name":"findasm call usleep"},{"n":2,"name":"findasm mov edi"}]}"#.into();
            sim.labels.clear();
            sim.ran.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("references").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(sim.labels.iter().any(|line| line == "kept searches"), "{:?}", sim.labels);
            assert!(sim.ran.iter().any(|line| line == "searchhist 1"), "{:?}", sim.ran);
            assert!(sim.ran.iter().any(|line| line == "searchhist 2"), "{:?}", sim.ran);
            sim.click = false;
            sim.results.clear();
            sim.labels.clear();
            sim.ran.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn comment_row_click_follows_the_address() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.comments = r#"[{"addr":16384,"name":"hit","text":"increments box"}]"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("comments").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(16384));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("4000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("4000"));
            assert!(sim.queries.iter().any(|what| what == "comments"), "{:?}", sim.queries);
            sim.click = false;
            sim.comments.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn switch_row_click_follows_the_jump() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.switches = r#"[{"addr":20480,"name":"sw+0x19","cases":6}]"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("switches").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(20480));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("5000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("5000"));
            assert!(sim.queries.iter().any(|what| what == "switches"), "{:?}", sim.queries);
            sim.click = false;
            sim.switches.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn cascade_row_click_follows_the_compare() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.cascades = r#"[{"addr":24576,"name":"cascade+0x4","cases":3}]"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("cascades").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(24576));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("6000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("6000"));
            assert!(sim.queries.iter().any(|what| what == "cascades"), "{:?}", sim.queries);
            sim.click = false;
            sim.cascades.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn loop_row_click_follows_the_start() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.loops = r#"[{"addr":28672,"name":"nest_loops+0x2","end":28690,"depth":1,"var":"rcx +2"}]"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("loops").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(28672));
            assert_eq!(sim.texts.get("disasm").map(String::as_str), Some("7000"));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("7000"));
            assert!(sim.queries.iter().any(|what| what == "loops"), "{:?}", sim.queries);
            sim.click = false;
            sim.loops.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn scan_hit_click_follows_the_address() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.hits = r#"{"hits":[{"addr":16384,"value":"7"}],"width":4}"#.into();
            sim.texts.clear();
            sim.nums.clear();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("scanner").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.nums.get("sel").copied(), Some(16384));
            assert_eq!(sim.texts.get("hex_at").map(String::as_str), Some("4000"));
            sim.click = false;
            sim.hits.clear();
            sim.texts.clear();
            sim.nums.clear();
        });
    }

    #[test]
    fn source_file_click_opens_that_file() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.ran.clear();
            sim.source = r#"{"file":"loop.c","path":"fixtures/loop.c","files":[{"name":"loop.c","path":"fixtures/loop.c"},{"name":"srcpeer.c","path":"fixtures/srcpeer.c"}],"rows":[{"line":56,"text":"int main(void) {","current":true}]}"#.into();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("source").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert!(
                sim.ran.iter().any(|line| line == "source fixtures/srcpeer.c"),
                "{:?}",
                sim.ran
            );
            sim.click = false;
            sim.ran.clear();
            sim.source.clear();
        });
    }

    #[test]
    fn trace_row_click_shows_that_row() {
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            sim.click = true;
            sim.ran.clear();
            sim.trace = r#"["1  0x2000  mov eax, 1"]"#.into();
            sim.tracesel = "null".into();
        });
        let view = unsafe { &*oliver_view() };
        let name = CString::new("trace").unwrap();
        (view.tab)(&API, name.as_ptr());
        FIELD.with(|field| {
            let mut sim = field.borrow_mut();
            assert_eq!(sim.ran, vec!["traceview 1".to_string()]);
            sim.click = false;
            sim.trace.clear();
            sim.tracesel.clear();
            sim.ran.clear();
        });
    }
}
