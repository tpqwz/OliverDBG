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
        hits: u32,
        source: String,
    },
    Thr {
        tid: i32,
        running: bool,
        current: bool,
    },
    Watch {
        expr: String,
        value: String,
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

fn separator(api: *const ViewApi) {
    if !api.is_null() {
        unsafe { ((*api).separator)((*api).user) }
    }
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
    let text = format!("{addr:x}");
    text_set(api, "disasm", &text);
    text_set(api, "hex_at", &text);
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
    name: String,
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
    horizontal(api, toolbar_row);
}

extern "C" fn toolbar_row(api: *const ViewApi) {
    if button(api, "Open") {
        command(api, "dialog open");
    }
    text_edit(api, "path", "program", 280.0);
    if button(api, "Launch") {
        let path = text_of(api, "path");
        command(api, &format!("launch {}", quote_arg(&path)));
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
    if button(api, "Restart") {
        command(api, "restart");
    }
    separator(api);
    if button(api, "F7 in") {
        command(api, "step");
    }
    if button(api, "F8 over") {
        command(api, "stepover");
    }
    if button(api, "ss line") {
        command(api, "srcstep");
    }
    if button(api, "sn over") {
        command(api, "srcnext");
    }
    if button(api, "F9 run") {
        command(api, "g");
    }
    if button(api, "F12 pause") {
        command(api, "pause");
    }
    separator(api);
    let status = query_value(api, "status");
    if let Some(text) = status.get("text").and_then(|v| v.as_str()) {
        label(api, text, 0);
    }
    if let Some(view) = status.get("view").and_then(|v| v.as_str()) {
        label(api, view, DIM);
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
            scroll(api, "regs", false, 0.0, regs_lines);
        }
        "hex" => {
            horizontal(api, hex_bar);
            scroll(api, "hex", false, 0.0, hex_lines);
        }
        "stack" => scroll(api, "stack", false, 0.0, stack_body),
        "log" => scroll(api, "log", true, 0.0, log_body),
        "breakpoints" => scroll(api, "bps", false, 0.0, bp_body),
        "modules" => scroll(api, "mods", false, 0.0, mods_body),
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
    let Some(addr) = parse_hex(&at) else {
        label(api, "address is hex", DIM);
        return;
    };
    let rows = match list::<Insn>(api, &format!("disasm {addr:x} 48")) {
        Ok(rows) => rows,
        Err(()) => return,
    };
    if rows.is_empty() {
        label(api, "no instructions", DIM);
        return;
    }
    if let Some(text) = query_value(api, "explain").get("text").and_then(|v| v.as_str()) {
        if !text.is_empty() {
            label(api, text, BLUE);
        }
    }
    let sel = selected(api);
    let modules: Vec<Mod> = serde_json::from_value(query_value(api, "modules")).unwrap_or_default();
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
        } else if row.is_bp {
            RED
        } else if row.proven {
            HIT
        } else {
            AMBER
        };
        let selected = sel == Some(row.addr);
        DISASM.with(|c| {
            *c.borrow_mut() = Some(DisasmPaint {
                addr_text: format!("{mark}{star}{:016x}  ##dmenu-{:x}-a", row.addr, row.addr),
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
            text_set(api, "disasm", &format!("{rip:x}"));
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
    label(api, "F2 or double-click toggles a breakpoint", DIM);
}

extern "C" fn regs_lines(api: *const ViewApi) {
    let Ok(rows) = list::<Reg>(api, "regs") else {
        return;
    };
    for row in rows {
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
        if row.name == "eflags" && !row.text.is_empty() {
            FLAGS.with(|c| *c.borrow_mut() = row.text.clone());
            horizontal(api, flag_bits);
        }
    }
}

extern "C" fn flag_bits(api: *const ViewApi) {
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
    let Some(addr) = parse_hex(&at) else {
        label(api, "address is hex", DIM);
        return;
    };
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
    for (i, chunk) in mem.bytes.chunks(16).enumerate() {
        let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() || *b == b' ' {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        let addr = mem.base + i as u64 * 16;
        HEX.with(|c| {
            *c.borrow_mut() = Some(HexPaint {
                at: addr,
                addr: format!("{addr:016x}  "),
                bytes: format!("{hex:<48} "),
                ascii,
            });
        });
        horizontal(api, hex_row);
    }
}

extern "C" fn hex_bar(api: *const ViewApi) {
    label(api, "at", 0);
    text_edit(api, "hex_at", "hex", 150.0);
    label(api, "write", 0);
    text_edit(api, "hex_write", "90 90", 180.0);
    if button(api, "patch") {
        let addr = text_of(api, "hex_at");
        let bytes = text_of(api, "hex_write");
        command(api, &format!("eb {} {}", addr.trim(), bytes.trim()));
    }
}

extern "C" fn stack_body(api: *const ViewApi) {
    let Ok(rows) = list::<Word>(api, "stack") else {
        return;
    };
    if rows.is_empty() {
        label(api, "no stack", DIM);
        return;
    }
    for row in rows {
        let line = format!("{:016x}  {:016x}  {}", row.addr, row.value, row.symbol);
        if selectable(api, &line, false, 0) & 1 != 0 {
            text_set(api, "hex_at", &format!("{:x}", row.value));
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
    let line = format!("{mark} {addr:#x}  hits {hits}  {kind}  {condition}{source}##bmenu-{addr:x}");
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
        let line = format!("{:016x}-{:016x} {} {}", r.start, r.end, r.perms, r.path);
        if selectable(api, &line, false, 0) & 1 != 0 {
            text_set(api, "hex_at", &format!("{:x}", r.start));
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
    } = LINE.with(|c| take_line(&c))
    else {
        return;
    };
    let mark = if current { "*" } else { " " };
    let state = if running { "running" } else { "stopped" };
    label(api, &format!("{mark}{tid} {state}"), 0);
    if btn(api, "select", &format!("tid-{tid}")) {
        command(api, &format!("thread {tid}"));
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
    label(api, &format!("{addr:#x}  {value}"), AMBER);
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
    text_edit(api, "watch", "expression, hex", 220.0);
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
    for p in rows {
        label(api, &format!("{:#x}  {}", p.addr, p.current), AMBER);
    }
}

extern "C" fn trace_body(api: *const ViewApi) {
    let Ok(lines) = list::<String>(api, "trace") else {
        return;
    };
    for line in lines {
        label(api, &line, DIM);
    }
}

extern "C" fn source_body(api: *const ViewApi) {
    let value = query_value(api, "source");
    let file = value.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let Some(rows) = value.get("rows").and_then(|v| v.as_array()) else {
        label(api, "no source for this address", DIM);
        return;
    };
    if file.is_empty() || rows.is_empty() {
        label(api, "no source for this address", DIM);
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
        let rgb = if shown.starts_with("block ") || shown.starts_with("procedure ") {
            BLUE
        } else if shown.trim_start().starts_with("->") || shown.trim_start().starts_with("call ") {
            GREEN
        } else {
            0
        };
        if selectable(api, shown, false, rgb) & 1 != 0 {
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
    for row in rows {
        let line = format!("{:016x}  {}  {}", row.addr, row.via, row.symbol);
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
    }
}

extern "C" fn bottom(api: *const ViewApi) {
    let status = query_value(api, "status");
    let output = status.get("output").and_then(|v| v.as_str()).unwrap_or("");
    if !output.is_empty() {
        scroll(api, "output", true, 120.0, output_body);
    }
    if text_edit(api, "cmd", "command. expressions are hex. try help", -1.0) == 1 {
        let line = text_of(api, "cmd");
        text_set(api, "cmd", "");
        command(api, line.trim());
    }
}

extern "C" fn output_body(api: *const ViewApi) {
    let status = query_value(api, "status");
    let output = status.get("output").and_then(|v| v.as_str()).unwrap_or("");
    for line in output.lines().take(40) {
        label(api, line, DIM);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;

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

    extern "C" fn stub_label(_: *mut c_void, _: *const c_char, _: u32) {}
    extern "C" fn stub_button(_: *mut c_void, _: *const c_char) -> i32 {
        0
    }
    extern "C" fn stub_selectable(_: *mut c_void, _: *const c_char, _: i32, _: u32) -> i32 {
        0
    }
    extern "C" fn stub_text(_: *mut c_void, _: *const c_char, _: *const c_char, _: f32) -> i32 {
        0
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
        let what = unsafe { CStr::from_ptr(what) }.to_string_lossy();
        let json = if what.starts_with("status") {
            r#"{"text":"idle","output":"","view":"test","running":false,"rip":0}"#
        } else if what.starts_with("mem") {
            r#"{"base":0,"bytes":[]}"#
        } else if what.starts_with("hits") {
            r#"{"hits":[],"width":4}"#
        } else if what.starts_with("disasm") {
            "[]"
        } else {
            "[]"
        };
        CString::new(json).unwrap().into_raw()
    }
    extern "C" fn stub_command(_: *mut c_void, _: *const c_char) -> *mut c_char {
        CString::new("").unwrap().into_raw()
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
        let value = match id.as_ref() {
            "disasm" | "hex_at" => "401000",
            "scan_type" => "u32",
            "scan_mode" => "eq",
            _ => "",
        };
        let bytes = value.as_bytes();
        let n = bytes.len().min(cap.saturating_sub(1));
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
            *buf.add(n) = 0;
        }
        n as i32
    }
    extern "C" fn stub_text_set(_: *mut c_void, _: *const c_char, _: *const c_char) {}
    extern "C" fn stub_get_num(_: *mut c_void, key: *const c_char) -> u64 {
        let key = unsafe { CStr::from_ptr(key) }.to_string_lossy();
        if key == "follow" { 1 } else { 0 }
    }
    extern "C" fn stub_set_num(_: *mut c_void, _: *const c_char, _: u64) {}
    extern "C" fn stub_key(_: *mut c_void, _: *const c_char) -> i32 {
        0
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
            "maps",
            "threads",
            "scanner",
            "watches",
            "patches",
            "trace",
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
}
