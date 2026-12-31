//! Host window. The debug session and the egui shell stay here. The panels
//! live in `view/` and are loaded from `liboliverdbg_view.so`. A newer source
//! file rebuilds that library; this process keeps the debuggee.
//!
//! `ViewApi` matches `include/gbd_view.h` and `view/src/lib.rs`.

use eframe::egui::{self, Color32, Id, RichText, TextEdit};
use egui_dock::{DockArea, DockState, NodeIndex, TabViewer};
use oliverdbg::{Debugger, StopInfo, StopReason};
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime};

struct DecJob {
    req: oliverdbg::debugger::DecRequest,
    rx: Receiver<oliverdbg::Result<oliverdbg::decomp::Decompiled>>,
}

const ABI: u64 = 1;
const FIELD: &str = "oliverdbg-field";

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

#[repr(C)]
struct RawView {
    abi: u64,
    toolbar: extern "C" fn(*const ViewApi),
    tab: extern "C" fn(*const ViewApi, *const c_char),
    keys: extern "C" fn(*const ViewApi),
    bottom: extern "C" fn(*const ViewApi),
}

struct ViewTable {
    toolbar: extern "C" fn(*const ViewApi),
    tab: extern "C" fn(*const ViewApi, *const c_char),
    keys: extern "C" fn(*const ViewApi),
    bottom: extern "C" fn(*const ViewApi),
}

// The egui closure and the C callback cannot share a lifetime. The pointer is
// installed for this thread for the duration of the call and restored on drop,
// including when the view panics.
thread_local! {
    static UI_PTR: Cell<*mut egui::Ui> = const { Cell::new(std::ptr::null_mut()) };
    static CTX_PTR: Cell<*const egui::Context> = const { Cell::new(std::ptr::null()) };
}

struct UiGuard(*mut egui::Ui);

impl UiGuard {
    fn push(next: &mut egui::Ui) -> Self {
        let prev = UI_PTR.with(|c| c.replace(next as *mut egui::Ui));
        Self(prev)
    }
}

impl Drop for UiGuard {
    fn drop(&mut self) {
        UI_PTR.with(|c| c.set(self.0));
    }
}

struct CtxGuard(*const egui::Context);

impl CtxGuard {
    fn set(ctx: &egui::Context) -> Self {
        let prev = CTX_PTR.with(|c| c.replace(ctx as *const egui::Context));
        Self(prev)
    }
}

impl Drop for CtxGuard {
    fn drop(&mut self) {
        CTX_PTR.with(|c| c.set(self.0));
    }
}

struct ViewLoader {
    lib: Option<libloading::Library>,
    table: Option<ViewTable>,
    loaded_path: Option<PathBuf>,
    child: Option<Child>,
    last_check: Instant,
    generation: u32,
    log_path: PathBuf,
}

impl Drop for ViewLoader {
    fn drop(&mut self) {
        self.table = None;
        self.lib = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl ViewLoader {
    fn open() -> (Self, String) {
        let mut loader = Self {
            lib: None,
            table: None,
            loaded_path: None,
            child: None,
            last_check: Instant::now() - Duration::from_secs(10),
            generation: 0,
            log_path: reload_dir().join("build.log"),
        };
        let note = if so_path().is_file() {
            loader.reload()
        } else {
            match loader.start_build() {
                Ok(()) => "building view".into(),
                Err(e) => e,
            }
        };
        (loader, note)
    }

    fn busy(&self) -> bool {
        self.child.is_some()
    }

    fn tick(&mut self) -> Option<String> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    if status.success() {
                        return Some(self.reload());
                    }
                    return Some(format!("view build failed: {}", log_tail(&self.log_path)));
                }
                Ok(None) => return None,
                Err(e) => {
                    self.child = None;
                    return Some(format!("view build: {e}"));
                }
            }
        }
        if self.last_check.elapsed() < Duration::from_millis(250) {
            return None;
        }
        self.last_check = Instant::now();
        let src = src_stamp()?;
        let so = so_path().metadata().and_then(|m| m.modified()).ok();
        if so.is_some_and(|t| t >= src) {
            return None;
        }
        match self.start_build() {
            Ok(()) => Some("building view".into()),
            Err(e) => Some(e),
        }
    }

    fn start_build(&mut self) -> Result<(), String> {
        std::fs::create_dir_all(reload_dir()).map_err(|e| e.to_string())?;
        let log = std::fs::File::create(&self.log_path).map_err(|e| e.to_string())?;
        let err = log.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        cmd.args(cargo_args())
            .current_dir(project_root())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err));
        self.child = Some(
            cmd.spawn()
                .map_err(|e| format!("could not start cargo: {e}"))?,
        );
        Ok(())
    }

    fn reload(&mut self) -> String {
        let so = so_path();
        if !so.is_file() {
            return format!("view library is missing ({})", so.display());
        }
        let copy = reload_dir().join(format!(
            "view-{}-{}.so",
            std::process::id(),
            self.generation + 1
        ));
        if let Err(e) = std::fs::create_dir_all(reload_dir()) {
            return format!("view reload: {e}");
        }
        if let Err(e) = std::fs::copy(&so, &copy) {
            return format!("view reload: {e}");
        }
        match load_view(&copy) {
            Ok((lib, table)) => {
                let old = self.loaded_path.take();
                self.table = None;
                self.lib = None;
                if let Some(path) = old {
                    let _ = std::fs::remove_file(path);
                }
                self.lib = Some(lib);
                self.table = Some(table);
                self.loaded_path = Some(copy);
                self.generation += 1;
                format!("view {}", self.generation)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&copy);
                e
            }
        }
    }
}

fn load_view(path: &Path) -> Result<(libloading::Library, ViewTable), String> {
    // SAFETY: the file is a cdylib we just built or copied. `oliver_view` returns
    // a static vtable that lives as long as `lib` is mapped. We copy the
    // function pointers out and keep `lib`. A mismatched abi is rejected
    // before those pointers are stored.
    let lib = unsafe { libloading::Library::new(path) }.map_err(|e| format!("view load: {e}"))?;
    let open: libloading::Symbol<extern "C" fn() -> *const RawView> =
        unsafe { lib.get(b"oliver_view") }.map_err(|e| format!("view has no oliver_view: {e}"))?;
    let ptr = open();
    if ptr.is_null() {
        return Err("oliver_view returned null".into());
    }
    let raw = unsafe { &*ptr };
    if raw.abi != ABI {
        return Err(format!("view abi {} is not {ABI}", raw.abi));
    }
    let table = ViewTable {
        toolbar: raw.toolbar,
        tab: raw.tab,
        keys: raw.keys,
        bottom: raw.bottom,
    };
    Ok((lib, table))
}

fn project_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn target_dir() -> PathBuf {
    match std::env::var("CARGO_TARGET_DIR") {
        Ok(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => project_root().join("target"),
    }
}

fn profile_dir() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn view_so_name() -> String {
    format!(
        "{}oliverdbg_view{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    )
}

fn so_path() -> PathBuf {
    let name = view_so_name();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside = dir.join(&name);
            if beside.is_file() {
                return beside;
            }
        }
    }
    target_dir().join(profile_dir()).join(name)
}

fn reload_dir() -> PathBuf {
    target_dir().join(profile_dir()).join("view-reload")
}

fn cargo_args() -> Vec<&'static str> {
    if cfg!(debug_assertions) {
        vec!["build", "-p", "oliverdbg-view", "--offline"]
    } else {
        vec!["build", "-p", "oliverdbg-view", "--offline", "--release"]
    }
}

fn src_stamp() -> Option<SystemTime> {
    let src = newest_mtime(&project_root().join("view/src"));
    let manifest = std::fs::metadata(project_root().join("view/Cargo.toml"))
        .and_then(|m| m.modified())
        .ok();
    match (src, manifest) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn newest_mtime(path: &Path) -> Option<SystemTime> {
    let meta = std::fs::metadata(path).ok()?;
    let mut best = meta.modified().ok();
    if meta.is_file() {
        return best;
    }
    for entry in std::fs::read_dir(path).ok()?.flatten() {
        if let Some(t) = newest_mtime(&entry.path()) {
            if best.is_none_or(|b: SystemTime| t > b) {
                best = Some(t);
            }
        }
    }
    best
}

fn log_tail(path: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return "no build log".into();
    };
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("build failed")
        .to_string()
}

fn field_id(id: &str) -> Id {
    Id::unique((FIELD, id))
}

fn cstr<'a>(ptr: *const c_char) -> &'a str {
    if ptr.is_null() {
        return "";
    }
    // SAFETY: the view passes a C string that stays valid until this callback returns.
    // The host copies anything it needs to keep.
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("")
}

fn c_json(value: serde_json::Value) -> *mut c_char {
    let text = value.to_string();
    match CString::new(text) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new("{}")
            .expect("braces contain no nul")
            .into_raw(),
    }
}

fn copy_buf(buf: *mut c_char, cap: usize, text: &str) -> i32 {
    if buf.is_null() || cap == 0 {
        return 0;
    }
    let bytes = text.as_bytes();
    let n = bytes.len().min(cap - 1);
    // SAFETY: `cap` is the caller's buffer length. We write at most `cap` bytes, the last a nul.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
    n as i32
}

fn shown_and_salt(text: &str) -> (&str, &str) {
    match text.split_once("##") {
        Some((show, salt)) => (show, salt),
        None => (text, text),
    }
}

fn menu_field(app: &mut App, ui: &mut egui::Ui, id: &str, hint: &str) -> String {
    let mut buf = app.texts.get(id).cloned().unwrap_or_default();
    ui.add(TextEdit::singleline(&mut buf).desired_width(160.0).hint_text(hint));
    app.texts.insert(id.to_string(), buf.clone());
    buf
}

fn menu_run(app: &mut App, ui: &mut egui::Ui, label: &str, cmd: &str) {
    if ui.button(label).clicked() {
        app.run_cmd(cmd);
        ui.close();
    }
}

fn source_loc(text: &str) -> Option<&str> {
    let loc = text.split_whitespace().next()?;
    let (file, line) = loc.split_once(':')?;
    if !file.is_empty() && !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()) {
        Some(loc)
    } else {
        None
    }
}

fn disasm_menu(app: &mut App, ui: &mut egui::Ui, addr: u64) {
    let here = format!("{addr:x}");
    let exists = app.dbg.breakpoints().iter().any(|bp| bp.addr == addr && bp.enabled);
    let any = app.dbg.breakpoints().iter().any(|bp| bp.addr == addr);
    menu_run(app, ui, "Toggle breakpoint", &if any { format!("bc {here}") } else { format!("bp {here}") });
    menu_run(app, ui, "One-shot breakpoint", &format!("bpo {here}"));
    if exists {
        menu_run(app, ui, "Disable breakpoint", &format!("bd {here}"));
    } else if any {
        menu_run(app, ui, "Enable breakpoint", &format!("be {here}"));
    }
    if any {
        menu_run(app, ui, "Remove breakpoint", &format!("bc {here}"));
    }
    menu_run(app, ui, "Log and continue", &format!("bplog {here}"));
    menu_run(app, ui, "Log arguments and return", &format!("bplog {here} args ret"));
    let cond = menu_field(app, ui, "menu-cond", "hits == 2");
    let log = menu_field(app, ui, "menu-log", "log text");
    if ui.button("Breakpoint if").clicked() && !cond.trim().is_empty() {
        app.run_cmd(&format!("bp {here} if {}", cond.trim()));
        ui.close();
    }
    if ui.button("Log and stop").clicked() {
        let mut cmd = format!("bp {here} log");
        if !log.trim().is_empty() {
            cmd.push(' ');
            cmd.push_str(log.trim());
        }
        if !cond.trim().is_empty() {
            cmd.push_str(" if ");
            cmd.push_str(cond.trim());
        }
        app.run_cmd(&cmd);
        ui.close();
    }
    if ui.button("Log and continue if").clicked() && !cond.trim().is_empty() {
        let mut cmd = format!("bplog {here}");
        if !log.trim().is_empty() {
            cmd.push(' ');
            cmd.push_str(log.trim());
        }
        cmd.push_str(" if ");
        cmd.push_str(cond.trim());
        app.run_cmd(&cmd);
        ui.close();
    }
    ui.separator();
    menu_run(app, ui, "Run to here", &format!("rt {here}"));
    menu_run(app, ui, "Bookmark", &format!("bm {here}"));
    if ui.button("Follow in disassembly").clicked() {
        follow_disasm(app, addr);
        ui.close();
    }
    if ui.button("Follow in hex dump").clicked() {
        app.texts.insert("hex_at".into(), app.dbg.loc(addr));
        ui.close();
    }
    ui.separator();
    let label = menu_field(app, ui, "menu-label", "label");
    if ui.button("Set label").clicked() && !label.trim().is_empty() {
        app.run_cmd(&format!("label {here} {}", label.trim()));
        ui.close();
    }
    let comment = menu_field(app, ui, "menu-comment", "comment");
    if ui.button("Set comment").clicked() {
        app.run_cmd(&format!("comment {here} {}", comment.trim()));
        ui.close();
    }
    menu_run(app, ui, "Cross-references", &format!("xref {here}"));
    let asm = menu_field(app, ui, "menu-asm", "nop");
    if ui.button("Assemble").clicked() && !asm.trim().is_empty() {
        app.run_cmd(&format!("asm {here} {}", asm.trim()));
        ui.close();
    }
    ui.separator();
    if let Some(loc) = app.dbg.source_line(addr).as_deref().and_then(source_loc) {
        menu_run(app, ui, "Breakpoint on this source line", &format!("bp {loc}"));
    }
    menu_run(app, ui, "Decompile function", &format!("dec {here}"));
    menu_run(app, ui, "Procedure blocks", &format!("graph {here}"));
    if let Ok(rows) = app.dbg.disasm(addr, 1) {
        if let Some(word) = rows.first().and_then(|row| row.text.split_whitespace().next()) {
            if !word.is_empty() && word != "?" {
                menu_run(app, ui, &format!("Find {word}"), &format!("findasm {word}"));
            }
        }
    }
}

fn rgb(value: u32) -> Color32 {
    if value == 0 {
        Color32::from_rgb(210, 210, 204)
    } else {
        Color32::from_rgb((value >> 16) as u8, (value >> 8) as u8, value as u8)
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

fn follow_disasm(app: &mut App, addr: u64) {
    app.set_disasm(app.dbg.loc(addr), true);
    app.nums.insert("sel".into(), addr);
    app.nums.insert("has_sel".into(), 1);
}

fn follow_hex(app: &mut App, addr: u64) {
    app.texts.insert("hex_at".into(), app.dbg.loc(addr));
}

fn bp_menu(app: &mut App, ui: &mut egui::Ui, addr: u64) {
    let here = format!("{addr:x}");
    let enabled = app.dbg.breakpoints().iter().any(|bp| bp.addr == addr && bp.enabled);
    if ui.button("Follow in disassembly").clicked() {
        follow_disasm(app, addr);
        ui.close();
    }
    if ui.button("Follow in hex dump").clicked() {
        follow_hex(app, addr);
        ui.close();
    }
    menu_run(app, ui, "Run to here", &format!("rt {here}"));
    if enabled {
        menu_run(app, ui, "Disable breakpoint", &format!("bd {here}"));
    } else {
        menu_run(app, ui, "Enable breakpoint", &format!("be {here}"));
    }
    menu_run(app, ui, "Remove breakpoint", &format!("bc {here}"));
}

fn source_menu(app: &mut App, ui: &mut egui::Ui, file: &str, line: u64) {
    let loc = format!("{file}:{line}");
    menu_run(app, ui, "Run to this line", &format!("rt {loc}"));
    menu_run(app, ui, "Breakpoint on this line", &format!("bp {loc}"));
}

fn reg_menu(app: &mut App, ui: &mut egui::Ui, name: &str) {
    let Ok(value) = app.dbg.eval(name) else {
        return;
    };
    let exec = app.dbg.maps().iter().any(|map| map.executable && map.contains(value));
    if exec && ui.button("Follow in disassembly").clicked() {
        follow_disasm(app, value);
        ui.close();
    }
    if ui.button("Follow in hex dump").clicked() {
        follow_hex(app, value);
        ui.close();
    }
}

fn hex_menu(app: &mut App, ui: &mut egui::Ui, addr: u64) {
    let here = format!("{addr:x}");
    if ui.button("Follow in disassembly").clicked() {
        follow_disasm(app, addr);
        ui.close();
    }
    menu_run(app, ui, "Hardware write breakpoint", &format!("bpm {here} w 1"));
    menu_run(app, ui, "Hardware read/write breakpoint", &format!("bpm {here} rw 1"));
}

fn menu_addr(salt: &str, prefix: &str) -> Option<u64> {
    let hex = salt.strip_prefix(prefix)?;
    let end = hex.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(hex.len());
    if end == 0 {
        None
    } else {
        u64::from_str_radix(&hex[..end], 16).ok()
    }
}

fn smenu(salt: &str) -> Option<(String, u64)> {
    let rest = salt.strip_prefix("smenu-")?;
    let (line, file) = rest.split_once('-')?;
    let line = line.parse().ok()?;
    if file.is_empty() {
        None
    } else {
        Some((file.to_string(), line))
    }
}

fn dec_query(line: &str) -> Option<&str> {
    let rest = if let Some(rest) = line.strip_prefix("decompile") {
        rest
    } else if let Some(rest) = line.strip_prefix("dec") {
        rest
    } else {
        return None;
    };
    if rest.is_empty() {
        return Some("");
    }
    if rest.starts_with(|c: char| c.is_whitespace()) {
        Some(rest.trim())
    } else {
        None
    }
}

fn dmenu_addr(salt: &str) -> Option<u64> {
    menu_addr(salt, "dmenu-")
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.is_empty() {
        None
    } else {
        u64::from_str_radix(hex, 16).ok()
    }
}

fn parse_addr(dbg: &Debugger, text: &str) -> Option<u64> {
    parse_hex(text).or_else(|| oliverdbg::symbols::resolve_loc(&dbg.modules(), text.trim()))
}

fn key_code(name: &str) -> Option<egui::Key> {
    Some(match name {
        "F2" => egui::Key::F2,
        "F4" => egui::Key::F4,
        "F6" => egui::Key::F6,
        "F7" => egui::Key::F7,
        "F8" => egui::Key::F8,
        "F9" => egui::Key::F9,
        "F12" => egui::Key::F12,
        "Enter" => egui::Key::Enter,
        "ArrowUp" => egui::Key::ArrowUp,
        "ArrowDown" => egui::Key::ArrowDown,
        "PageUp" => egui::Key::PageUp,
        "PageDown" => egui::Key::PageDown,
        _ => return None,
    })
}

// SAFETY: `user` is the App pointer passed into this frame's callbacks. The
// eframe method that created it does not touch `self` again until the view
// call returns. Callbacks run one at a time on this thread.
fn app<'a>(user: *mut std::ffi::c_void) -> &'a mut App {
    unsafe { &mut *(user as *mut App) }
}

fn cur_ui<'a>() -> Option<&'a mut egui::Ui> {
    let ptr = UI_PTR.with(|c| c.get());
    if ptr.is_null() {
        None
    } else {
        // SAFETY: UiGuard set this to a Ui that outlives the guard, on this thread only.
        Some(unsafe { &mut *ptr })
    }
}

fn make_api(user: *mut std::ffi::c_void) -> ViewApi {
    ViewApi {
        abi: ABI,
        user,
        label: host_label,
        button: host_button,
        selectable: host_selectable,
        text_edit: host_text_edit,
        separator: host_separator,
        horizontal: host_horizontal,
        scroll: host_scroll,
        query: host_query,
        command: host_command,
        free_str: host_free,
        text_get: host_text_get,
        text_set: host_text_set,
        get_num: host_get_num,
        set_num: host_set_num,
        key_pressed: host_key,
    }
}

extern "C" fn host_label(user: *mut std::ffi::c_void, text: *const c_char, color: u32) {
    let _ = user;
    let Some(ui) = cur_ui() else { return };
    let text = cstr(text);
    if text.is_empty() {
        return;
    }
    ui.label(RichText::new(text).monospace().color(rgb(color)));
}

extern "C" fn host_button(user: *mut std::ffi::c_void, text: *const c_char) -> i32 {
    let _ = user;
    let Some(ui) = cur_ui() else { return 0 };
    let (show, salt) = shown_and_salt(cstr(text));
    let clicked = ui.push_id(salt, |ui| ui.button(show).clicked()).inner;
    i32::from(clicked)
}

extern "C" fn host_selectable(
    user: *mut std::ffi::c_void,
    text: *const c_char,
    on: i32,
    color: u32,
) -> i32 {
    let _ = user;
    let Some(ui) = cur_ui() else { return 0 };
    let (show, salt) = shown_and_salt(cstr(text));
    let line = RichText::new(show).monospace().color(rgb(color));
    let resp = ui
        .push_id(salt, |ui| ui.selectable_label(on != 0, line))
        .inner;
    let app = app(user);
    if let Some(addr) = dmenu_addr(salt) {
        resp.context_menu(|ui| disasm_menu(app, ui, addr));
    } else if let Some(addr) = menu_addr(salt, "bmenu-") {
        resp.context_menu(|ui| bp_menu(app, ui, addr));
    } else if let Some(addr) = menu_addr(salt, "hmenu-") {
        resp.context_menu(|ui| hex_menu(app, ui, addr));
    } else if let Some((file, line)) = smenu(salt) {
        resp.context_menu(|ui| source_menu(app, ui, &file, line));
    } else if let Some(name) = salt.strip_prefix("rmenu-") {
        let name = name.to_string();
        resp.context_menu(|ui| reg_menu(app, ui, &name));
    }
    let mut bits = 0;
    if resp.clicked() {
        bits |= 1;
    }
    if resp.double_clicked() {
        bits |= 2;
    }
    if on != 0 && dmenu_addr(salt).is_some() {
        let sel = app.num("sel");
        if app.nums.get("sel_shown").copied() != Some(sel) {
            resp.scroll_to_me(Some(egui::Align::Center));
            app.nums.insert("sel_shown".into(), sel);
        }
    }
    bits
}

extern "C" fn host_text_edit(
    user: *mut std::ffi::c_void,
    id: *const c_char,
    hint: *const c_char,
    width: f32,
) -> i32 {
    let id = cstr(id).to_string();
    if id.is_empty() {
        return 0;
    }
    let Some(ui) = cur_ui() else { return 0 };
    let app = app(user);
    let mut buf = app.texts.get(&id).cloned().unwrap_or_default();
    let width = if width < 0.0 { f32::INFINITY } else { width };
    let resp = ui.add(
        TextEdit::singleline(&mut buf)
            .id(field_id(&id))
            .desired_width(width)
            .hint_text(cstr(hint)),
    );
    let changed = resp.changed();
    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let tab = id == "cmd"
        && resp.has_focus()
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab));
    app.texts.insert(id, buf);
    if tab {
        3
    } else if enter {
        1
    } else if changed {
        2
    } else {
        0
    }
}

extern "C" fn host_separator(user: *mut std::ffi::c_void) {
    let _ = user;
    if let Some(ui) = cur_ui() {
        ui.separator();
    }
}

extern "C" fn host_horizontal(
    user: *mut std::ffi::c_void,
    body: Option<extern "C" fn(*const ViewApi)>,
) {
    let Some(body) = body else { return };
    let Some(ui) = cur_ui() else { return };
    let api = make_api(user);
    ui.horizontal(|ui| {
        let _guard = UiGuard::push(ui);
        body(&api);
    });
}

extern "C" fn host_scroll(
    user: *mut std::ffi::c_void,
    id: *const c_char,
    stick: i32,
    max_h: f32,
    body: Option<extern "C" fn(*const ViewApi)>,
) {
    let Some(body) = body else { return };
    let Some(ui) = cur_ui() else { return };
    let api = make_api(user);
    let mut area = egui::ScrollArea::vertical().id_salt(cstr(id));
    if stick != 0 {
        area = area.stick_to_bottom(true);
    }
    if max_h > 0.0 {
        area = area.max_height(max_h);
    }
    area.show(ui, |ui| {
        let _guard = UiGuard::push(ui);
        body(&api);
    });
}

extern "C" fn host_query(user: *mut std::ffi::c_void, what: *const c_char) -> *mut c_char {
    let value = app(user).answer(cstr(what));
    c_json(value)
}

extern "C" fn host_command(user: *mut std::ffi::c_void, line: *const c_char) -> *mut c_char {
    let text = app(user).run_cmd(cstr(line));
    CString::new(text.replace('\0', ""))
        .unwrap_or_else(|_| CString::new("").expect("empty string has no nul"))
        .into_raw()
}

extern "C" fn host_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: the pointer was produced by CString::into_raw in host_query or host_command.
    drop(unsafe { CString::from_raw(ptr) });
}

extern "C" fn host_text_get(
    user: *mut std::ffi::c_void,
    id: *const c_char,
    buf: *mut c_char,
    cap: usize,
) -> i32 {
    let text = app(user).texts.get(cstr(id)).cloned().unwrap_or_default();
    copy_buf(buf, cap, &text)
}

extern "C" fn host_text_set(user: *mut std::ffi::c_void, id: *const c_char, value: *const c_char) {
    let id = cstr(id);
    if id.is_empty() {
        return;
    }
    let value = cstr(value).to_string();
    let app = app(user);
    if id == "disasm" {
        app.set_disasm(value, true);
    } else if id == "disasm_nav" {
        app.set_disasm(value, false);
    } else {
        app.texts.insert(id.to_string(), value);
    }
}

extern "C" fn host_get_num(user: *mut std::ffi::c_void, key: *const c_char) -> u64 {
    app(user).num(cstr(key))
}

extern "C" fn host_set_num(user: *mut std::ffi::c_void, key: *const c_char, value: u64) {
    let key = cstr(key);
    if key.is_empty() {
        return;
    }
    app(user).nums.insert(key.to_string(), value);
}

extern "C" fn host_key(user: *mut std::ffi::c_void, name: *const c_char) -> i32 {
    let name = cstr(name);
    let ptr = CTX_PTR.with(|c| c.get());
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: CtxGuard set this to the frame's context, on this thread, for this call.
    let ctx = unsafe { &*ptr };
    // Ctrl+Down and Ctrl+Up are next and previous procedure. Consume them so the
    // plain arrow does not also move the selection.
    if name == "Ctrl+ArrowDown" {
        return i32::from(ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::ArrowDown)));
    }
    if name == "Ctrl+ArrowUp" {
        return i32::from(ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::ArrowUp)));
    }
    // Alt+F8 and Alt+F7 are next and previous reference. Consume them so F8 and F7 do not also step.
    if name == "Alt+F8" {
        return i32::from(ctx.input_mut(|i| i.consume_key(egui::Modifiers::ALT, egui::Key::F8)));
    }
    if name == "Alt+F7" {
        return i32::from(ctx.input_mut(|i| i.consume_key(egui::Modifiers::ALT, egui::Key::F7)));
    }
    let physical = oliverdbg::windowset::bound_key(name, &app(user).prefs);
    let Some(key) = key_code(&physical) else {
        return 0;
    };
    if matches!(key, egui::Key::ArrowDown | egui::Key::ArrowUp)
        && ctx.input(|i| i.modifiers.ctrl)
    {
        return 0;
    }
    if matches!(key, egui::Key::F7 | egui::Key::F8) && ctx.input(|i| i.modifiers.alt) {
        return 0;
    }
    i32::from(ctx.input(|i| i.key_pressed(key)))
}

#[derive(Clone, PartialEq, Eq)]
enum Tab {
    Disasm,
    Source,
    Regs,
    Hex,
    Stack,
    Log,
    Breakpoints,
    Modules,
    Names,
    Comments,
    Switches,
    Cascades,
    Loops,
    References,
    Maps,
    Threads,
    Scanner,
    Watches,
    Patches,
    Trace,
    Profile,
    Graph,
    Decomp,
    CallStack,
    Caps,
}

impl Tab {
    fn title(&self) -> &'static str {
        match self {
            Tab::Disasm => "disasm",
            Tab::Source => "source",
            Tab::Regs => "registers",
            Tab::Hex => "hex",
            Tab::Stack => "stack",
            Tab::Log => "log",
            Tab::Breakpoints => "breakpoints",
            Tab::Modules => "modules",
            Tab::Names => "names",
            Tab::Comments => "comments",
            Tab::Switches => "switches",
            Tab::Cascades => "cascades",
            Tab::Loops => "loops",
            Tab::References => "references",
            Tab::Maps => "maps",
            Tab::Threads => "threads",
            Tab::Scanner => "scanner",
            Tab::Watches => "watches",
            Tab::Patches => "patches",
            Tab::Trace => "trace",
            Tab::Profile => "profile",
            Tab::Graph => "graph",
            Tab::Decomp => "decompile",
            Tab::CallStack => "call stack",
            Tab::Caps => "capabilities",
        }
    }
}

pub fn run(args: Vec<String>) {
    let native = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        &format!("OliverDBG {}", env!("CARGO_PKG_VERSION")),
        native,
        Box::new(move |cc| {
            let prefs = oliverdbg::windowset::read(&oliverdbg::windowset::default_path());
            apply_style(&cc.egui_ctx, &prefs);
            Ok(Box::new(App::new(args, prefs)))
        }),
    );
    if let Err(e) = result {
        eprintln!("window: {e}");
        std::process::exit(1);
    }
}

fn tab_from_name(name: &str) -> Option<Tab> {
    Some(match name.to_ascii_lowercase().as_str() {
        "disasm" => Tab::Disasm,
        "source" => Tab::Source,
        "registers" => Tab::Regs,
        "hex" => Tab::Hex,
        "stack" => Tab::Stack,
        "log" => Tab::Log,
        "breakpoints" => Tab::Breakpoints,
        "modules" => Tab::Modules,
        "names" => Tab::Names,
        "comments" => Tab::Comments,
        "switches" => Tab::Switches,
        "cascades" => Tab::Cascades,
        "loops" => Tab::Loops,
        "references" => Tab::References,
        "maps" => Tab::Maps,
        "threads" => Tab::Threads,
        "scanner" => Tab::Scanner,
        "watches" => Tab::Watches,
        "patches" => Tab::Patches,
        "trace" => Tab::Trace,
        "profile" => Tab::Profile,
        "graph" => Tab::Graph,
        "decompile" => Tab::Decomp,
        "callstack" => Tab::CallStack,
        "caps" => Tab::Caps,
        _ => return None,
    })
}

fn build_dock(prefs: &oliverdbg::windowset::WindowSet) -> DockState<Tab> {
    let custom: Vec<Tab> = prefs.dock.iter().filter_map(|name| tab_from_name(name)).collect();
    if custom.is_empty() {
        default_dock()
    } else {
        DockState::new(custom)
    }
}

fn default_dock() -> DockState<Tab> {
    let mut dock = DockState::new(vec![Tab::Disasm, Tab::Source]);
    let [left, right] = dock.main_surface_mut().split_right(
        NodeIndex::root(),
        0.60,
        vec![Tab::Regs, Tab::CallStack, Tab::Caps],
    );
    let _ = dock
        .main_surface_mut()
        .split_below(left, 0.55, vec![Tab::Hex, Tab::Stack, Tab::Log]);
    let _ = dock.main_surface_mut().split_below(
        right,
        0.48,
        vec![
            Tab::Watches,
            Tab::Graph,
            Tab::Decomp,
            Tab::Trace,
            Tab::Profile,
            Tab::Breakpoints,
            Tab::Scanner,
            Tab::Modules,
            Tab::Names,
            Tab::Comments,
            Tab::Switches,
            Tab::Cascades,
            Tab::Loops,
            Tab::References,
            Tab::Maps,
            Tab::Threads,
            Tab::Patches,
        ],
    );
    dock
}

fn apply_style(ctx: &egui::Context, prefs: &oliverdbg::windowset::WindowSet) {
    let rgb = prefs.address_rgb;
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
    visuals.extreme_bg_color = Color32::from_rgb(16, 16, 16);
    visuals.window_fill = visuals.panel_fill;
    visuals.override_text_color = Some(Color32::from_rgb(210, 210, 204));
    ctx.set_visuals_of(egui::Theme::Dark, visuals);
    let size = prefs.font_size;
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.override_font_id = Some(egui::FontId::monospace(size));
    });
}

struct App {
    dbg: Debugger,
    dock: DockState<Tab>,
    texts: HashMap<String, String>,
    nums: HashMap<String, u64>,
    status: String,
    output: String,
    view_note: String,
    quit: bool,
    loader: ViewLoader,
    file_dialog: Option<FileDialog>,
    proc_dialog: Option<ProcDialog>,
    dec_job: Option<DecJob>,
    disasm_trail: oliverdbg::history::Trail,
    cmd_history: Vec<String>,
    cmd_browse: Option<usize>,
    cmd_draft: String,
    prefs: oliverdbg::windowset::WindowSet,
}

impl App {
    fn new(args: Vec<String>, prefs: oliverdbg::windowset::WindowSet) -> Self {
        let dock = build_dock(&prefs);
        let (loader, view_note) = ViewLoader::open();
        let mut texts = HashMap::new();
        texts.insert("scan_type".into(), "u32".into());
        texts.insert("scan_mode".into(), "eq".into());
        texts.insert("disasm".into(), "0".into());
        texts.insert("hex_at".into(), "0".into());
        let mut app = Self {
            dbg: Debugger::new(),
            dock,
            texts,
            nums: HashMap::new(),
            status: "no process".into(),
            output: String::new(),
            view_note,
            quit: false,
            loader,
            file_dialog: None,
            proc_dialog: None,
            dec_job: None,
            disasm_trail: oliverdbg::history::Trail::default(),
            cmd_history: Vec::new(),
            cmd_browse: None,
            cmd_draft: String::new(),
            prefs,
        };
        if let Some(path) = args.first() {
            app.texts.insert("path".into(), path.clone());
            let arg_text = args
                .iter()
                .skip(1)
                .map(|arg| quote_arg(arg))
                .collect::<Vec<_>>()
                .join(" ");
            app.texts.insert("args".into(), arg_text.clone());
            app.run_cmd(&launch_command(path, &arg_text, ""));
        }
        app
    }

    fn reload_prefs(&mut self) {
        let prefs = oliverdbg::windowset::read(&oliverdbg::windowset::default_path());
        if prefs.dock != self.prefs.dock {
            self.dock = build_dock(&prefs);
        }
        self.prefs = prefs;
    }

    fn set_disasm(&mut self, next: String, record: bool) {
        if record {
            let current = self.texts.get("disasm").cloned().unwrap_or_default();
            self.disasm_trail.go(&current, &next);
        }
        self.texts.insert("disasm".into(), next);
    }

    fn disasm_back(&mut self) -> String {
        let current = self.texts.get("disasm").cloned().unwrap_or_default();
        let Some(prev) = self.disasm_trail.back(&current) else {
            return "no earlier address".into();
        };
        self.set_disasm(prev.clone(), false);
        prev
    }

    fn disasm_forward(&mut self) -> String {
        let current = self.texts.get("disasm").cloned().unwrap_or_default();
        let Some(next) = self.disasm_trail.forward(&current) else {
            return "no later address".into();
        };
        self.set_disasm(next.clone(), false);
        next
    }

    fn num(&self, key: &str) -> u64 {
        if key == "follow" {
            self.nums.get(key).copied().unwrap_or(1)
        } else {
            self.nums.get(key).copied().unwrap_or(0)
        }
    }

    fn follow(&self) -> bool {
        self.num("follow") != 0
    }

    fn output_is_listed(&self) -> bool {
        !self.output.is_empty() && self.output == self.dbg.listed_text() && !self.dbg.listed_rows().is_empty()
    }

    fn note_stop(&mut self, stop: &StopInfo) {
        self.status = format_stop(stop);
        if let Some(line) = self.dbg.source_line(stop.rip) {
            self.status.push(' ');
            self.status.push_str(&line);
        }
        self.nums.insert("sel".into(), stop.rip);
        self.nums.insert("has_sel".into(), 1);
        if self.follow() && stop.rip != 0 {
            let text = self.dbg.loc(stop.rip);
            self.set_disasm(text.clone(), true);
            self.texts.insert("hex_at".into(), text);
        }
        if let Some(pid) = self.dbg.pid() {
            self.texts.insert("pid".into(), pid.to_string());
        }
    }

    fn run_cmd(&mut self, line: &str) -> String {
        let line = line.trim();
        if line.is_empty() {
            return String::new();
        }
        if self.cmd_history.last().map(String::as_str) != Some(line) {
            self.cmd_history.push(line.to_string());
            if self.cmd_history.len() > 64 {
                self.cmd_history.remove(0);
            }
        }
        self.cmd_browse = None;
        if line == "dialog open" {
            let args = self.texts.get("args").cloned().unwrap_or_default();
            let cwd = self.texts.get("cwd").cloned().unwrap_or_default();
            self.file_dialog = Some(FileDialog::start(self.start_dir(), args, cwd));
            self.proc_dialog = None;
            return "choose a program".into();
        }
        if line == "back" {
            let text = self.disasm_back();
            self.output = text.clone();
            return text;
        }
        if line == "fwd" {
            let text = self.disasm_forward();
            self.output = text.clone();
            return text;
        }
        if line == "dialog procs" {
            self.proc_dialog = Some(ProcDialog::load());
            self.file_dialog = None;
            return "choose a process".into();
        }
        if let Some(query) = dec_query(line) {
            return self.start_decompile(query);
        }
        let owned;
        let line = if line.eq_ignore_ascii_case("explain") && self.nums.get("has_sel").copied() == Some(1) {
            owned = format!("explain {:x}", self.num("sel"));
            owned.as_str()
        } else {
            line
        };
        match self.dbg.command(line) {
            Ok(text) => {
                self.reload_prefs();
                if text == "quit" {
                    self.quit = true;
                }
                self.output = text.clone();
                if self.dbg.is_running() {
                    self.status = "running".into();
                } else if let Some(stop) = self.dbg.stop() {
                    self.note_stop(&stop);
                }
                let head = line.split_whitespace().next().unwrap_or("");
                if matches!(
                    head.to_ascii_lowercase().as_str(),
                    "nproc" | "nextproc" | "pproc" | "prevproc" | "nref" | "nextref" | "pref" | "prevref"
                ) {
                    if let Some(addr) = text.split_whitespace().next().and_then(parse_hex) {
                        follow_disasm(self, addr);
                    }
                }
                if head.eq_ignore_ascii_case("traceview") {
                    if let Ok(rows) = self.dbg.registers() {
                        if let Some(rip) = rows.iter().find(|row| row.name == "rip") {
                            self.set_disasm(self.dbg.loc(rip.value), true);
                        }
                    }
                }
                text
            }
            Err(e) => {
                let text = e.to_string();
                self.output = text.clone();
                if self.dbg.pid().is_none() {
                    self.status = text.clone();
                }
                text
            }
        }
    }

    fn answer(&mut self, what: &str) -> serde_json::Value {
        let mut parts = what.split_whitespace();
        let name = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        let err = |msg: String| serde_json::json!({"error": msg});
        match name {
            "status" => {
                let rip = self.dbg.stop().map(|s| s.rip).unwrap_or(0);
                serde_json::json!({
                    "text": self.status,
                    "output": self.output,
                    "view": self.view_note,
                    "running": self.dbg.is_running(),
                    "rip": rip,
                    "listed": self.output_is_listed(),
                })
            }
            "disasm" => {
                let addr = rest.first().and_then(|s| parse_addr(&self.dbg, s)).unwrap_or(0);
                let count = rest.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(96).clamp(1, 512);
                match self.dbg.disasm(addr, count) {
                    Ok(rows) => serde_json::json!(rows
                        .iter()
                        .map(|row| serde_json::json!({
                            "addr": row.addr,
                            "bytes": row.bytes,
                            "text": row.text,
                            "comment": row.comment,
                            "source": row.source,
                            "label": row.label,
                            "branch": row.branch,
                            "mem": row.mem,
                            "next": row.next,
                            "is_bp": row.is_bp,
                            "is_ip": row.is_ip,
                            "hits": row.hits,
                            "proven": row.proven,
                            "bookmark": row.bookmark,
                            "class": row.class,
                            "gutter": row.gutter,
                        }))
                        .collect::<Vec<_>>()),
                    Err(e) => err(e.to_string()),
                }
            }
            "follow" => {
                let addr = rest.first().and_then(|s| parse_addr(&self.dbg, s)).unwrap_or(0);
                match self.dbg.follow_target(addr) {
                    Ok(Some(target)) => serde_json::json!({"target": target}),
                    Ok(None) => err("no follow target".into()),
                    Err(e) => err(e.to_string()),
                }
            }
            "insnprev" => {
                let addr = rest.first().and_then(|s| parse_addr(&self.dbg, s)).unwrap_or(0);
                match self.dbg.prev_insn(addr) {
                    Ok(Some(prev)) => serde_json::json!({"addr": prev}),
                    Ok(None) => err("no previous instruction".into()),
                    Err(e) => err(e.to_string()),
                }
            }
            "regs" => match self.dbg.registers() {
                Ok(rows) => serde_json::json!(rows
                    .iter()
                    .map(|row| serde_json::json!({
                        "name": row.name,
                        "text": row.text,
                        "value": row.value,
                        "changed": row.changed,
                    }))
                    .collect::<Vec<_>>()),
                Err(e) => err(e.to_string()),
            },
            "mem" => {
                let addr = rest.first().and_then(|s| parse_addr(&self.dbg, s)).unwrap_or(0);
                let len = rest.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(256).clamp(1, 4096);
                match self.dbg.read_mem(addr, len) {
                    Ok(bytes) => serde_json::json!({"base": addr, "bytes": bytes}),
                    Err(e) => err(e.to_string()),
                }
            }
            "stack" => match self.dbg.stack(24) {
                Ok(rows) => serde_json::json!(rows
                    .iter()
                    .map(|row| serde_json::json!({"addr": row.addr, "value": row.value, "symbol": row.symbol}))
                    .collect::<Vec<_>>()),
                Err(e) => err(e.to_string()),
            },
            "stackdecode" => serde_json::json!({"text": self.dbg.stack_decode()}),
            "log" => serde_json::json!(tail_vec(self.dbg.log(), 400)),
            "trace" => {
                let lines = self.dbg.trace_lines();
                let start = lines.len().saturating_sub(300);
                serde_json::json!(lines
                    .into_iter()
                    .enumerate()
                    .skip(start)
                    .map(|(index, line)| format!("{index}  {line}"))
                    .collect::<Vec<_>>())
            }
            "tracesel" => serde_json::json!(self.dbg.trace_selected()),
            "profile" => serde_json::json!({"text": self.dbg.profile()}),
            "bps" => serde_json::json!(self
                .dbg
                .breakpoints()
                .iter()
                .map(|bp| serde_json::json!({
                    "addr": bp.addr,
                    "kind": bp.kind,
                    "enabled": bp.enabled,
                    "condition": bp.condition,
                    "log": bp.log,
                    "hits": bp.hits,
                    "source": bp.source,
                }))
                .collect::<Vec<_>>()),
            "results" => serde_json::json!({
                "kind": self.dbg.listed_kind(),
                "text": self.dbg.listed_text(),
                "rows": self
                    .dbg
                    .listed_rows()
                    .iter()
                    .map(|row| serde_json::json!({"addr": row.addr, "text": row.text}))
                    .collect::<Vec<_>>(),
                "history": self
                    .dbg
                    .search_hist()
                    .iter()
                    .enumerate()
                    .map(|(i, item)| serde_json::json!({"n": i + 1, "name": item.name}))
                    .collect::<Vec<_>>(),
            }),
            "names" => {
                let filter = self.texts.get("names_filter").map(|s| s.as_str()).unwrap_or("");
                serde_json::json!(self
                    .dbg
                    .names(filter)
                    .iter()
                    .map(|row| serde_json::json!({
                        "addr": row.addr,
                        "module": row.module,
                        "name": row.name,
                    }))
                    .collect::<Vec<_>>())
            }
            "comments" => serde_json::json!(self
                .dbg
                .comment_rows()
                .iter()
                .map(|row| serde_json::json!({
                    "addr": row.addr,
                    "name": row.name,
                    "text": row.text,
                }))
                .collect::<Vec<_>>()),
            "switches" => serde_json::json!(self
                .dbg
                .switch_rows()
                .iter()
                .map(|row| serde_json::json!({
                    "addr": row.addr,
                    "name": row.name,
                    "cases": row.cases.len(),
                }))
                .collect::<Vec<_>>()),
            "cascades" => serde_json::json!(self
                .dbg
                .cascade_rows()
                .iter()
                .map(|row| serde_json::json!({
                    "addr": row.addr,
                    "name": row.name,
                    "cases": row.cases.len(),
                }))
                .collect::<Vec<_>>()),
            "loops" => serde_json::json!(self
                .dbg
                .loop_rows()
                .iter()
                .map(|row| serde_json::json!({
                    "addr": row.addr,
                    "name": row.name,
                    "end": row.end,
                    "depth": row.depth,
                    "var": row.var,
                }))
                .collect::<Vec<_>>()),
            "modules" => serde_json::json!(self
                .dbg
                .modules()
                .iter()
                .map(|m| serde_json::json!({"base": m.base, "end": m.end, "name": m.short()}))
                .collect::<Vec<_>>()),
            "maps" => {
                let rows: Vec<_> = self
                    .dbg
                    .maps()
                    .into_iter()
                    .take(800)
                    .map(|r| serde_json::json!({"start": r.start, "end": r.end, "perms": r.perms, "path": r.path}))
                    .collect();
                serde_json::json!(rows)
            }
            "threads" => serde_json::json!(self
                .dbg
                .threads()
                .iter()
                .map(|t| serde_json::json!({"tid": t.tid, "running": t.running, "current": t.current, "priority": t.priority, "nice": t.nice, "suspended": t.suspended, "held": t.held, "name": t.name, "fs_base": t.fs_base}))
                .collect::<Vec<_>>()),
            "hits" => {
                let width = self.dbg.scan_type().and_then(|t| t.width()).unwrap_or(4);
                let hits: Vec<_> = self
                    .dbg
                    .scan_hits()
                    .into_iter()
                    .take(200)
                    .map(|h| serde_json::json!({"addr": h.addr, "value": h.value}))
                    .collect();
                serde_json::json!({"hits": hits, "width": width})
            }
            "watches" => serde_json::json!(self
                .dbg
                .watches()
                .iter()
                .map(|(expr, value)| serde_json::json!({"expr": expr, "value": value}))
                .collect::<Vec<_>>()),
            "patches" => serde_json::json!(self
                .dbg
                .patches()
                .iter()
                .map(|p| {
                    let original = p.original.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                    let current = p.current.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                    serde_json::json!({"addr": p.addr, "original": original, "current": current})
                })
                .collect::<Vec<_>>()),
            "callstack" => match self.dbg.callstack() {
                Ok(rows) => serde_json::json!(rows
                    .iter()
                    .map(|row| serde_json::json!({"addr": row.addr, "via": row.via, "symbol": row.symbol}))
                    .collect::<Vec<_>>()),
                Err(e) => err(e.to_string()),
            },
            "decompile" => serde_json::json!({"text": self.dbg.last_decompile()}),
            "graph" => serde_json::json!({"text": self.dbg.last_graph()}),
            "explain" => {
                let addr = rest.first().and_then(|s| parse_addr(&self.dbg, s)).or_else(|| {
                    (self.nums.get("has_sel").copied() == Some(1)).then(|| self.num("sel"))
                });
                let result = match addr {
                    Some(addr) if addr != 0 => self.dbg.explain_at(addr),
                    _ => self.dbg.explain(),
                };
                match result {
                    Ok(text) => serde_json::json!({"text": text}),
                    Err(e) => err(e.to_string()),
                }
            }
            "source" => match self.dbg.source_pane() {
                Some(pane) => serde_json::json!({
                    "file": pane.file,
                    "path": pane.path,
                    "files": pane.files.iter().map(|file| serde_json::json!({
                        "name": file.name,
                        "path": file.path,
                    })).collect::<Vec<_>>(),
                    "rows": pane.rows.iter().map(|row| serde_json::json!({
                        "line": row.line,
                        "text": row.text,
                        "current": row.current,
                    })).collect::<Vec<_>>(),
                }),
                None => serde_json::json!({
                    "file": "",
                    "rows": [],
                    "files": [],
                    "note": self.dbg.source_note(),
                }),
            },
            "caps" => serde_json::json!(self
                .dbg
                .capabilities()
                .iter()
                .map(|(name, state)| serde_json::json!({"name": name, "state": state}))
                .collect::<Vec<_>>()),
            other => err(format!("unknown query {other}")),
        }
    }

    fn start_decompile(&mut self, query: &str) -> String {
        if self.dec_job.is_some() {
            return "already decompiling".into();
        }
        let req = match self.dbg.decompile_request(query) {
            Ok(req) => req,
            Err(e) => {
                let text = e.to_string();
                self.output = text.clone();
                self.status = text.clone();
                return text;
            }
        };
        if let Some(text) = &req.cached {
            self.output = text.clone();
            self.status = format!("decompiled {}", req.ghidra_query);
            return text.clone();
        }
        let (tx, rx) = mpsc::channel();
        let path = req.path.clone();
        let ghidra_query = req.ghidra_query.clone();
        let facts = req.facts.clone();
        let worker_query = ghidra_query.clone();
        std::thread::spawn(move || {
            let result = oliverdbg::decomp::decompile_file(&path, &worker_query, facts.as_deref());
            let _ = tx.send(result);
        });
        let msg = format!("decompiling {ghidra_query}");
        self.dbg.set_last_decompile(&msg);
        self.status = msg.clone();
        self.output = msg.clone();
        self.dec_job = Some(DecJob { req, rx });
        msg
    }

    fn take_decompile(&mut self) {
        let Some(job) = self.dec_job.as_ref() else {
            return;
        };
        let ready = match job.rx.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(oliverdbg::Error("decompiler stopped".into()))),
        };
        let Some(result) = ready else {
            return;
        };
        let job = self.dec_job.take().expect("job");
        if let Some(path) = &job.req.facts {
            let _ = std::fs::remove_file(path);
        }
        match result {
            Ok(dec) => {
                let name = dec.name.clone();
                let text = self.dbg.finish_decompile(&job.req, dec);
                self.output = text;
                self.status = format!("decompiled {name}");
            }
            Err(e) => {
                let text = e.to_string();
                self.dbg.set_last_decompile(&text);
                self.output = text.clone();
                self.status = text;
            }
        }
    }

    fn browse_commands(&mut self, ctx: &egui::Context) {
        let up = ctx.input(|i| i.key_pressed(egui::Key::ArrowUp));
        let down = ctx.input(|i| i.key_pressed(egui::Key::ArrowDown));
        if up && !self.cmd_history.is_empty() {
            if self.cmd_browse.is_none() {
                self.cmd_draft = self.texts.get("cmd").cloned().unwrap_or_default();
                self.cmd_browse = Some(self.cmd_history.len() - 1);
            } else if let Some(i) = self.cmd_browse {
                if i > 0 {
                    self.cmd_browse = Some(i - 1);
                }
            }
            if let Some(i) = self.cmd_browse {
                let line = self.cmd_history[i].clone();
                self.texts.insert("cmd".into(), line);
            }
        } else if down {
            if let Some(i) = self.cmd_browse {
                if i + 1 >= self.cmd_history.len() {
                    self.cmd_browse = None;
                    self.texts.insert("cmd".into(), std::mem::take(&mut self.cmd_draft));
                } else {
                    self.cmd_browse = Some(i + 1);
                    let line = self.cmd_history[i + 1].clone();
                    self.texts.insert("cmd".into(), line);
                }
            }
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        self.take_decompile();
        let decompiling = self.dec_job.is_some();
        if self.dbg.is_running() && !decompiling {
            match self.dbg.poll() {
                Ok(Some(stop)) => self.note_stop(&stop),
                Ok(None) => self.status = "running".into(),
                Err(e) => {
                    if !self.dbg.is_running() {
                        if let Some(stop) = self.dbg.stop() {
                            self.note_stop(&stop);
                        }
                        self.output = e.to_string();
                    }
                    self.status = e.to_string();
                }
            }
            let _ = self.dbg.apply_freezes();
        }
        let wait = if self.dbg.animating() {
            80
        } else if self.dbg.is_running() || self.loader.busy() || self.dec_job.is_some() {
            30
        } else {
            300
        };
        ctx.request_repaint_after(Duration::from_millis(wait));
    }

    fn call_fn(&mut self, ui: &mut egui::Ui, f: extern "C" fn(*const ViewApi)) -> bool {
        let user = self as *mut App as *mut std::ffi::c_void;
        let api = make_api(user);
        let panicked = {
            let _guard = UiGuard::push(ui);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&api))).is_err()
        };
        if panicked {
            self.status = "view panicked. the debug session is still attached".into();
        }
        panicked
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        let Some(f) = self.loader.table.as_ref().map(|t| t.toolbar) else {
            ui.label(RichText::new(&self.view_note).monospace());
            return;
        };
        self.call_fn(ui, f);
    }

    fn bottom(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.loader.table.as_ref().map(|t| t.bottom) else {
            ui.label("command line arrives with the view");
            return;
        };
        self.call_fn(ui, f);
    }

    fn draw_tab(&mut self, ui: &mut egui::Ui, name: &str) {
        let Some(f) = self.loader.table.as_ref().map(|t| t.tab) else {
            ui.label(RichText::new(&self.view_note).monospace());
            return;
        };
        let c_name = match CString::new(name) {
            Ok(c) => c,
            Err(_) => return,
        };
        let user = self as *mut App as *mut std::ffi::c_void;
        let api = make_api(user);
        let panicked = {
            let _guard = UiGuard::push(ui);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&api, c_name.as_ptr())))
                .is_err()
        };
        if panicked {
            self.status = "view panicked. the debug session is still attached".into();
        }
    }

    fn call_keys(&mut self) {
        let Some(f) = self.loader.table.as_ref().map(|t| t.keys) else {
            return;
        };
        let user = self as *mut App as *mut std::ffi::c_void;
        let api = make_api(user);
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&api))).is_err() {
            self.status = "view panicked. the debug session is still attached".into();
        }
    }
}

fn tail_vec(mut lines: Vec<String>, keep: usize) -> Vec<String> {
    if lines.len() > keep {
        lines.split_off(lines.len() - keep)
    } else {
        lines
    }
}

fn format_stop(stop: &StopInfo) -> String {
    let why = match &stop.reason {
        StopReason::Entry => "entry".to_string(),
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
    };
    format!(
        "pid {} tid {} rip {:#x} {why}",
        stop.pid, stop.tid, stop.rip
    )
}

struct FileDialog {
    dir: PathBuf,
    filter: String,
    selected: Option<PathBuf>,
    error: String,
    args: String,
    cwd: String,
}

struct DirRow {
    name: String,
    path: PathBuf,
    dir: bool,
}

impl FileDialog {
    fn start(dir: PathBuf, args: String, cwd: String) -> Self {
        Self {
            dir,
            filter: String::new(),
            selected: None,
            error: String::new(),
            args,
            cwd,
        }
    }

    fn rows(&self) -> Vec<DirRow> {
        let mut rows = Vec::new();
        let filter = self.filter.to_lowercase();
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return rows;
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && filter.is_empty() {
                continue;
            }
            if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                continue;
            }
            let path = ent.path();
            let dir = ent.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
            rows.push(DirRow { name, path, dir });
        }
        rows.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
        rows
    }
}

struct ProcRow {
    pid: i32,
    comm: String,
    cmd: String,
}

struct ProcDialog {
    rows: Vec<ProcRow>,
    filter: String,
    selected: Option<i32>,
}

impl ProcDialog {
    fn load() -> Self {
        Self {
            rows: list_processes(),
            filter: String::new(),
            selected: None,
        }
    }
}

fn list_processes() -> Vec<ProcRow> {
    let mut rows = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return rows;
    };
    for ent in dir.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
        let cmd = cmd.trim().to_string();
        if comm.is_empty() && cmd.is_empty() {
            continue;
        }
        rows.push(ProcRow { pid, comm, cmd });
    }
    rows.sort_by(|a, b| b.cmd.is_empty().cmp(&a.cmd.is_empty()).then(a.pid.cmp(&b.pid)));
    rows
}

impl App {
    fn start_dir(&self) -> PathBuf {
        let typed = self.texts.get("path").cloned().unwrap_or_default();
        let path = PathBuf::from(typed);
        if path.is_dir() {
            return path;
        }
        if let Some(parent) = path.parent() {
            if parent.is_dir() {
                return parent.to_path_buf();
            }
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/home"))
    }

    fn file_window(&mut self, ctx: &egui::Context) {
        let mut dialog = match self.file_dialog.take() {
            Some(dialog) => dialog,
            None => return,
        };
        let mut keep = true;
        let mut cancel = false;
        let mut chosen: Option<PathBuf> = None;
        egui::Window::new("Open program")
            .open(&mut keep)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Up").clicked() {
                        if let Some(parent) = dialog.dir.parent() {
                            dialog.dir = parent.to_path_buf();
                            dialog.selected = None;
                            dialog.error.clear();
                        }
                    }
                    ui.label(RichText::new(dialog.dir.display().to_string()).monospace());
                });
                ui.horizontal(|ui| {
                    ui.label("filter");
                    ui.add(TextEdit::singleline(&mut dialog.filter).desired_width(180.0).hint_text("name"));
                });
                ui.horizontal(|ui| {
                    ui.label("arguments");
                    ui.add(TextEdit::singleline(&mut dialog.args).desired_width(360.0).hint_text("arguments"));
                });
                ui.horizontal(|ui| {
                    ui.label("directory");
                    ui.add(TextEdit::singleline(&mut dialog.cwd).desired_width(360.0).hint_text("working directory"));
                });
                if !dialog.error.is_empty() {
                    ui.label(RichText::new(&dialog.error).color(Color32::from_rgb(220, 96, 86)));
                }
                egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                    let rows = dialog.rows();
                    if rows.is_empty() {
                        ui.label("empty");
                    }
                    for row in rows {
                        let mark = if row.dir { "dir  " } else { "file " };
                        let text = format!("{mark}{}", row.name);
                        let on = dialog.selected.as_ref() == Some(&row.path);
                        let resp = ui.selectable_label(on, RichText::new(text).monospace());
                        if resp.double_clicked() {
                            if row.dir {
                                dialog.dir = row.path.clone();
                                dialog.selected = None;
                            } else {
                                chosen = Some(row.path.clone());
                            }
                        } else if resp.clicked() {
                            dialog.selected = Some(row.path.clone());
                        }
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Open").clicked() {
                        if let Some(path) = dialog.selected.clone() {
                            if path.is_dir() {
                                dialog.dir = path;
                                dialog.selected = None;
                            } else {
                                chosen = Some(path);
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            keep = false;
        }
        if let Some(path) = chosen {
            let shown = path.display().to_string();
            self.texts.insert("path".into(), shown.clone());
            self.texts.insert("args".into(), dialog.args.clone());
            self.texts.insert("cwd".into(), dialog.cwd.clone());
            self.run_cmd(&launch_command(&shown, &dialog.args, &dialog.cwd));
            self.file_dialog = None;
        } else if keep {
            self.file_dialog = Some(dialog);
        }
    }

    fn proc_window(&mut self, ctx: &egui::Context) {
        let mut dialog = match self.proc_dialog.take() {
            Some(dialog) => dialog,
            None => return,
        };
        let mut keep = true;
        let mut cancel = false;
        let mut attach: Option<i32> = None;
        let self_pid = std::process::id() as i32;
        egui::Window::new("Attach to process")
            .open(&mut keep)
            .resizable(true)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("filter");
                    ui.add(TextEdit::singleline(&mut dialog.filter).desired_width(220.0).hint_text("name or pid"));
                    if ui.button("Refresh").clicked() {
                        dialog.rows = list_processes();
                    }
                });
                ui.label("Attaching to a process that is not a child of OliverDBG needs kernel.yama.ptrace_scope=0.");
                let filter = dialog.filter.to_lowercase();
                egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                    for row in &dialog.rows {
                        let hay = format!("{} {} {}", row.pid, row.comm, row.cmd).to_lowercase();
                        if !filter.is_empty() && !hay.contains(&filter) {
                            continue;
                        }
                        let cmd = if row.cmd.is_empty() { row.comm.clone() } else { row.cmd.clone() };
                        let cmd: String = cmd.chars().take(140).collect();
                        let text = format!("{:>7}  {:<16} {cmd}", row.pid, row.comm);
                        let mine = row.pid == self_pid;
                        let color = if mine {
                            Color32::from_rgb(140, 140, 130)
                        } else {
                            Color32::from_rgb(210, 210, 204)
                        };
                        let resp = ui.selectable_label(dialog.selected == Some(row.pid), RichText::new(text).monospace().color(color));
                        if resp.double_clicked() && !mine {
                            attach = Some(row.pid);
                        } else if resp.clicked() && !mine {
                            dialog.selected = Some(row.pid);
                        }
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Attach").clicked() {
                        attach = dialog.selected;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            keep = false;
        }
        if let Some(pid) = attach {
            self.texts.insert("pid".into(), pid.to_string());
            self.run_cmd(&format!("attach {pid}"));
            self.proc_dialog = None;
        } else if keep {
            self.proc_dialog = Some(dialog);
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.reload_prefs();
        apply_style(ctx, &self.prefs);
        if let Some(note) = self.loader.tick() {
            self.view_note = note;
        }
        self.poll(ctx);
        let focused = ctx.memory(|m| m.has_focus(field_id("cmd")));
        self.nums.insert("cmd_focus".into(), u64::from(focused));
        if focused {
            self.browse_commands(ctx);
        }
        let _ctx = CtxGuard::set(ctx);
        if !focused {
            self.call_keys();
        }
        if self.quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let _ctx = CtxGuard::set(ui.ctx());
        egui::Panel::top("bar").show(ui, |ui| self.toolbar(ui));
        egui::Panel::bottom("cmd").show(ui, |ui| self.bottom(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            let mut dock = std::mem::replace(&mut self.dock, DockState::new(vec![Tab::Disasm]));
            DockArea::new(&mut dock).show_inside(ui, self);
            self.dock = dock;
        });
        let ctx = ui.ctx().clone();
        self.file_window(&ctx);
        self.proc_window(&ctx);
    }
}

impl TabViewer for App {
    type Tab = Tab;

    fn id(&mut self, tab: &mut Self::Tab) -> Id {
        Id::unique(tab.title())
    }

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        tab.title().into()
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Self::Tab) {
        let name = tab.title();
        self.draw_tab(ui, name);
    }

    fn is_closeable(&self, _tab: &Self::Tab) -> bool {
        false
    }
}
