use crate::error::{err, Result, MAX_CSTR};
use libloading::Library;
use std::os::raw::{c_char, c_void};
use std::path::Path;

pub const ABI: u64 = 1;
pub const EVENT_STOP: i32 = 1;
pub const EVENT_EXIT: i32 = 2;

#[repr(C)]
pub struct GbdHost {
    pub abi: u64,
    pub ctx: *mut c_void,
    pub log: extern "C" fn(*mut c_void, *const c_char) -> i32,
    pub read_mem: extern "C" fn(*mut c_void, u64, *mut u8, usize) -> i32,
    pub write_mem: extern "C" fn(*mut c_void, u64, *const u8, usize) -> i32,
    pub get_reg: extern "C" fn(*mut c_void, *const c_char, *mut u64) -> i32,
    pub set_reg: extern "C" fn(*mut c_void, *const c_char, u64) -> i32,
    pub set_soft_bp: extern "C" fn(*mut c_void, u64) -> i32,
    pub remove_bp: extern "C" fn(*mut c_void, u64) -> i32,
    pub eval: extern "C" fn(*mut c_void, *const c_char, *mut u64) -> i32,
    pub set_comment: extern "C" fn(*mut c_void, u64, *const c_char) -> i32,
    pub set_label: extern "C" fn(*mut c_void, u64, *const c_char) -> i32,
}

#[repr(C)]
struct GbdPlugin {
    abi: u64,
    name: *const c_char,
    provides: *const c_char,
    init: Option<extern "C" fn(*const GbdHost) -> i32>,
    on_event: Option<extern "C" fn(*const GbdHost, i32, u64)>,
    command: Option<extern "C" fn(*const GbdHost, *const c_char, *mut c_char, usize) -> i32>,
    shutdown: Option<extern "C" fn(*const GbdHost)>,
}

pub struct LoadedPlugin {
    pub name: String,
    pub provides: Vec<String>,
    pub enabled: bool,
    pub on_event: Option<extern "C" fn(*const GbdHost, i32, u64)>,
    pub command: Option<extern "C" fn(*const GbdHost, *const c_char, *mut c_char, usize) -> i32>,
    pub shutdown: Option<extern "C" fn(*const GbdHost)>,
    _lib: Library,
}

pub struct OpenPlugin {
    pub plugin: LoadedPlugin,
    pub init: Option<extern "C" fn(*const GbdHost) -> i32>,
}

pub fn open(path: &Path) -> Result<OpenPlugin> {
    if !path.is_file() {
        return Err(err(format!("plugin not found: {}", path.display())));
    }
    // SAFETY: the user named this cdylib. We look up `oliver_plugin`, read the
    // table it returns, and refuse to keep any callback when the ABI does not
    // match. A matching plugin runs in-process with this process's privileges.
    // The function pointers stay valid for the life of `_lib`, which is dropped
    // last because it is the last field.
    let lib = unsafe { Library::new(path) }.map_err(|e| err(format!("load plugin: {e}")))?;
    let sym: libloading::Symbol<unsafe extern "C" fn() -> *const GbdPlugin> =
        unsafe { lib.get(b"oliver_plugin\0") }
            .map_err(|e| err(format!("plugin has no oliver_plugin symbol: {e}")))?;
    let table = unsafe { sym() };
    if table.is_null() {
        return Err(err("oliver_plugin returned null"));
    }
    let abi = unsafe { (*table).abi };
    if abi != ABI {
        return Err(err(format!(
            "plugin ABI is {abi}, this debugger speaks ABI {ABI}. Init was not called."
        )));
    }
    let name = unsafe { read_cstr((*table).name) }.unwrap_or_else(|| "plugin".into());
    let provides = unsafe { read_cstr((*table).provides) }
        .unwrap_or_default()
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    Ok(OpenPlugin {
        init: unsafe { (*table).init },
        plugin: LoadedPlugin {
            name,
            provides,
            enabled: true,
            on_event: unsafe { (*table).on_event },
            command: unsafe { (*table).command },
            shutdown: unsafe { (*table).shutdown },
            _lib: lib,
        },
    })
}

/// SAFETY: `ptr` is null or readable. The scan stops at the first NUL or at
/// MAX_CSTR, so a missing terminator cannot walk off the end of that window.
pub unsafe fn read_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut n = 0;
    while n < MAX_CSTR {
        if unsafe { *ptr.add(n) } == 0 {
            break;
        }
        n += 1;
    }
    if n == MAX_CSTR {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, n) };
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}
