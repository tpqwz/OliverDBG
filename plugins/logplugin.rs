//! Example plugin. Build is done by the crate build.rs. It logs every stop
//! and handles the command `hello`.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};

const GBD_EVENT_STOP: c_int = 1;

#[repr(C)]
struct GbdHost {
    abi: u64,
    ctx: *mut c_void,
    log: extern "C" fn(*mut c_void, *const c_char) -> c_int,
    read_mem: extern "C" fn(*mut c_void, u64, *mut u8, usize) -> c_int,
    write_mem: extern "C" fn(*mut c_void, u64, *const u8, usize) -> c_int,
    get_reg: extern "C" fn(*mut c_void, *const c_char, *mut u64) -> c_int,
    set_reg: extern "C" fn(*mut c_void, *const c_char, u64) -> c_int,
    set_soft_bp: extern "C" fn(*mut c_void, u64) -> c_int,
    remove_bp: extern "C" fn(*mut c_void, u64) -> c_int,
    eval: extern "C" fn(*mut c_void, *const c_char, *mut u64) -> c_int,
    set_comment: extern "C" fn(*mut c_void, u64, *const c_char) -> c_int,
    set_label: extern "C" fn(*mut c_void, u64, *const c_char) -> c_int,
}

#[repr(C)]
struct GbdPlugin {
    abi: u64,
    name: *const c_char,
    provides: *const c_char,
    init: Option<extern "C" fn(*const GbdHost) -> c_int>,
    on_event: Option<extern "C" fn(*const GbdHost, c_int, u64)>,
    command: Option<
        extern "C" fn(*const GbdHost, *const c_char, *mut c_char, usize) -> c_int,
    >,
    shutdown: Option<extern "C" fn(*const GbdHost)>,
}

// SAFETY: this value is immutable. The pointers address static NUL-terminated
// strings. The debugger reads them after the library is loaded.
unsafe impl Sync for GbdPlugin {}

extern "C" fn on_event(host: *const GbdHost, event: c_int, addr: u64) {
    if host.is_null() || event != GBD_EVENT_STOP {
        return;
    }
    let msg = CString::new(format!("logplugin stop at {addr:#x}")).unwrap();
    unsafe { ((*host).log)((*host).ctx, msg.as_ptr()) };
}

extern "C" fn command(
    _host: *const GbdHost,
    line: *const c_char,
    out: *mut c_char,
    out_len: usize,
) -> c_int {
    if line.is_null() || out.is_null() || out_len == 0 {
        return 0;
    }
    let text = unsafe { CStr::from_ptr(line) }.to_string_lossy();
    if text.trim() != "hello" {
        return 0;
    }
    let reply = b"hello from logplugin";
    let n = reply.len().min(out_len - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(reply.as_ptr(), out as *mut u8, n);
        *out.add(n) = 0;
    }
    1
}

static NAME: &[u8] = b"logplugin\0";
static PROVIDES: &[u8] = b"example.hello\0";

#[no_mangle]
pub extern "C" fn oliver_plugin() -> *const GbdPlugin {
    static PLUGIN: GbdPlugin = GbdPlugin {
        abi: 1,
        name: NAME.as_ptr() as *const c_char,
        provides: PROVIDES.as_ptr() as *const c_char,
        init: None,
        on_event: Some(on_event),
        command: Some(command),
        shutdown: None,
    };
    &PLUGIN
}
