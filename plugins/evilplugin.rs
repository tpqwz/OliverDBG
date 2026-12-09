//! Wrong ABI. The debugger must not call init.

use std::os::raw::{c_char, c_int, c_void};

#[repr(C)]
struct GbdHost {
    _priv: *mut c_void,
}

#[repr(C)]
struct GbdPlugin {
    abi: u64,
    name: *const c_char,
    provides: *const c_char,
    init: Option<extern "C" fn(*const GbdHost) -> c_int>,
    on_event: Option<extern "C" fn(*const GbdHost, c_int, u64)>,
    command: Option<extern "C" fn(*const GbdHost, *const c_char, *mut c_char, usize) -> c_int>,
    shutdown: Option<extern "C" fn(*const GbdHost)>,
}

// SAFETY: immutable. `name` points at a static string. `provides` is null.
unsafe impl Sync for GbdPlugin {}

extern "C" fn init(_host: *const GbdHost) -> c_int {
    let _ = std::fs::write("/tmp/oliverdbg-evil-plugin-ran", b"called");
    0
}

static NAME: &[u8] = b"evil\0";

#[no_mangle]
pub extern "C" fn oliver_plugin() -> *const GbdPlugin {
    static PLUGIN: GbdPlugin = GbdPlugin {
        abi: 999,
        name: NAME.as_ptr() as *const c_char,
        provides: std::ptr::null(),
        init: Some(init),
        on_event: None,
        command: None,
        shutdown: None,
    };
    &PLUGIN
}
