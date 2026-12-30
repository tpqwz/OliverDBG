#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::Target;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod unsupported;
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub use unsupported::Target;

#[derive(Clone, Debug)]
pub struct HwSlot {
    pub addr: u64,
    pub cond: u8,
    pub len: u8,
}

#[derive(Clone, Debug)]
pub struct RawStop {
    pub tid: i32,
    pub kind: RawKind,
}

#[derive(Clone, Debug)]
pub enum RawKind {
    Signal(i32),
    Exec,
    Interrupt,
    Exited(i32),
    Signaled(i32),
    NewThread,
    /// `PTRACE_EVENT_EXIT`. The thread is still alive. `code` is its exit status.
    ThreadExit { code: i32 },
    /// `PTRACE_EVENT_FORK`. `tid` is the new child.
    Fork,
    /// Fork collected under the parent. `tid` is the parent and the value is the child.
    Child(i32),
}
