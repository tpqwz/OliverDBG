use super::{HwSlot, RawKind, RawStop};
use crate::error::{err, Result, MAX_READ};
use crate::model::{parse_map_line, Region, RegSet};
use nix::errno::Errno;
use nix::sys::ptrace::{self, Options};
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, ForkResult, Pid};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::path::{Path, PathBuf};

const DR_BASE: u64 = 848;
const EVENT_STOP: i32 = 128;

/// How a thread was last resumed.
#[derive(Clone, Copy)]
enum Resumed {
    Cont(Option<i32>),
    Step,
}

pub struct Target {
    pid: i32,
    mem: i32,
    current: i32,
    /// tid -> currently running
    threads: HashMap<i32, bool>,
    resumed: HashMap<i32, Resumed>,
    /// Threads with a SIGSTOP from `interrupt_one` that has not arrived.
    stopping: HashSet<i32>,
    /// Threads that stopped for another reason before that SIGSTOP arrived.
    /// It is still queued and would surface on the next resume.
    stale_stops: HashSet<i32>,
    opts: Options,
    hw: Vec<HwSlot>,
    gadget: Option<u64>,
    notes: Vec<String>,
    kill_on_drop: bool,
    break_on_thread: bool,
    break_on_thread_exit: bool,
    follow_fork: bool,
    keep_children: bool,
    children: Vec<i32>,
    /// Thread-group ids still traced after `pid` switches to a fork child.
    extra: Vec<i32>,
    /// Fork and vfork children kept traced without treating them as threads of `pid`.
    foreign: HashMap<i32, bool>,
    /// Threads the user suspended. `cont_all` leaves them stopped.
    held: HashSet<i32>,
    /// A core dump. Live ptrace methods refuse while this is set.
    core: Option<crate::corefile::Image>,
}

impl Target {
    pub fn launch(path: &Path, args: &[String], cwd: Option<&Path>) -> Result<Self> {
        let exec_path = exec_file(path)?;
        let file = CString::new(exec_path.as_os_str().as_encoded_bytes())
            .map_err(|_| err("path contains a NUL"))?;
        let mut owned = Vec::new();
        owned.push(file);
        for a in args {
            owned.push(CString::new(a.as_str()).map_err(|_| err("argument contains a NUL"))?);
        }
        let mut argv: Vec<*const c_char> = owned.iter().map(|s| s.as_ptr()).collect();
        argv.push(std::ptr::null());
        let cwd_c = match cwd {
            Some(dir) => Some(
                CString::new(dir.as_os_str().as_encoded_bytes())
                    .map_err(|_| err("working directory contains a NUL"))?,
            ),
            None => None,
        };

        // SAFETY: the child calls only ptrace traceme, prctl, chdir, execvp, and _exit.
        // Those are the async-signal-safe calls allowed before exec. The argument
        // vector and the working directory were built in the parent.
        let forked = unsafe { fork() }.map_err(|e| err(format!("fork: {e}")))?;
        let child = match forked {
            ForkResult::Child => {
                let _ = ptrace::traceme();
                unsafe {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
                    if let Some(dir) = cwd_c.as_ref() {
                        if libc::chdir(dir.as_ptr()) != 0 {
                            libc::_exit(126);
                        }
                    }
                    libc::execvp(owned[0].as_ptr(), argv.as_ptr());
                    libc::_exit(127);
                }
            }
            ForkResult::Parent { child } => child,
        };
        let status = waitpid(child, None).map_err(|e| err(format!("wait after launch: {e}")))?;
        match status {
            WaitStatus::Exited(_, code) => {
                return Err(err(format!(
                    "process exited during startup (code {code}). The file may not be executable."
                )));
            }
            WaitStatus::Signaled(_, sig, _) => {
                return Err(err(format!("process died during startup ({sig})")));
            }
            WaitStatus::Stopped(_, _) | WaitStatus::PtraceEvent(_, _, _) => {}
            other => return Err(err(format!("unexpected startup stop: {other:?}"))),
        }
        let mut target = Self::from_stopped(child.as_raw())?;
        target.notes.push(format!("launched pid {}", target.pid));
        Ok(target)
    }

    pub fn attach(pid: i32) -> Result<Self> {
        ptrace::attach(Pid::from_raw(pid)).map_err(ptrace_hint)?;
        let status = waitpid(Pid::from_raw(pid), None).map_err(|e| err(format!("wait after attach: {e}")))?;
        if !matches!(status, WaitStatus::Stopped(_, _) | WaitStatus::PtraceEvent(_, _, _)) {
            return Err(err(format!("attach did not stop the process ({status:?})")));
        }
        let mut target = Self::from_stopped(pid)?;
        target.seize_threads()?;
        target.notes.push(format!("attached pid {pid}"));
        Ok(target)
    }

    fn from_stopped(pid: i32) -> Result<Self> {
        let opts = Options::PTRACE_O_TRACECLONE
            | Options::PTRACE_O_TRACEFORK
            | Options::PTRACE_O_TRACEVFORK
            | Options::PTRACE_O_TRACEEXEC
            | Options::PTRACE_O_TRACEEXIT
            | Options::PTRACE_O_EXITKILL;
        ptrace::setoptions(Pid::from_raw(pid), opts).map_err(|e| err(format!("setoptions: {e}")))?;
        let mem_path = CString::new(format!("/proc/{pid}/mem")).unwrap();
        // SAFETY: the path is a NUL-terminated string we just built. O_CLOEXEC
        // keeps the debuggee memory fd out of any later exec in this process.
        let mem = unsafe { libc::open(mem_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if mem < 0 {
            return Err(err(format!(
                "open /proc/{pid}/mem: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut threads = HashMap::new();
        threads.insert(pid, false);
        Ok(Self {
            pid,
            mem,
            current: pid,
            threads,
            resumed: HashMap::new(),
            stopping: HashSet::new(),
            stale_stops: HashSet::new(),
            opts,
            hw: Vec::new(),
            gadget: None,
            notes: Vec::new(),
            kill_on_drop: true,
            break_on_thread: false,
            break_on_thread_exit: false,
            follow_fork: false,
            keep_children: false,
            children: Vec::new(),
            extra: Vec::new(),
            foreign: HashMap::new(),
            held: HashSet::new(),
            core: None,
        })
    }

    pub fn open_core(path: &Path) -> Result<Self> {
        let image = crate::corefile::Image::open(path)?;
        let pid = image.pid;
        let mut threads = HashMap::new();
        for thread in &image.threads {
            threads.insert(thread.tid, false);
        }
        let current = image.threads[0].tid;
        let signal = image.signal;
        let fault = image.fault;
        let mut target = Self {
            pid,
            mem: -1,
            current,
            threads,
            resumed: HashMap::new(),
            stopping: HashSet::new(),
            stale_stops: HashSet::new(),
            opts: Options::empty(),
            hw: Vec::new(),
            gadget: None,
            notes: Vec::new(),
            kill_on_drop: false,
            break_on_thread: false,
            break_on_thread_exit: false,
            follow_fork: false,
            keep_children: false,
            children: Vec::new(),
            extra: Vec::new(),
            foreign: HashMap::new(),
            held: HashSet::new(),
            core: Some(image),
        };
        let fault_text = if fault != 0 {
            format!(" fault {fault:#x}")
        } else {
            String::new()
        };
        target.notes.push(format!(
            "core {} signal {signal}{fault_text}",
            path.display()
        ));
        Ok(target)
    }

    pub fn is_core(&self) -> bool {
        self.core.is_some()
    }

    pub fn core_signal(&self) -> Option<i32> {
        self.core.as_ref().map(|image| image.signal)
    }

    pub fn core_program(&self) -> Option<PathBuf> {
        self.core.as_ref().and_then(|image| image.program.clone())
    }

    pub fn core_name(&self, tid: i32) -> Option<String> {
        let image = self.core.as_ref()?;
        if image.thread(tid).is_some() && !image.name.is_empty() {
            Some(image.name.clone())
        } else {
            None
        }
    }

    fn need_live(&self) -> Result<()> {
        if self.core.is_some() {
            Err(err("core dump is read-only"))
        } else {
            Ok(())
        }
    }

    fn seize_threads(&mut self) -> Result<()> {
        let dir = format!("/proc/{}/task", self.pid);
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        for ent in rd.flatten() {
            let Ok(tid) = ent.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if self.threads.contains_key(&tid) {
                continue;
            }
            match ptrace::attach(Pid::from_raw(tid)) {
                Ok(()) => {
                    let _ = waitpid(Pid::from_raw(tid), None);
                    let _ = ptrace::setoptions(Pid::from_raw(tid), self.opts);
                    self.threads.insert(tid, false);
                }
                Err(Errno::EPERM) => {
                    self.threads.insert(tid, false);
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    pub fn pid(&self) -> i32 { self.pid }
    pub fn current(&self) -> i32 { self.current }
    pub fn set_current(&mut self, tid: i32) -> Result<()> {
        if !self.threads.contains_key(&tid) && !self.foreign.contains_key(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        self.current = tid;
        Ok(())
    }
    pub fn thread_ids(&self) -> Vec<i32> {
        let mut v: Vec<i32> = self.threads.keys().copied().collect();
        v.sort();
        v
    }
    /// Threads of this process, plus vfork children that are traced beside it.
    pub fn traced_ids(&self) -> Vec<i32> {
        let mut v = self.thread_ids();
        v.extend(self.foreign.keys().copied());
        v.sort();
        v.dedup();
        v
    }
    pub fn is_running(&self, tid: i32) -> bool {
        self.threads
            .get(&tid)
            .or_else(|| self.foreign.get(&tid))
            .copied()
            .unwrap_or(false)
    }
    pub fn is_held(&self, tid: i32) -> bool {
        self.held.contains(&tid)
    }
    pub fn set_held(&mut self, tid: i32, held: bool) -> Result<()> {
        self.need_live()?;
        if !self.threads.contains_key(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        if held {
            self.held.insert(tid);
        } else {
            self.held.remove(&tid);
        }
        Ok(())
    }
    /// Set one stopped thread's name. `/proc/.../comm` rejects a write from
    /// another process, so the thread runs `prctl(PR_SET_NAME)` itself.
    pub fn set_comm(&mut self, tid: i32, name: &str) -> Result<()> {
        self.need_live()?;
        if !self.threads.contains_key(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        if self.is_running(tid) {
            return Err(err(format!("thread {tid} is running")));
        }
        let previous = self.current;
        self.current = tid;
        let finished = self.leave_syscall(tid).and_then(|()| self.write_comm(tid, name));
        if self.threads.contains_key(&previous) {
            self.current = previous;
        }
        finished
    }
    fn write_comm(&mut self, tid: i32, name: &str) -> Result<()> {
        let raw = ptrace::getregs(Pid::from_raw(tid)).map_err(|e| err(format!("getregs {tid}: {e}")))?;
        // Stay below the 128-byte red zone.
        let addr = raw.rsp.wrapping_sub(160);
        let mut saved = [0u8; 16];
        self.read_mem(addr, &mut saved)?;
        let mut bytes = [0u8; 16];
        let copy = name.as_bytes();
        bytes[..copy.len()].copy_from_slice(copy);
        self.write_mem(addr, &bytes)?;
        let result = self.remote_syscall(libc::SYS_prctl as u64, [libc::PR_SET_NAME as u64, addr, 0, 0, 0, 0]);
        let restored = self.write_mem(addr, &saved);
        result?;
        restored
    }
    /// End one stopped thread with `exit`. The thread-group leader stays
    /// while other threads are alive, because its exit is reported as the process.
    pub fn exit_thread(&mut self, tid: i32) -> Result<()> {
        self.need_live()?;
        if !self.threads.contains_key(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        if self.threads.len() < 2 {
            return Err(err("last thread. use kill"));
        }
        if tid == self.pid {
            return Err(err("cannot end the thread-group leader while other threads are alive"));
        }
        if self.is_running(tid) {
            return Err(err(format!("thread {tid} is running")));
        }
        let previous = self.current;
        self.current = tid;
        let finished = self.leave_syscall(tid).and_then(|()| self.run_exit(tid));
        if self.threads.contains_key(&previous) {
            self.current = previous;
        } else if let Some(&next) = self.threads.keys().next() {
            self.current = next;
        }
        finished
    }
    fn leave_syscall(&mut self, tid: i32) -> Result<()> {
        for _ in 0..8 {
            if !in_syscall(self.pid, tid) {
                return Ok(());
            }
            // A single step of a thread inside a syscall finishes that syscall.
            self.step_one(tid)?;
            self.wait_tid_stop(tid)?;
        }
        if in_syscall(self.pid, tid) {
            return Err(err(format!("thread {tid} is still in a syscall")));
        }
        Ok(())
    }
    fn run_exit(&mut self, tid: i32) -> Result<()> {
        let gadget = self.syscall_gadget()?;
        let mut raw = ptrace::getregs(Pid::from_raw(tid)).map_err(|e| err(format!("getregs {tid}: {e}")))?;
        raw.rip = gadget;
        raw.rax = libc::SYS_exit as u64;
        raw.rdi = 0;
        ptrace::setregs(Pid::from_raw(tid), raw).map_err(|e| err(format!("setregs {tid}: {e}")))?;
        let _ = self.clear_dr6(tid);
        self.step_one(tid)?;
        for _ in 0..200 {
            match self.wait(true)? {
                Some(RawStop {
                    tid: stopped,
                    kind: RawKind::ThreadExit { .. },
                }) if stopped == tid => {
                    self.cont_tid(tid, None)?;
                }
                Some(other) => {
                    return Err(err(format!(
                        "ending thread {tid} stopped thread {} instead",
                        other.tid
                    )));
                }
                None => {}
            }
            if !self.threads.contains_key(&tid) {
                self.held.remove(&tid);
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Err(err(format!("thread {tid} did not exit")))
    }
    fn wait_tid_stop(&mut self, tid: i32) -> Result<()> {
        for _ in 0..500 {
            match self.wait(true)? {
                Some(stop) if stop.tid == tid => return Ok(()),
                Some(other) => {
                    return Err(err(format!(
                        "thread {tid} step stopped thread {} instead",
                        other.tid
                    )));
                }
                None => std::thread::sleep(std::time::Duration::from_millis(2)),
            }
        }
        Err(err(format!("thread {tid} did not stop")))
    }
    pub fn all_stopped(&self) -> bool {
        self.threads.values().all(|running| !running) && self.foreign.values().all(|running| !running)
    }
    pub fn is_foreign(&self, tid: i32) -> bool {
        self.foreign.contains_key(&tid)
    }
    pub fn set_break_on_thread(&mut self, enabled: bool) {
        self.break_on_thread = enabled;
    }

    pub fn set_break_on_thread_exit(&mut self, enabled: bool) {
        self.break_on_thread_exit = enabled;
    }

    pub fn set_follow_fork(&mut self, enabled: bool) {
        self.follow_fork = enabled;
    }

    pub fn set_keep_children(&mut self, enabled: bool) {
        self.keep_children = enabled;
    }

    pub fn children(&self) -> Vec<i32> {
        self.children.clone()
    }

    /// Point register and memory commands at a collected fork child.
    /// The parent pid stays the target and stays traced.
    pub fn select_child(&mut self, child: i32) -> Result<()> {
        self.need_live()?;
        if !self.children.contains(&child) {
            return Err(err(format!("no child {child}")));
        }
        let mem_path = CString::new(format!("/proc/{child}/mem")).unwrap();
        // SAFETY: the path is a NUL-terminated string we just built.
        let mem = unsafe { libc::open(mem_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if mem < 0 {
            return Err(err(format!(
                "open /proc/{child}/mem: {}",
                std::io::Error::last_os_error()
            )));
        }
        if self.mem >= 0 {
            unsafe { libc::close(self.mem) };
        }
        self.mem = mem;
        self.threads.insert(child, false);
        self.current = child;
        Ok(())
    }

    /// Reopen `/proc/<pid>/mem` after exec. The old descriptor still names the
    /// process, but a fresh open is what the new address space is read through.
    pub fn reopen_mem(&mut self) -> Result<()> {
        self.need_live()?;
        let mem_path = CString::new(format!("/proc/{}/mem", self.pid)).unwrap();
        // SAFETY: the path is a NUL-terminated string we just built.
        let mem = unsafe { libc::open(mem_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if mem < 0 {
            return Err(err(format!(
                "open /proc/{}/mem: {}",
                self.pid,
                std::io::Error::last_os_error()
            )));
        }
        if self.mem >= 0 {
            unsafe { libc::close(self.mem) };
        }
        self.mem = mem;
        self.gadget = None;
        Ok(())
    }

    /// The exec replaced this process. Other threads of it are gone.
    pub fn note_exec(&mut self, tid: i32) -> Result<()> {
        self.need_live()?;
        self.foreign.remove(&tid);
        self.threads.clear();
        self.threads.insert(tid, false);
        self.held.clear();
        self.pid = tid;
        self.current = tid;
        self.reopen_mem()
    }

    /// Point memory and register operations at a fork child. The parent stays
    /// traced and stopped, and is killed with the child when this target drops.
    pub fn focus_child(&mut self, child: i32) -> Result<()> {
        self.need_live()?;
        if !self.threads.contains_key(&child) && !self.foreign.contains_key(&child) {
            return Err(err(format!("no child {child}")));
        }
        self.foreign.remove(&child);
        let mem_path = CString::new(format!("/proc/{child}/mem")).unwrap();
        // SAFETY: the path is a NUL-terminated string we just built.
        let mem = unsafe { libc::open(mem_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if mem < 0 {
            return Err(err(format!(
                "open /proc/{child}/mem: {}",
                std::io::Error::last_os_error()
            )));
        }
        if self.mem >= 0 {
            unsafe { libc::close(self.mem) };
        }
        self.mem = mem;
        if self.pid != child && !self.extra.contains(&self.pid) {
            self.extra.push(self.pid);
        }
        self.threads.retain(|&tid, _| tid == child);
        self.held.retain(|tid| self.threads.contains_key(tid));
        self.pid = child;
        self.current = child;
        self.threads.insert(child, false);
        Ok(())
    }

    pub fn break_on_thread(&self) -> bool {
        self.break_on_thread
    }

    pub fn break_on_thread_exit(&self) -> bool {
        self.break_on_thread_exit
    }

    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    pub fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() > MAX_READ {
            return Err(err(format!(
                "refusing to read {} bytes (cap is {MAX_READ})",
                buf.len()
            )));
        }
        if let Some(image) = self.core.as_ref() {
            return image.read(addr, buf);
        }
        let mut done = 0;
        while done < buf.len() {
            // SAFETY: self.mem is the /proc/pid/mem fd opened in from_stopped.
            // buf[done..] is a live writable slice. pread writes at most the
            // requested length and we advance by the returned count.
            let n = unsafe {
                libc::pread(
                    self.mem,
                    buf[done..].as_mut_ptr() as *mut c_void,
                    buf.len() - done,
                    (addr + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err(format!("read at {addr:#x}: {error}")));
            }
            if n == 0 {
                return Err(err(format!("short read at {addr:#x}")));
            }
            done += n as usize;
        }
        Ok(())
    }

    pub fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<()> {
        self.need_live()?;
        if buf.len() > MAX_READ {
            return Err(err(format!(
                "refusing to write {} bytes (cap is {MAX_READ})",
                buf.len()
            )));
        }
        let mut done = 0;
        while done < buf.len() {
            // SAFETY: self.mem is our /proc/pid/mem fd. buf is readable for its
            // length. pwrite reads at most the requested length.
            let n = unsafe {
                libc::pwrite(
                    self.mem,
                    buf[done..].as_ptr() as *const c_void,
                    buf.len() - done,
                    (addr + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err(format!("write at {addr:#x}: {error}")));
            }
            if n == 0 {
                return Err(err(format!("short write at {addr:#x}")));
            }
            done += n as usize;
        }
        Ok(())
    }

    /// Thread-pointer base of one stopped thread. Does not change `current`.
    pub fn fs_base(&self, tid: i32) -> Result<u64> {
        if let Some(image) = self.core.as_ref() {
            return image
                .thread(tid)
                .map(|thread| thread.regs.fs_base)
                .ok_or_else(|| err(format!("no thread {tid}")));
        }
        let raw = ptrace::getregs(Pid::from_raw(tid)).map_err(|e| err(format!("getregs {tid}: {e}")))?;
        Ok(raw.fs_base)
    }

    pub fn regs(&self) -> Result<RegSet> {
        if let Some(image) = self.core.as_ref() {
            return image
                .thread(self.current)
                .map(|thread| thread.regs.clone())
                .ok_or_else(|| err("no registers"));
        }
        let raw = ptrace::getregs(Pid::from_raw(self.current)).map_err(|e| err(format!("getregs: {e}")))?;
        let mut regs = from_libc(&raw);
        regs.xmm = read_xmm(self.current)?;
        regs.st = read_st(self.current)?;
        if let Ok((fcw, fsw, ftw)) = read_fpu_env(self.current) {
            regs.fcw = fcw;
            regs.fsw = fsw;
            regs.ftw = ftw;
            regs.fpu_ok = true;
        }
        Ok(regs)
    }

    pub fn set_regs(&self, regs: &RegSet) -> Result<()> {
        self.need_live()?;
        let mut raw = ptrace::getregs(Pid::from_raw(self.current)).map_err(|e| err(format!("getregs: {e}")))?;
        raw.rax = regs.rax;
        raw.rbx = regs.rbx;
        raw.rcx = regs.rcx;
        raw.rdx = regs.rdx;
        raw.rsi = regs.rsi;
        raw.rdi = regs.rdi;
        raw.rbp = regs.rbp;
        raw.rsp = regs.rsp;
        raw.r8 = regs.r8;
        raw.r9 = regs.r9;
        raw.r10 = regs.r10;
        raw.r11 = regs.r11;
        raw.r12 = regs.r12;
        raw.r13 = regs.r13;
        raw.r14 = regs.r14;
        raw.r15 = regs.r15;
        raw.rip = regs.rip;
        raw.eflags = regs.eflags;
        ptrace::setregs(Pid::from_raw(self.current), raw).map_err(|e| err(format!("setregs: {e}")))?;
        write_xmm(self.current, &regs.xmm)?;
        write_st(self.current, &regs.st)?;
        if regs.fpu_ok {
            write_fpu_env(self.current, regs.fcw, regs.fsw, regs.ftw)?;
        }
        Ok(())
    }

    pub fn maps(&self) -> Result<Vec<Region>> {
        if let Some(image) = self.core.as_ref() {
            return Ok(image.maps());
        }
        let text = std::fs::read_to_string(format!("/proc/{}/maps", self.pid))
            .map_err(|e| err(format!("maps: {e}")))?;
        Ok(text.lines().filter_map(parse_map_line).collect())
    }

    pub fn cont_only(&mut self, tid: i32) -> Result<()> {
        self.need_live()?;
        if !self.threads.contains_key(&tid) && !self.foreign.contains_key(&tid) {
            return Err(err(format!("no thread {tid}")));
        }
        if self.held.contains(&tid) {
            return Err(err(format!("thread {tid} is suspended")));
        }
        self.cont_tid(tid, None)
    }

    pub fn cont_all(&mut self, sig: Option<i32>) -> Result<()> {
        self.need_live()?;
        let current = self.current;
        if sig.is_some() && self.held.contains(&current) {
            return Err(err(format!("thread {current} is suspended")));
        }
        let tids = self.traced_ids();
        let mut started = false;
        for tid in tids {
            if self.held.contains(&tid) || self.is_running(tid) {
                if self.is_running(tid) {
                    started = true;
                }
                continue;
            }
            let deliver = if tid == current { sig } else { None };
            self.cont_tid(tid, deliver)?;
            started = true;
        }
        if !started {
            return Err(err("every thread is suspended"));
        }
        Ok(())
    }

    fn cont_tid(&mut self, tid: i32, sig: Option<i32>) -> Result<()> {
        let signal = sig.and_then(|s| Signal::try_from(s).ok());
        ptrace::cont(Pid::from_raw(tid), signal).map_err(|e| err(format!("cont {tid}: {e}")))?;
        self.mark_running(tid, true);
        self.resumed.insert(tid, Resumed::Cont(sig));
        Ok(())
    }

    fn mark_running(&mut self, tid: i32, running: bool) {
        if self.foreign.contains_key(&tid) {
            self.foreign.insert(tid, running);
        } else {
            self.threads.insert(tid, running);
        }
    }

    pub fn step_one(&mut self, tid: i32) -> Result<()> {
        self.step_with(tid, None)
    }

    /// Single-step `tid`. A signal is delivered first, so a stop on that
    /// signal can enter the handler. A later restart of the same step passes
    /// no signal: the first resume already injected it.
    pub fn step_with(&mut self, tid: i32, sig: Option<i32>) -> Result<()> {
        self.need_live()?;
        let signal = sig.and_then(|s| Signal::try_from(s).ok());
        ptrace::step(Pid::from_raw(tid), signal).map_err(|e| err(format!("step {tid}: {e}")))?;
        self.mark_running(tid, true);
        self.resumed.insert(tid, Resumed::Step);
        Ok(())
    }

    /// True while a single step on this thread has not finished.
    pub fn is_stepping(&self, tid: i32) -> bool {
        self.is_running(tid) && matches!(self.resumed.get(&tid), Some(Resumed::Step))
    }

    /// True when the last resume of this thread was a single step.
    /// The thread may already be stopped for that step.
    pub fn step_requested(&self, tid: i32) -> bool {
        matches!(self.resumed.get(&tid), Some(Resumed::Step))
    }

    pub fn interrupt_one(&mut self, tid: i32) -> Result<()> {
        self.need_live()?;
        if !self.is_running(tid) {
            return Ok(());
        }
        // PTRACE_INTERRUPT only stops a tracee that was PTRACE_SEIZE'd.
        // Launch uses TRACEME, so a directed SIGSTOP is what actually stops
        // the other threads. The stop is consumed by the debugger and is not
        // delivered to the target.
        if self.stopping.contains(&tid) {
            return Ok(());
        }
        if self.stale_stops.remove(&tid) {
            // The queued SIGSTOP will do.
            self.stopping.insert(tid);
            return Ok(());
        }
        let group = if self.foreign.contains_key(&tid) { tid } else { self.pid };
        let rc = unsafe { libc::syscall(libc::SYS_tgkill, group, tid, libc::SIGSTOP) };
        if rc != 0 {
            return Err(err(format!(
                "stop thread {tid}: {}",
                std::io::Error::last_os_error()
            )));
        }
        self.stopping.insert(tid);
        Ok(())
    }

    pub fn wait(&mut self, nonblock: bool) -> Result<Option<RawStop>> {
        self.need_live()?;
        // Wait only for this target's threads. waitpid(-1) would reap another
        // child of the same process, including a second debug session.
        loop {
            let tids = self.traced_ids();
            if tids.is_empty() {
                return Err(err("traced process is gone"));
            }
            let mut progressed = false;
            for tid in tids {
                let status = match waitpid(
                    Pid::from_raw(tid),
                    Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG),
                ) {
                    Ok(s) => s,
                    Err(Errno::EINTR) => continue,
                    Err(Errno::ECHILD) => {
                        self.threads.remove(&tid);
                        self.foreign.remove(&tid);
                        progressed = true;
                        continue;
                    }
                    Err(e) => return Err(err(format!("wait: {e}"))),
                };
                if matches!(status, WaitStatus::StillAlive) {
                    continue;
                }
                progressed = true;
                let consumed = self.consume(status);
                if !matches!(consumed, Ok(None)) {
                    // These threads stay stopped, so a SIGSTOP still on its
                    // way to them is no longer needed.
                    let (threads, stale) = (&self.threads, &mut self.stale_stops);
                    self.stopping.retain(|tid| {
                        let running = threads.get(tid).copied().unwrap_or(false);
                        if !running && threads.contains_key(tid) {
                            stale.insert(*tid);
                        }
                        running
                    });
                }
                if let Some(stop) = consumed? {
                    return Ok(Some(stop));
                }
            }
            if self.threads.is_empty() && self.foreign.is_empty() {
                return Err(err("traced process is gone"));
            }
            if nonblock {
                return Ok(None);
            }
            if !progressed {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    fn consume(&mut self, status: WaitStatus) -> Result<Option<RawStop>> {
        match status {
            WaitStatus::StillAlive => Ok(None),
            WaitStatus::Exited(pid, code) => {
                let tid = pid.as_raw();
                let foreign = self.foreign.remove(&tid).is_some();
                self.threads.remove(&tid);
                self.forget_resume(tid);
                if foreign {
                    self.notes.push(format!("vfork child {tid} exited ({code})"));
                    Ok(None)
                } else if tid == self.pid || self.threads.is_empty() {
                    Ok(Some(RawStop { tid, kind: RawKind::Exited(code) }))
                } else {
                    self.notes.push(format!("thread {tid} exited ({code})"));
                    Ok(None)
                }
            }
            WaitStatus::Signaled(pid, sig, _) => {
                let tid = pid.as_raw();
                let foreign = self.foreign.remove(&tid).is_some();
                self.threads.remove(&tid);
                self.forget_resume(tid);
                if foreign {
                    self.notes.push(format!("vfork child {tid} killed by signal {}", sig as i32));
                    Ok(None)
                } else if tid == self.pid || self.threads.is_empty() {
                    Ok(Some(RawStop { tid, kind: RawKind::Signaled(sig as i32) }))
                } else {
                    self.notes.push(format!("thread {tid} killed by signal {}", sig as i32));
                    Ok(None)
                }
            }
            WaitStatus::Stopped(pid, sig) => {
                let tid = pid.as_raw();
                self.mark_running(tid, false);
                if sig == Signal::SIGSTOP {
                    self.stopping.remove(&tid);
                    if self.stale_stops.remove(&tid) {
                        match self.resumed.get(&tid).copied() {
                            Some(Resumed::Step) => self.step_one(tid)?,
                            Some(Resumed::Cont(deliver)) => self.cont_tid(tid, deliver)?,
                            None => self.cont_tid(tid, None)?,
                        }
                        return Ok(None);
                    }
                }
                Ok(Some(RawStop { tid, kind: RawKind::Signal(sig as i32) }))
            }
            WaitStatus::PtraceEvent(pid, _, ev) => self.on_event(pid.as_raw(), ev),
            WaitStatus::PtraceSyscall(pid) => {
                let tid = pid.as_raw();
                self.mark_running(tid, false);
                Ok(Some(RawStop { tid, kind: RawKind::Signal(libc::SIGTRAP) }))
            }
            WaitStatus::Continued(_) => Ok(None),
        }
    }

    fn forget_resume(&mut self, tid: i32) {
        self.resumed.remove(&tid);
        self.stopping.remove(&tid);
        self.stale_stops.remove(&tid);
        self.held.remove(&tid);
    }

    fn on_event(&mut self, tid: i32, ev: i32) -> Result<Option<RawStop>> {
        self.mark_running(tid, false);
        if ev == libc::PTRACE_EVENT_CLONE
            || ev == libc::PTRACE_EVENT_FORK
            || ev == libc::PTRACE_EVENT_VFORK
        {
            let new = ptrace::getevent(Pid::from_raw(tid)).map_err(|e| err(e.to_string()))? as i32;
            if !wait_first_stop(new)? {
                self.notes.push(format!("thread {new} exited before its first stop"));
                self.cont_tid(tid, None)?;
                return Ok(None);
            }
            let process = ev == libc::PTRACE_EVENT_FORK || ev == libc::PTRACE_EVENT_VFORK;
            if process {
                self.foreign.insert(new, false);
            } else {
                self.threads.insert(new, false);
            }
            let _ = ptrace::setoptions(Pid::from_raw(new), self.opts);
            if process && self.follow_fork {
                let kind = if ev == libc::PTRACE_EVENT_VFORK { "vfork" } else { "fork" };
                self.notes.push(format!("{kind} child {new} from {tid}"));
                return Ok(Some(RawStop { tid: new, kind: RawKind::Fork }));
            }
            if process && self.keep_children {
                self.threads.remove(&new);
                self.foreign.remove(&new);
                if !self.children.contains(&new) {
                    self.children.push(new);
                }
                if !self.extra.contains(&new) {
                    self.extra.push(new);
                }
                self.notes.push(format!("child {new}"));
                return Ok(Some(RawStop { tid, kind: RawKind::Child(new) }));
            }
            self.sync_hw_tid(new)?;
            if ev == libc::PTRACE_EVENT_VFORK {
                // A vfork child shares the parent address space until exec or
                // exit. It is a process, not a thread of the parent.
                self.notes.push(format!("vfork child {new} from {tid}"));
                self.cont_tid(tid, None)?;
                self.cont_tid(new, None)?;
                return Ok(None);
            }
            self.notes.push(format!("thread {new} created by {tid}"));
            if self.break_on_thread {
                self.current = new;
                return Ok(Some(RawStop { tid: new, kind: RawKind::NewThread }));
            }
            self.cont_tid(tid, None)?;
            self.cont_tid(new, None)?;
            return Ok(None);
        }
        if ev == libc::PTRACE_EVENT_EXEC {
            return Ok(Some(RawStop { tid, kind: RawKind::Exec }));
        }
        if ev == libc::PTRACE_EVENT_EXIT {
            let code = exit_event_code(tid);
            // The last thread's exit is the process exit. Continue so the
            // later wait reports that, even when thread-exit breaks are on.
            let others = self.threads.keys().any(|&other| other != tid);
            if self.break_on_thread_exit && others {
                self.current = tid;
                self.notes.push(format!("thread {tid} is exiting ({code})"));
                return Ok(Some(RawStop { tid, kind: RawKind::ThreadExit { code } }));
            }
            self.notes.push(format!("thread {tid} is exiting"));
            let _ = self.cont_tid(tid, None);
            return Ok(None);
        }
        if ev == EVENT_STOP {
            return Ok(Some(RawStop { tid, kind: RawKind::Interrupt }));
        }
        Ok(Some(RawStop { tid, kind: RawKind::Signal(libc::SIGTRAP) }))
    }

    pub fn set_hw(&mut self, slots: &[HwSlot]) -> Result<()> {
        self.need_live()?;
        if slots.len() > 4 {
            return Err(err("only 4 hardware breakpoints fit in DR0-DR3"));
        }
        for s in slots {
            if !matches!(s.len, 1 | 2 | 4 | 8) {
                return Err(err("hardware breakpoint length must be 1, 2, 4, or 8"));
            }
            if s.len > 1 && s.addr % s.len as u64 != 0 {
                return Err(err(format!(
                    "hardware breakpoint at {:#x} is not aligned to {}",
                    s.addr, s.len
                )));
            }
            if s.cond == 0 && s.len != 1 {
                return Err(err("an execute hardware breakpoint must be 1 byte"));
            }
        }
        self.hw = slots.to_vec();
        let tids = self.traced_ids();
        for tid in tids {
            self.sync_hw_tid(tid)?;
        }
        Ok(())
    }

    fn sync_hw_tid(&self, tid: i32) -> Result<()> {
        let mut dr = [0u64; 4];
        let mut dr7 = 0u64;
        for (i, slot) in self.hw.iter().enumerate() {
            dr[i] = slot.addr;
            dr7 |= 1 << (i * 2);
            let len_bits: u64 = match slot.len {
                1 => 0,
                2 => 1,
                8 => 2,
                _ => 3,
            };
            dr7 |= (slot.cond as u64) << (16 + i * 4);
            dr7 |= len_bits << (18 + i * 4);
        }
        let pid = Pid::from_raw(tid);
        for i in 0..4u64 {
            write_dr(pid, i, dr[i as usize])?;
        }
        write_dr(pid, 6, 0)?;
        write_dr(pid, 7, dr7)?;
        Ok(())
    }

    pub fn dr6(&self, tid: i32) -> Result<u64> {
        self.need_live()?;
        let v = ptrace::read_user(Pid::from_raw(tid), dr_addr(6)).map_err(|e| err(format!("dr6: {e}")))?;
        Ok(v as u64)
    }

    pub fn clear_dr6(&self, tid: i32) -> Result<()> {
        self.need_live()?;
        write_dr(Pid::from_raw(tid), 6, 0)
    }

    /// `si_code` of the signal this thread stopped for.
    pub fn sig_code(&self, tid: i32) -> Result<i32> {
        if self.core.is_some() {
            let _ = tid;
            return Ok(1);
        }
        let info = ptrace::getsiginfo(Pid::from_raw(tid)).map_err(|e| err(format!("siginfo: {e}")))?;
        Ok(info.si_code)
    }

    pub fn fault_addr(&self, tid: i32) -> Result<u64> {
        if let Some(image) = self.core.as_ref() {
            let _ = tid;
            return Ok(image.fault);
        }
        let info = ptrace::getsiginfo(Pid::from_raw(tid)).map_err(|e| err(format!("siginfo: {e}")))?;
        // SAFETY: the thread is stopped. For SIGSEGV the kernel fills the
        // sigfault member, and si_addr is that faulting address. Callers use
        // this only after a SIGSEGV stop.
        let ptr = unsafe { info.si_addr() };
        Ok(ptr as u64)
    }

    pub fn remote_mprotect(&mut self, addr: u64, len: u64, prot: i32) -> Result<()> {
        self.need_live()?;
        let gadget = self.syscall_gadget()?;
        let saved = self.regs()?;
        let mut next = saved.clone();
        next.rip = gadget;
        next.rax = 10;
        next.rdi = addr;
        next.rsi = len;
        next.rdx = prot as u32 as u64;
        self.set_regs(&next)?;
        self.clear_dr6(self.current)?;
        let mut completed = false;
        let mut result = -1i64;
        for _ in 0..4 {
            self.step_one(self.current)?;
            let _ = self.wait(false)?;
            let now = self.regs()?;
            if now.rip != gadget {
                result = now.rax as i64;
                completed = true;
                break;
            }
        }
        self.set_regs(&saved)?;
        self.clear_dr6(self.current)?;
        if !completed {
            return Err(err("remote mprotect did not leave the syscall instruction"));
        }
        if result < 0 {
            return Err(err(format!("mprotect({addr:#x}, {len:#x}) failed ({result})")));
        }
        Ok(())
    }

    pub fn remote_syscall(&mut self, nr: u64, args: [u64; 6]) -> Result<u64> {
        self.need_live()?;
        let gadget = self.syscall_gadget()?;
        let saved = self.regs()?;
        let mut next = saved.clone();
        next.rip = gadget;
        next.rax = nr;
        next.rdi = args[0];
        next.rsi = args[1];
        next.rdx = args[2];
        next.r10 = args[3];
        next.r8 = args[4];
        next.r9 = args[5];
        self.set_regs(&next)?;
        self.clear_dr6(self.current)?;
        let mut completed = false;
        let mut result = u64::MAX;
        for _ in 0..6 {
            self.step_one(self.current)?;
            let _ = self.wait(false)?;
            let now = self.regs()?;
            if now.rip != gadget {
                result = now.rax;
                completed = true;
                break;
            }
        }
        self.set_regs(&saved)?;
        self.clear_dr6(self.current)?;
        if !completed {
            return Err(err("remote syscall did not finish"));
        }
        let signed = result as i64;
        if signed < 0 && signed > -4096 {
            return Err(err(format!("syscall {nr} failed ({signed})")));
        }
        Ok(result)
    }

    fn syscall_gadget(&mut self) -> Result<u64> {
        if let Some(g) = self.gadget {
            return Ok(g);
        }
        let maps = self.maps()?;
        for region in maps.iter().filter(|r| r.executable && r.path.contains("[vdso]")) {
            let len = (region.end - region.start) as usize;
            let mut buf = vec![0u8; len.min(0x2000)];
            if self.read_mem(region.start, &mut buf).is_err() {
                continue;
            }
            for i in 0..buf.len().saturating_sub(1) {
                if buf[i] == 0x0f && buf[i + 1] == 0x05 {
                    let addr = region.start + i as u64;
                    self.gadget = Some(addr);
                    return Ok(addr);
                }
            }
        }
        Err(err("could not find a syscall instruction in the vdso"))
    }

    pub fn detach(mut self) -> Result<()> {
        self.kill_on_drop = false;
        if self.core.is_some() {
            self.threads.clear();
            self.core = None;
            return Ok(());
        }
        let tids = self.traced_ids();
        for tid in &tids {
            if self.is_running(*tid) {
                let _ = ptrace::interrupt(Pid::from_raw(*tid));
            }
        }
        for _ in 0..tids.len().saturating_mul(2) {
            if self.all_stopped() {
                break;
            }
            let _ = self.wait(true);
        }
        for tid in self.traced_ids() {
            let _ = ptrace::detach(Pid::from_raw(tid), None);
            self.threads.remove(&tid);
            self.foreign.remove(&tid);
        }
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if self.mem >= 0 {
            unsafe { libc::close(self.mem) };
            self.mem = -1;
        }
        if self.kill_on_drop {
            let mut pids = vec![self.pid];
            pids.extend(self.extra.iter().copied());
            pids.extend(self.foreign.keys().copied());
            pids.sort_unstable();
            pids.dedup();
            for pid in pids {
                if pid <= 0 {
                    continue;
                }
                unsafe { libc::kill(pid, libc::SIGKILL) };
                let _ = waitpid(Pid::from_raw(pid), Some(WaitPidFlag::__WALL));
            }
            self.kill_on_drop = false;
        }
    }
}

/// Exit status reported with `PTRACE_EVENT_EXIT`. The thread is still stopped.
fn exit_event_code(tid: i32) -> i32 {
    let Ok(status) = ptrace::getevent(Pid::from_raw(tid)) else {
        return -1;
    };
    let status = status as i32;
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        libc::WTERMSIG(status)
    } else {
        status
    }
}

/// Collect the initial stop of a child reported by a clone or fork event.
/// The kernel can report that event before the child has stopped, and ptrace
/// answers ESRCH until it has. `Target::wait` polls only known threads, so
/// this stop is still waiting here. Returns false when the child is gone.
fn wait_first_stop(tid: i32) -> Result<bool> {
    loop {
        match waitpid(Pid::from_raw(tid), Some(WaitPidFlag::__WALL)) {
            Ok(WaitStatus::Stopped(..) | WaitStatus::PtraceEvent(..)) => return Ok(true),
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => {
                return Ok(false);
            }
            Err(Errno::EINTR) => {}
            Ok(other) => return Err(err(format!("unexpected stop of new thread {tid}: {other:?}"))),
            Err(e) => return Err(err(format!("wait for new thread {tid}: {e}"))),
        }
    }
}

fn dr_addr(index: u64) -> *mut c_void {
    (DR_BASE + index * 8) as *mut c_void
}

fn write_dr(pid: Pid, index: u64, value: u64) -> Result<()> {
    ptrace::write_user(pid, dr_addr(index), value as libc::c_long)
        .map_err(|e| err(format!("debug register {index}: {e}")))
}

fn from_libc(r: &libc::user_regs_struct) -> RegSet {
    RegSet {
        rax: r.rax,
        rbx: r.rbx,
        rcx: r.rcx,
        rdx: r.rdx,
        rsi: r.rsi,
        rdi: r.rdi,
        rbp: r.rbp,
        rsp: r.rsp,
        r8: r.r8,
        r9: r.r9,
        r10: r.r10,
        r11: r.r11,
        r12: r.r12,
        r13: r.r13,
        r14: r.r14,
        r15: r.r15,
        rip: r.rip,
        eflags: r.eflags,
        cs: r.cs,
        ss: r.ss,
        ds: r.ds,
        es: r.es,
        fs: r.fs,
        gs: r.gs,
        fs_base: r.fs_base,
        gs_base: r.gs_base,
        xmm: [[0u8; 16]; 16],
        st: [[0u8; 16]; 8],
        fpu_ok: false,
        fcw: 0,
        fsw: 0,
        ftw: 0,
    }
}

fn read_st(tid: i32) -> Result<[[u8; 16]; 8]> {
    let fp = read_fpregs(tid)?;
    let mut out = [[0u8; 16]; 8];
    for reg in 0..8 {
        for word in 0..4 {
            let value = fp.st_space[reg * 4 + word].to_le_bytes();
            out[reg][word * 4..word * 4 + 4].copy_from_slice(&value);
        }
    }
    Ok(out)
}

fn write_st(tid: i32, st: &[[u8; 16]; 8]) -> Result<()> {
    let mut fp = read_fpregs(tid)?;
    for reg in 0..8 {
        for word in 0..4 {
            let bytes = &st[reg][word * 4..word * 4 + 4];
            fp.st_space[reg * 4 + word] = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }
    write_fpregs(tid, &fp)
}

fn read_fpu_env(tid: i32) -> Result<(u16, u16, u16)> {
    let fp = read_fpregs(tid)?;
    Ok((fp.cwd, fp.swd, fp.ftw))
}

fn write_fpu_env(tid: i32, fcw: u16, fsw: u16, ftw: u16) -> Result<()> {
    let mut fp = read_fpregs(tid)?;
    fp.cwd = fcw;
    fp.swd = fsw;
    fp.ftw = ftw;
    write_fpregs(tid, &fp)
}

fn read_fpregs(tid: i32) -> Result<libc::user_fpregs_struct> {
    let mut fp: libc::user_fpregs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETFPREGS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            &mut fp as *mut libc::user_fpregs_struct,
        )
    };
    if rc != 0 {
        return Err(err(format!("getfpregs: {}", std::io::Error::last_os_error())));
    }
    Ok(fp)
}

fn write_fpregs(tid: i32, fp: &libc::user_fpregs_struct) -> Result<()> {
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETFPREGS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            fp as *const libc::user_fpregs_struct as *mut libc::c_void,
        )
    };
    if rc != 0 {
        return Err(err(format!("setfpregs: {}", std::io::Error::last_os_error())));
    }
    Ok(())
}

fn read_xmm(tid: i32) -> Result<[[u8; 16]; 16]> {
    // SAFETY: user_fpregs_struct is a plain C object. Zeroed bytes are a valid
    // starting value, and ptrace writes the saved XMM state into it.
    let mut fp: libc::user_fpregs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETFPREGS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            &mut fp as *mut libc::user_fpregs_struct,
        )
    };
    if rc != 0 {
        return Err(err(format!("getfpregs: {}", std::io::Error::last_os_error())));
    }
    let mut out = [[0u8; 16]; 16];
    for reg in 0..16 {
        for word in 0..4 {
            let value = fp.xmm_space[reg * 4 + word].to_le_bytes();
            out[reg][word * 4..word * 4 + 4].copy_from_slice(&value);
        }
    }
    Ok(out)
}

fn write_xmm(tid: i32, xmm: &[[u8; 16]; 16]) -> Result<()> {
    let mut fp: libc::user_fpregs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETFPREGS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            &mut fp as *mut libc::user_fpregs_struct,
        )
    };
    if rc != 0 {
        return Err(err(format!("getfpregs: {}", std::io::Error::last_os_error())));
    }
    for reg in 0..16 {
        for word in 0..4 {
            let bytes = &xmm[reg][word * 4..word * 4 + 4];
            fp.xmm_space[reg * 4 + word] = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }
    // SAFETY: fp was read from this stopped thread and only the XMM words changed.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETFPREGS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            &mut fp as *mut libc::user_fpregs_struct,
        )
    };
    if rc != 0 {
        return Err(err(format!("setfpregs: {}", std::io::Error::last_os_error())));
    }
    Ok(())
}

fn ptrace_hint(e: Errno) -> crate::error::Error {
    if e == Errno::EPERM {
        let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .unwrap_or_else(|_| "?".into());
        err(format!(
            "ptrace denied (EPERM). kernel.yama.ptrace_scope is {}. Launching a child from OliverDBG is allowed. Attaching to a process that is not this debugger's child needs `sudo sysctl kernel.yama.ptrace_scope=0`.",
            scope.trim()
        ))
    } else {
        err(e.to_string())
    }
}

/// Resolve a relative executable before the child changes directory.
/// A bare name stays as written so `execvp` can still search `PATH`.
fn exec_file(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let text = path.to_string_lossy();
    if text.contains('/') {
        let cwd = std::env::current_dir().map_err(|e| err(format!("current directory: {e}")))?;
        Ok(cwd.join(path))
    } else {
        Ok(path.to_path_buf())
    }
}

fn in_syscall(pid: i32, tid: i32) -> bool {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/syscall")) else {
        return false;
    };
    text.split_whitespace().next().is_some_and(|word| word != "-1")
}
