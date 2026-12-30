use crate::error::{err, Result};
use crate::model::{Region, RegSet};
use super::{HwSlot, RawStop};
use std::path::Path;

pub struct Target;

impl Target {
    pub fn launch(_path: &Path, _args: &[String], _cwd: Option<&Path>) -> Result<Self> {
        Err(err(
            "this build's debug backend is Linux x86_64. The UI and command language are shared; the OS backend is the piece that changes.",
        ))
    }
    pub fn attach(_pid: i32) -> Result<Self> {
        Err(err("this build's debug backend is Linux x86_64"))
    }
    pub fn open_core(_path: &Path) -> Result<Self> {
        Err(err("this build's debug backend is Linux x86_64"))
    }
    pub fn is_core(&self) -> bool { false }
    pub fn core_signal(&self) -> Option<i32> { None }
    pub fn core_program(&self) -> Option<std::path::PathBuf> { None }
    pub fn core_name(&self, _tid: i32) -> Option<String> { None }
    pub fn pid(&self) -> i32 { 0 }
    pub fn current(&self) -> i32 { 0 }
    pub fn set_current(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn thread_ids(&self) -> Vec<i32> { Vec::new() }
    pub fn traced_ids(&self) -> Vec<i32> { Vec::new() }
    pub fn is_foreign(&self, _tid: i32) -> bool { false }
    pub fn is_running(&self, _tid: i32) -> bool { false }
    pub fn is_held(&self, _tid: i32) -> bool { false }
    pub fn set_held(&mut self, _tid: i32, _held: bool) -> Result<()> { Err(err("no process")) }
    pub fn exit_thread(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn set_comm(&mut self, _tid: i32, _name: &str) -> Result<()> { Err(err("no process")) }
    pub fn all_stopped(&self) -> bool { true }
    pub fn read_mem(&self, _addr: u64, _buf: &mut [u8]) -> Result<()> { Err(err("no process")) }
    pub fn write_mem(&self, _addr: u64, _buf: &[u8]) -> Result<()> { Err(err("no process")) }
    pub fn fs_base(&self, _tid: i32) -> Result<u64> { Err(err("no process")) }
    pub fn regs(&self) -> Result<RegSet> { Err(err("no process")) }
    pub fn set_regs(&self, _regs: &RegSet) -> Result<()> { Err(err("no process")) }
    pub fn maps(&self) -> Result<Vec<Region>> { Err(err("no process")) }
    pub fn cont_all(&mut self, _sig: Option<i32>) -> Result<()> { Err(err("no process")) }
    pub fn cont_only(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn step_one(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn step_with(&mut self, _tid: i32, _sig: Option<i32>) -> Result<()> { Err(err("no process")) }
    pub fn is_stepping(&self, _tid: i32) -> bool { false }
    pub fn step_requested(&self, _tid: i32) -> bool { false }
    pub fn interrupt_one(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn wait(&mut self, _nonblock: bool) -> Result<Option<RawStop>> { Err(err("no process")) }
    pub fn set_hw(&mut self, _slots: &[HwSlot]) -> Result<()> { Err(err("no process")) }
    pub fn dr6(&self, _tid: i32) -> Result<u64> { Err(err("no process")) }
    pub fn clear_dr6(&self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn sig_code(&self, _tid: i32) -> Result<i32> { Err(err("no process")) }
    pub fn fault_addr(&self, _tid: i32) -> Result<u64> { Err(err("no process")) }
    pub fn remote_mprotect(&mut self, _addr: u64, _len: u64, _prot: i32) -> Result<()> { Err(err("no process")) }
    pub fn remote_syscall(&mut self, _nr: u64, _args: [u64; 6]) -> Result<u64> { Err(err("no process")) }
    pub fn take_notes(&mut self) -> Vec<String> { Vec::new() }
    pub fn set_break_on_thread(&mut self, _enabled: bool) {}
    pub fn set_break_on_thread_exit(&mut self, _enabled: bool) {}
    pub fn set_follow_fork(&mut self, _enabled: bool) {}
    pub fn set_keep_children(&mut self, _enabled: bool) {}
    pub fn children(&self) -> Vec<i32> { Vec::new() }
    pub fn select_child(&mut self, _child: i32) -> Result<()> { Err(err("no process")) }
    pub fn focus_child(&mut self, _child: i32) -> Result<()> { Err(err("no process")) }
    pub fn reopen_mem(&mut self) -> Result<()> { Err(err("no process")) }
    pub fn note_exec(&mut self, _tid: i32) -> Result<()> { Err(err("no process")) }
    pub fn break_on_thread(&self) -> bool { false }
    pub fn break_on_thread_exit(&self) -> bool { false }
    pub fn detach(self) -> Result<()> { Ok(()) }
}

impl Drop for Target {
    fn drop(&mut self) {}
}
