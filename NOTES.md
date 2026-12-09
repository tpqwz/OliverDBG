# Notes

- Independent debugger. Do not copy x64dbg, Cheat Engine, or OllyDbg source (those two are GPL; OllyDbg is not a clean-room source grant). Behavior comes from public docs and from running our own tests.
- Backend seam: `src/backend`. Linux x86_64 ptrace is the adapter that is tested. Other OSes hit `unsupported` and return an error.
- Yama `ptrace_scope` is 1 here. Launch (child) works. Attach works for a child of this process. Attach to an unrelated pid returns EPERM; the error tells the user about the sysctl.
- Code bytes: `process_vm_writev` cannot patch `r-x`. Writes go through `/proc/<pid>/mem`.
- `u_debugreg` is at byte offset 848 on this kernel (`offsetof` measured).
- Software breakpoint re-arm: on hit, rewind RIP and restore the original byte. `begin` steps off that byte, then puts `0xCC` back.
- Plugins are in-process and trusted. The ABI check is what stops an accidental load. `RefCell` exists so a plugin callback can re-enter the debugger without a second `&mut` alias.
- Numbers in expressions are hex (Olly). Numbers in `scan` are decimal unless `0x` is written (Cheat Engine).
- GUI is egui. The panels are `view/`, loaded from `liboliverdbg_view.so` (`include/gbd_view.h`, symbol `oliver_view`). The host owns the debug session and reloads the library when `view/src` changes. Verify the engine with `cargo test -p oliverdbg --lib --test live --test hostile`. The view stub test is `cargo test -p oliverdbg-view`. The window needs a display.
- `wait` only reaps this target's threads. `waitpid(-1)` would steal another debug session in the same process.
- Other threads are stopped with `tgkill(SIGSTOP)`. `PTRACE_INTERRUPT` does not stop a `TRACEME` child.
- A software breakpoint is recognized before the single-step bit in DR6. That bit stays set after stepping off the breakpoint.
