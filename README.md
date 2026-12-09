# OliverDBG

OliverDBG 0.1.0-alpha.1. The name is for Ollie.

A Linux x86_64 debugger. The window is the OllyDbg layout: disassembly, registers, hex, stack, breakpoints, and a command line that stays on screen. The scanner, freezes, and pointer scan follow the Cheat Engine workflow. Missing pieces are named capabilities a plugin can fill in.

This is an independent program. It does not contain source from x64dbg, Cheat Engine, or OllyDbg.

## What works here

Tested on this machine with `cargo test --lib --test live --test hostile`:

- Launch a 64-bit ELF and stop at the dynamic loader. Attach works for a child of this process. Attaching the pid you already launched reports that you are already debugging it. An unrelated pid is refused while `kernel.yama.ptrace_scope` is 1. The error tells you about `sysctl kernel.yama.ptrace_scope=0`.
- Registers, memory, modules, maps, threads. Code bytes are written through `/proc/<pid>/mem`.
- Software breakpoints, including re-arm, conditions, and log-only breakpoints. Hardware execute, write, and access breakpoints (4 slots, lengths 1, 2, 4, 8). A memory breakpoint wider than that is a page guard, except on executable pages.
- Step into, step over, and step out. Trace records single steps.
- Expressions are hexadecimal, as in OllyDbg. `0n` is decimal. `[]` reads a qword.
- Scan values are decimal unless written `0x`. Types: integers, f32, f64, strings, and byte patterns. Next scan, freeze, and a two-level pointer scan.
- `analyze` finds calls, function starts, and strings. `xref` lists callers found by that pass.
- Sessions save labels, comments, breakpoints, and watches. Plugins are not loaded from a session.
- Plugins are in-process shared libraries. They are not sandboxed: they run with the debugger's privileges. The C ABI is `include/gbd_plugin.h`, and the exported symbol is `oliver_plugin`. A plugin whose ABI does not match is not initialized.
- The window's panels are also an in-process library, `view/`, with the ABI in `include/gbd_view.h`. The host keeps the debug session. When a file under `view/src` changes, the host rebuilds that library and loads it without detaching. A view whose ABI does not match is not called. Text you typed and the breakpoints you set stay, because they live in the host.

The command `caps` lists what is built in and what is left open: graph layout, a full assembler, speedhack, DWARF lines, Windows and macOS backends, Lua, SEH, and handle lists.

Other operating systems build, and every debug operation returns an error from `src/backend/unsupported.rs`. There is no Windows or macOS debugger in this tree.

## Run

```
cargo build --features gui -p oliverdbg
./target/debug/oliverdbg
./target/debug/oliverdbg --cli [program] [args...]
./target/debug/oliverdbg --exec 'launch /bin/ls; regs; g'
```

The first window start builds `view/` if `liboliverdbg_view.so` is not beside the binary. After that, saving a file in `view/src` is enough. The toolbar shows `view N` after each load.

Keys, when the command field is not focused: F7 step into, F8 step over, F9 run, F2 toggle a breakpoint on the selected line, F4 run to the selection, F12 pause. Double-click a disassembly line to toggle a breakpoint. The breakpoint list can disable or remove one. Watches are added from that tab.

`help` in the command line lists the commands.

## Test

```
cargo test --lib --test live --test hostile
```

The live tests drive a small fixture under ptrace. They need to be allowed to trace their own children.

The license is MIT. See `LICENSE`.

GitHub Actions builds the Linux x86_64 binary and `liboliverdbg_view.so`. Put those two files in the same directory to open the window. Rebuilding the panels from `view/src` needs this source tree.
