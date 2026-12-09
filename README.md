# OliverDBG

OliverDBG 0.1.0-alpha.2. The name is for Ollie.

A Linux x86_64 debugger. The window is the OllyDbg layout: disassembly, registers, hex, stack, breakpoints, and a command line that stays on screen. The scanner, freezes, and pointer scan follow the Cheat Engine workflow. Missing pieces are named capabilities a plugin can fill in.

This is an independent program. It does not contain source from x64dbg, Cheat Engine, or OllyDbg.

## Window

![Paused in the loop fixture, with disassembly and registers](docs/stopped.png)

Launch the loop fixture and pause. The disassembly follows the instruction pointer, and the registers sit on the right.

![findasm listing the usleep call sites](docs/findasm.png)

`findasm call usleep` lists those call sites above the command line.

## What works here

Tested on this machine with `cargo test --lib --test live --test hostile`:

- Launch a 64-bit ELF and stop at the dynamic loader. Attach works for a child of this process. Attaching the pid you already launched reports that you are already debugging it. An unrelated pid is refused while `kernel.yama.ptrace_scope` is 1. The error tells you about `sysctl kernel.yama.ptrace_scope=0`.
- Registers, including XMM0–XMM15, memory, modules, maps, threads. `threadbreak on` stops when a thread is created and selects that thread. It is off unless you turn it on. Code bytes are written through `/proc/<pid>/mem`. `set xmm0` writes the low 8 bytes.
- Software breakpoints, including re-arm, conditions, and log-only breakpoints. Hardware execute, write, and access breakpoints (4 slots, lengths 1, 2, 4, 8). A memory breakpoint wider than that is a page guard, except on executable pages.
- Step into, step over, and step out. `trace <count>` records each single step and the general registers that changed since the previous step. Each stop and each traced instruction is a hit-trace record: the address is an instruction start, the listing will not swallow that start inside a longer guess, and a breakpoint counts how many times it fired. `hittrace` lists the counts. Direct call and jump targets seen on those instructions become cross-references.
- Expressions are hexadecimal, as in OllyDbg. `0n` is decimal. `[]` reads a qword.
- Scan values are decimal unless written `0x`. Types: integers, f32, f64, strings, and byte patterns. Next scan, freeze, and a two-level pointer scan.
- `analyze` finds calls, function starts, and strings. A gcc-style relative jump table (`lea` of the table, `movsxd` of a scaled dword, `add`, `jmp`) and an absolute one (`jmp qword ptr [index*8+table]`) each become one cross-reference per case, labeled `case_<addr>`. `xref` lists callers and those case edges.
- `dec <symbol>` decompiles that function with the installed Ghidra, one address on each C line that came from an instruction. The C is cached until a new cross-reference is recorded. Ghidra is external. `caps` says `missing` when it is not installed.
- `graph <expr>` splits the procedure into blocks at jumps and returns. A direct `call` is listed on its block and is not followed. Recorded switch edges are successors too. The graph tab shows the last result.
- A direct call to a known C library function shows the argument names, for example `usleep(usec)`. A comment you set yourself is kept in front of that. The names are not the values in the registers. `findasm call usleep` finds those call sites.
- `asm <addr> <instruction>` writes one instruction. It accepts registers, immediates, `[reg]`, `[reg+disp]`, `[rip+disp]`, and `[base+index*scale+disp]` with scale 1, 2, 4, or 8, plus `lea`, `syscall`, `leave`, shifts, `not`, `neg`, `xchg`, and `imul`.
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

The first window start builds `view/` if `liboliverdbg_view.so` is not beside the binary. After that, saving a file in `view/src` is enough. The toolbar shows `view N` after each load. **Open** picks a program from a file list. **Processes** lists `/proc` and attaches to the one you choose.

Keys, when the command field is not focused: F7 step into, F8 step over, F9 run, F2 toggle a breakpoint on the selected line, F4 run to the selection, F12 pause. Double-click a disassembly line to toggle a breakpoint. The breakpoint list can disable or remove one. Watches are added from that tab.

`help` in the command line lists the commands.

## Test

```
cargo test --lib --test live --test hostile
```

The live tests drive a small fixture under ptrace. They need to be allowed to trace their own children.

The license is MIT. See `LICENSE`.

GitHub Actions runs the tests and builds the Linux x86_64 binary and `liboliverdbg_view.so` on every push and pull request. A tag named `v*` also publishes `oliverdbg-<tag>-linux-x86_64.tar.gz` on that release. Put `oliverdbg` and `liboliverdbg_view.so` in the same directory to open the window. Rebuilding the panels from `view/src` needs this source tree.
