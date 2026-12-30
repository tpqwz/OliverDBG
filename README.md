# OliverDBG

OliverDBG 0.2.0-alpha.3. The name is for Ollie.

A Linux x86_64 debugger. The window is the OllyDbg layout: disassembly, registers, hex, stack, breakpoints, and a command line that stays on screen. The scanner, freezes, and pointer scan follow the Cheat Engine workflow. Missing pieces are named capabilities a plugin can fill in.

This is an independent program. It does not contain source from x64dbg, Cheat Engine, or OllyDbg.

## Window

![Paused in the loop fixture, with disassembly and registers](docs/stopped.png)

Launch the loop fixture and pause. The disassembly follows the instruction pointer, with the hex dump under it. Registers sit on the right, with watches under them. The top of the window is three lines: step and run, the stop reason, then launch and attach.

![findasm listing the usleep call sites](docs/findasm.png)

`findasm call usleep` lists those call sites above the command line. `findseq mov edi ; call usleep` finds that pair in order. One byte that is not the next instruction, such as the byte `trick` hides between `jz` and `add`, is skipped once and marked `skip`. `findconst 4e20` finds the `20000` passed to `usleep`. The number is hex unless it starts with `0n`. `findinter` lists calls from the program into imports, and `findinter usleep` keeps only that name. `names` lists up to 200 symbols in the module where you are stopped. `names hit` searches every module. The names tab does the same, and a click follows that address. A register name in the register pane is drawn in blue wherever that register appears in the listing. Up and down in the command line walk the last 64 commands. A unique command prefix runs that command. An ambiguous prefix lists the matches. `u spin_back` shows a backward conditional branch as `loop <target>-<end>`. `set st0` writes the low 8 bytes, and `mm0` reads those same bytes. Every instruction printed for `main` assembles back to the same bytes.

## What works here

Tested on this machine with `cargo test --lib --test live --test hostile`:

- Launch a 64-bit ELF and stop at the dynamic loader. `restart` runs that same command again and keeps breakpoints, labels, comments, and bookmarks. The new process gets new addresses. Bytes changed with `eb` are applied again at the new load bias. `filediff` lists those bytes against the file, and `patchfile` writes them into a copy of the ELF. Pause before restarting a running program. Attach works for a child of this process. Attaching the pid you already launched reports that you are already debugging it. An unrelated pid is refused while `kernel.yama.ptrace_scope` is 1. The error tells you about `sysctl kernel.yama.ptrace_scope=0`.
- Registers, including XMM0–XMM15, memory, modules, maps, threads. `threadbreak on` stops when a thread is created and selects that thread. It is off unless you turn it on. `only <tid>` continues that thread and leaves the others stopped. `modbreak` stops when a new ELF module is mapped, when that module's `.init_array` constructor runs, and when a shared object is unmapped. The stop is the loader hook or the constructor address. It is not a user breakpoint. `forkfollow on` stops in the child after `fork`. Register and memory commands after that use the child, and the parent stays traced. At a `call`, `explain` shows the argument values in the registers and on the stack. `locals` uses a DWARF location list when the variable has one. `heap` lists a glibc chunk's user pointer and usable size. `font`, `color`, `shortcut step`, and `dock` are the values the window loads on the next start. `signal <n> stop|pass|ignore` chooses what a signal does. Code bytes are written through `/proc/<pid>/mem`. `set xmm0` writes the low 8 bytes. Clicking CF, PF, AF, ZF, SF, TF, IF, DF, or OF toggles that bit. Those buttons stay above the register list. XMM0–XMM15 stay hidden until the `xmm` button. `flag zf` does the same. In an expression the name is 0 or 1, and `set zf 0` clears it. TF is the trap flag.
- Software breakpoints, including re-arm, conditions, log-only breakpoints, and one-shot breakpoints (`bpo`). A one-shot fires once and is removed. `bplog hit mem={[box]}` logs the qword at `box` and continues. `{hits}` is that breakpoint's count. A name without brackets is its address. Text without braces is logged as written. `bp hit if hits == 2` lets the first hit pass and stops on the second. `hits` in that condition is the breakpoint's own count. `bc *`, `bd *`, and `be *` remove, disable, or enable every breakpoint. The breakpoint list has those three buttons. Hardware execute, write, and access breakpoints (4 slots, lengths 1, 2, 4, 8). A memory breakpoint wider than that is a page guard, except on executable pages.
- The call stack is unwound with DWARF `.eh_frame`. A frame with no unwind row uses the frame-pointer chain. `locals` prints parameters and locals whose location is a frame address or a register, for example `x = 0x1` inside `parent`. The current frame in the call stack shows the same text.
- A stop, the call stack, and the disassembly show the DWARF source location and the text of that line when the module was built with it, for example `loop.c:11  box += 1;`. The window prints that line once, above the instructions that came from it. The source tab shows the rest of that function, marks the current line, and runs to a line you click. The name is the file name, not the full path.
- `back` and `fwd` move through addresses you followed in the disassembly. A stop with follow on is one of those steps. Typing in the address box is not. `bm <expr>` toggles a bookmark. The listing shows a star on that line. `bm` lists them, and `bm-` removes one. Restart keeps up to 64.
- The line above the disassembly says what the instruction at the instruction pointer does, using the live registers. `mov edi, 4E20h` is `edi becomes 0x4e20`. `add edx, 1` includes the sum when `edx` is known. A direct call names the target.
- Right-click a disassembly line for the menu: breakpoint, run to here, bookmark, follow, label, comment, cross-references, assemble, source breakpoint, decompile, procedure blocks, and find this mnemonic. A source line, a breakpoint, a register, and a hex row have a shorter menu for that address.
- `ss` steps until the source line changes. `sn` does the same and steps over calls. Each stops after 4000 instructions if the line does not change. In a module with no line info they stop at once. A breakpoint list entry shows the source line when the address has one.
- Step into, step over, and step out. `trace <count>` records each single step and the general registers that changed since the previous step. `tracefind` filters those rows. `traceload <row>` copies that row's general registers back and leaves memory as it is. `trace over <count>` does the same and steps over a call that leaves the current module, including a PLT import such as `usleep`. `trace 40 if rax==1` stops when the expression becomes true. `profile` lists executed instructions with the highest hit counts first. `log save <path>` writes the log. `ai 40` steps into that many instructions, and `ao 40` steps over calls. The window shows each stop. Pause ends it early. Each stop and each traced instruction is a hit-trace record: the address is an instruction start, the listing will not swallow that start inside a longer guess, and a breakpoint counts how many times it fired. `hittrace` lists the counts. Direct call and jump targets seen on those instructions become cross-references.
- Expressions are hexadecimal, as in OllyDbg. `0n` is decimal. `[]` reads a qword. A source location is an address: `loop.c:11` is the first instruction of that line, and the line number is decimal. `bp loop.c:11` breaks there.
- Scan values are decimal unless written `0x`. Types: integers, f32, f64, strings, and byte patterns. Next scan, freeze, and a two-level pointer scan.
- `analyze` finds calls, function starts, and strings. A gcc-style relative jump table (`lea` of the table, `movsxd` of a scaled dword, `add`, `jmp`) and an absolute one (`jmp qword ptr [index*8+table]`) each become one cross-reference per case, labeled `case_<addr>`. `xref` lists callers and those case edges.
- `dec <symbol>` decompiles that function with the installed Ghidra, one address on each C line that came from an instruction. Before that, proven instruction starts and taken edges from the run are applied: a start that falls inside a static instruction clears that instruction, and a taken call or jump is recorded as a reference. The window starts that work in the background and keeps responding. The C lands in the decompile tab. The command line waits. The C is cached until a new start or edge is recorded. Ghidra is external. `caps` says `missing` when it is not installed.
- `graph <expr>` splits the procedure into blocks at jumps and returns. A direct `call` is listed on its block and is not followed. Recorded switch edges are successors too. The graph tab shows the last result.
- A direct call to a known C library function shows the argument names, for example `usleep(usec)`. A comment you set yourself is kept in front of that. The names are not the values in the registers. `findasm call usleep` finds those call sites.
- `asm <addr> <instruction>` writes one instruction. It accepts registers, immediates, `[reg]`, `[reg+disp]`, `[rip+disp]`, and `[base+index*scale+disp]` with scale 1, 2, 4, or 8, plus `lea`, `syscall`, `leave`, shifts, `not`, `neg`, `xchg`, and `imul`.
- Sessions save labels, comments, bookmarks, breakpoints, watches, and a note. `note hello` sets it. Plugins are not loaded from a session. `mapalloc` creates a readable and writable mapping. `mapprot` changes its protection. `threadstart` starts a thread at an address in that mapping. `findwrite` and `findaccess` log the instruction that touched an address and keep running until a cap. A module whose names live in a `.gnu_debuglink` file still resolves those names.
- `speed 2` makes `clock_gettime` on the realtime and monotonic clocks advance twice as fast. `speed 1` leaves them alone. The factor is decimal. `ptr <addr> 3` prints a pointer chain of that depth. Following the chain reads the value. `table add score box u32 55` stores a named entry at a module offset. Saving it, restarting, loading it, and `table apply score` writes that value at the new load address.
- Plugins are in-process shared libraries. They are not sandboxed: they run with the debugger's privileges. The C ABI is `include/gbd_plugin.h`, and the exported symbol is `oliver_plugin`. A plugin whose ABI does not match is not initialized.
- The window's panels are also an in-process library, `view/`, with the ABI in `include/gbd_view.h`. The host keeps the debug session. When a file under `view/src` changes, the host rebuilds that library and loads it without detaching. A view whose ABI does not match is not called. Text you typed and the breakpoints you set stay, because they live in the host.

The command `caps` lists what is built in and what is left open. Graph layout, the assembler, and `script.lua` are built in. `lua <file>` runs a script, and `command()` in that script runs a debugger command. Windows and macOS backends, SEH, and handle lists stay open. `speedhack` is built in. `complete profi` prints `profile` and does not run it. Tab in the command field inserts that name and does not run it. `struct define` names fields, and `struct <name> <addr>` prints the integers at those offsets. `hitdec` names the conditional arm the hit trace executed.

0.2.0-alpha.3 records more of a stop. The listing marks calls, jumps, constants, breakpoints, and patched bytes, and a backward branch draws a gutter mark. `trace <count> text <words>` and `trace <count> range <start> <end>` keep the rows that pass. `trace save` and `trace diff` name an address present in only one trace. A stepped line shows its hit count. `unhit` runs until an instruction the hit trace has not recorded. `profile time` orders by time spent. `bprange` plants a breakpoint on every instruction in a short range. `lm` shows entry, size, `dwarf` or `none`, and a version string from `.comment` or `version none`. `threads` shows scheduler priority, `suspended`, and each thread's `fs` base. `maps` labels `stack`, `heap`, `image`, and `anonymous`. `imports` lists PLT names such as `usleep`. `exports` lists the program's defined symbols. `mapdump` writes one mapping. `entrypause on` stops at `_start`. `children on` keeps both fork children stopped, and `child 2` uses the second while the parent stays traced. Hex mode `dis` shows `dump dis`. `findseq` reads the current maps before it searches. The plain listing still stops at 40 hits. `findseq last` and `findseq up` return the highest match, or the nearest match at or below the address, including a prologue in `libc`.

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

## Lua scripting

`lua <file> [args...]` runs a Lua 5.4 script in an embedded interpreter. `lua -e <code>` runs one line, and `lua --help` lists the API. Scripts written for the earlier subset, such as `return command("regs")`, still work.

```lua
local box = dbg.symbol("box")
local calls = 0

dbg.breakpoint("hit", function(hit)
  calls = calls + 1
  log(string.format("hit %d from %s, box=%d", hit.hits, dbg.hex(dbg.read_u64(dbg.reg("rsp"))), dbg.read_u32(box)))
  dbg.write_u32(box, 0)
  return calls == 3   -- true stops here; false or nil keeps running
end)

local stop = command("g")
print(stop)
print(dbg.hex(dbg.reg("rip")))
```

- `command(line)` runs any debugger command and returns its output. A failed command raises a Lua error, which `pcall` can catch. Inside a script, commands that resume the process wait for the next stop, in the window too.
- `dbg.reg(name)`, `dbg.set_reg(name, value)`, and `dbg.regs()` read and write registers and flags.
- `dbg.read`, `dbg.read_bytes`, `dbg.read_cstr`, and `dbg.write` handle raw bytes. `dbg.read_u32(addr)` and `dbg.write_u32(addr, value)` and the other `u8`–`u64`, `i8`–`i64`, `f32`, and `f64` forms handle typed values. Writes are recorded as patches, like `eb`.
- An address is a Lua integer or a debugger expression in a string, such as `"main+10"`. Lua numbers are decimal unless written `0x`. Numbers inside command and expression strings stay hexadecimal.
- `dbg.breakpoint(addr, fn, opts)` attaches a callback. `opts` can hold `once = true`, `condition = "rax == 1"`, or `kind = "w"` (`"rw"`, `"x"`) with `len`. The callback gets `addr`, `hits`, `rip`, `tid`, `pid`, and `kind`. It returns `true` to stop and anything false to continue. An error in a callback is logged and stops the process. A callback cannot run commands that start, stop, resume, or switch the process or its threads, or that change how it runs, such as `restart`, `g`, `trace`, `only`, `thread`, and `signal`.
- `dbg.run()`, `dbg.step()`, `dbg.step_over()`, `dbg.step_out()`, and `dbg.run_to(addr)` resume and return a table describing the stop. `dbg.disasm`, `dbg.modules`, `dbg.threads`, `dbg.callstack`, `dbg.breakpoints`, `dbg.eval`, `dbg.symbol`, and `dbg.name` inspect the process.
- `log(...)` writes to the debugger log. `print(...)` goes to the command output, followed by the values the script returns. In a callback, `print` writes to the log.

Globals and callbacks stay for the life of the debugger, so callbacks also fire when you later run from the window or the command line. Callbacks follow their breakpoints across `restart`. `lua --reset` clears the Lua state and removes the breakpoints scripts created. Callbacks are not saved in session files.

Scripts are not sandboxed. They have the standard `io` and `os` libraries, except `os.exit`, and can run any debugger command. A script may spend 10 seconds running Lua, and a callback 1 second. Time spent waiting for the process or inside `command()` does not count. `pcall` cannot catch this limit. The interpreter is limited to 256 MiB.

In the window, a script runs in short slices and the window stays responsive. While it runs, **Stop script**, Esc, F12, or the pause button ends the script and pauses the process it was waiting for. Other commands wait until the script ends. A call that waits for the process has to be made from the script body, where `pcall` is fine, and not from inside a coroutine, a metamethod, or a C callback such as a `table.sort` comparator. Code in those places is stopped after 2 seconds. One long debugger command, such as `dec`, or a blocking `os` or `io` call finishes before the window responds again.

## Test

```
cargo test --lib --test live --test hostile
```

The live tests drive a small fixture under ptrace. They need to be allowed to trace their own children.

The license is MIT. See `LICENSE`.

GitHub Actions runs the tests and builds the Linux x86_64 binary and `liboliverdbg_view.so` on every push and pull request. A tag named `v*` also publishes `oliverdbg-<tag>-linux-x86_64.tar.gz` on that release. Put `oliverdbg` and `liboliverdbg_view.so` in the same directory to open the window. Rebuilding the panels from `view/src` needs this source tree.
