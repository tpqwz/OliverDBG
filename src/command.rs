use crate::debugger::{compare_trace_text, Debugger, Resume, StopInfo, StopReason};
use crate::error::{err, Result};
use crate::expr;
use crate::pattern::Pattern;
use crate::scan::{self, ScanMode, ValueType};
use std::path::Path;

pub fn execute(dbg: &Debugger, line: &str) -> Result<String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(String::new());
    }
    if let Some(text) = dbg.plugin_command(line) {
        return Ok(text);
    }
    let args = split_args(line);
    if args.is_empty() {
        return Ok(String::new());
    }
    let cmd = args[0].to_ascii_lowercase();
    let out = match cmd.as_str() {
        "help" | "?" => Ok(HELP.into()),
        "quit" | "q" | "exit" => Ok("quit".into()),
        "launch" | "open" => cmd_launch(dbg, &args[1..]),
        "loadlib" => {
            let path = need(&args, 1)?;
            dbg.load_library(Path::new(path))
        }
        "call" => cmd_call(dbg, &args[1..]),
        "cwd" => match args.get(1).map(String::as_str) {
            None => Ok(dbg.launch_cwd_text()),
            Some(dir) => dbg.set_launch_cwd(Some(dir)),
        }
        "core" => {
            let path = need(&args, 1)?;
            let stop = dbg.open_core(Path::new(path))?;
            Ok(fmt_stop(dbg, &stop))
        }
        "attach" => {
            let pid = need(&args, 1)?.parse::<i32>().map_err(|_| err("pid is not an integer"))?;
            if dbg.pid() == Some(pid) {
                return Ok(format!("already debugging {pid}"));
            }
            let stop = dbg.attach(pid)?;
            Ok(fmt_stop(dbg, &stop))
        }
        "detach" => {
            dbg.detach()?;
            Ok("detached".into())
        }
        "kill" => {
            dbg.kill()?;
            Ok("killed".into())
        }
        "restart" => {
            let stop = dbg.restart()?;
            Ok(fmt_launch(dbg, &stop))
        }
        "run" | "g" | "go" | "cont" => resume(dbg, Resume::Continue),
        "pause" | "break" => {
            dbg.interrupt()?;
            Ok("pause requested".into())
        }
        "step" | "si" | "t" | "sti" => resume(dbg, Resume::StepIn),
        "ai" | "animate" => resume(dbg, Resume::AnimateIn(animate_count(&args)?)),
        "ao" => resume(dbg, Resume::AnimateOver(animate_count(&args)?)),
        "srcstep" | "ss" => resume(dbg, Resume::Source),
        "srcnext" | "sn" => resume(dbg, Resume::SourceOver),
        "stepover" | "so" | "p" | "sto" => resume(dbg, Resume::StepOver),
        "stepout" | "rtr" => resume(dbg, Resume::StepOut),
        "rtu" | "tilluser" => resume(dbg, Resume::TillUser),
        "runto" | "rt" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            resume(dbg, Resume::RunTo(addr))
        }
        "bp" => cmd_bp(dbg, line),
        "bpo" => cmd_bpo(dbg, line),
        "bph" => cmd_bph(dbg, line),
        "bpm" | "whatwrite" => cmd_bpm(dbg, &cmd, line),
        "bplog" => cmd_bplog(dbg, line),
        "bc" => {
            let arg = need(&args, 1)?;
            if arg == "*" {
                let n = dbg.clear_breakpoints()?;
                return Ok(format!("cleared {n}"));
            }
            let addr = dbg.eval(arg)?;
            dbg.remove_bp_at(addr)?;
            Ok(format!("cleared {addr:#x}"))
        }
        "bl" => Ok(fmt_bps(dbg)),
        "bd" => {
            let arg = need(&args, 1)?;
            if arg == "*" {
                let n = dbg.set_all_bp_enabled(false)?;
                return Ok(format!("disabled {n}"));
            }
            let addr = dbg.eval(arg)?;
            dbg.set_bp_enabled(addr, false)?;
            Ok(format!("disabled {addr:#x}"))
        }
        "be" => {
            let arg = need(&args, 1)?;
            if arg == "*" {
                let n = dbg.set_all_bp_enabled(true)?;
                return Ok(format!("enabled {n}"));
            }
            let addr = dbg.eval(arg)?;
            dbg.set_bp_enabled(addr, true)?;
            Ok(format!("enabled {addr:#x}"))
        }
        "regs" | "r" => fmt_regs(dbg),
        "fpu" => Ok(dbg.fpu_text()),
        "flag" => {
            let name = need(&args, 1)?;
            dbg.toggle_flag(name)
        }
        "set" => {
            let name = need(&args, 1)?;
            let value = dbg.eval(need(&args, 2)?)?;
            dbg.set_reg(name, value)?;
            Ok(format!("{name} = {value:#x}"))
        }
        "u" | "disasm" => cmd_disasm(dbg, &args[1..]),
        "listing" => cmd_listing(dbg, &args[1..]),
        "explain" => {
            if args.len() > 1 {
                let addr = dbg.eval(need(&args, 1)?)?;
                dbg.explain_at(addr)
            } else {
                dbg.explain()
            }
        }
        "db" => cmd_db(dbg, &args[1..]),
        "dump" => cmd_dump(dbg, &args[1..]),
        "elf" => {
            if args.len() > 1 {
                dbg.elf_named(&after_words(line, 1))
            } else {
                dbg.elf_dump()
            }
        }
        "heap" => dbg.heap_text(),
        "source" => cmd_source(dbg, &args[1..], line),
        "eb" => cmd_eb(dbg, &args[1..]),
        "stack" | "d" => {
            let n = opt_usize(&args, 1, 16)?;
            fmt_stack(dbg, n)
        }
        "callstack" | "k" => fmt_callstack(dbg),
        "locals" => dbg.locals(),
        "modules" | "lm" => Ok(fmt_modules(dbg)),
        "sysmod" => cmd_sysmod(dbg, &args[1..]),
        "imports" => {
            if args.len() > 1 {
                Ok(dbg.imports_named(&after_words(line, 1)))
            } else {
                Ok(dbg.imports_text())
            }
        }
        "exports" => {
            if args.len() > 1 {
                Ok(dbg.exports_named(&after_words(line, 1)))
            } else {
                Ok(dbg.exports_text())
            }
        }
        "maps" => {
            let _ = dbg.refresh_maps();
            Ok(fmt_maps(dbg))
        }
        "mapdump" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let path = need(&args, 2)?;
            dbg.dump_map(addr, Path::new(path))
        }
        "threads" => Ok(fmt_threads(dbg)),
        "entrypause" => match args.get(1).map(String::as_str) {
            None => Ok(dbg.first_pause_name()),
            Some(mode) => dbg.set_first_pause(mode),
        }
        "children" => match args.get(1).map(String::as_str) {
            Some("on") => {
                dbg.set_keep_children(true)?;
                Ok("children on".into())
            }
            Some("off") => {
                dbg.set_keep_children(false)?;
                Ok("children off".into())
            }
            None => Ok(dbg.child_list()),
            _ => Err(err("children [on|off]")),
        },
        "child" => {
            let index = need(&args, 1)?.parse::<usize>().map_err(|_| err("child index is not an integer"))?;
            if index == 0 {
                return Err(err("child index starts at 1"));
            }
            dbg.select_child(index - 1)
        }
        "lua" => {
            let path = need(&args, 1)?;
            let source = std::fs::read_to_string(path).map_err(|e| err(format!("lua: {e}")))?;
            crate::lua::run(&source, |line| execute(dbg, line))
        }
        "threadbreak" => cmd_threadbreak(dbg, &args[1..]),
        "threadexit" => cmd_threadexit(dbg, &args[1..]),
        "thread" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.select_thread(tid)?;
            Ok(format!("thread {tid}"))
        }
        "only" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.only_thread(tid)?;
            Ok(format!("only {tid}"))
        }
        "suspend" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.suspend_thread(tid)
        }
        "resume" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.resume_thread(tid)
        }
        "killthread" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.kill_thread(tid)
        }
        "priority" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            let nice = need(&args, 2)?.parse::<i32>().map_err(|_| err("nice is not an integer"))?;
            dbg.set_thread_priority(tid, nice)
        }
        "threadname" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            if args.len() == 2 {
                dbg.thread_name(tid, None)
            } else {
                let name = after_words(line, 2);
                dbg.thread_name(tid, Some(name.trim()))
            }
        }
        "modbreak" => cmd_modbreak(dbg, &args[1..]),
        "forkfollow" => {
            let off = args.get(1).is_some_and(|s| s == "off");
            dbg.set_follow_fork(!off)?;
            Ok(if off { "forkfollow off".into() } else { "forkfollow on".into() })
        }
        "font" | "color" | "shortcut" | "dock" => {
            let path = crate::windowset::default_path();
            let mut prefs = crate::windowset::read(&path);
            let msg = crate::windowset::apply(&mut prefs, line)?;
            crate::windowset::store(&path, &prefs)?;
            Ok(msg)
        }
        "note" => {
            if args.len() == 1 {
                Ok(dbg.note())
            } else {
                let text = after_words(line, 1);
                dbg.set_note(text.trim());
                Ok(text.trim().to_string())
            }
        }
        "findwrite" | "findaccess" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let cap = if args.len() > 2 {
                args[2].parse::<u32>().map_err(|_| err("cap is 1..=64"))?
            } else {
                8
            };
            dbg.find_mem(addr, args[0] == "findaccess", cap)
        }
        "mapalloc" => {
            let len = dbg.eval(need(&args, 1)?)?;
            let addr = dbg.map_alloc(len)?;
            Ok(format!("{addr:#x}"))
        }
        "mapprot" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let spec = need(&args, 2)?;
            dbg.map_prot(addr, spec)?;
            Ok(format!("prot {addr:#x} {spec}"))
        }
        "threadstart" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let tid = dbg.start_thread(addr)?;
            Ok(format!("thread {tid}"))
        }
        "sym" => {
            let name = need(&args, 1)?;
            let addr = dbg.symbol(name)?;
            Ok(format!("{name} = {addr:#x}"))
        }
        "names" => {
            let filter = after_words(line, 1);
            let rows = dbg.names(filter.trim());
            if rows.is_empty() {
                return Ok("no names".into());
            }
            Ok(rows
                .iter()
                .map(|row| format!("{:#x}  {}  {}", row.addr, row.module, row.name))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "bm" | "bookmark" => {
            if args.len() == 1 {
                return Ok(dbg.bookmark_text());
            }
            let addr = dbg.eval(need(&args, 1)?)?;
            if dbg.toggle_bookmark(addr)? {
                Ok(format!("bookmark {addr:#x}"))
            } else {
                Ok(format!("removed bookmark {addr:#x}"))
            }
        }
        "bm-" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.remove_bookmark(addr)?;
            Ok(format!("removed bookmark {addr:#x}"))
        }
        "label" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let name = need(&args, 2)?;
            dbg.set_label(addr, name);
            Ok(format!("label {name} at {addr:#x}"))
        }
        "comment" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let text = after_words(line, 2);
            dbg.set_comment(addr, text.trim());
            Ok(format!("comment at {addr:#x}"))
        }
        "comments" => Ok(dbg.comments_text(&after_words(line, 1))),
        "prototype" => dbg.prototype_command(&after_words(line, 1)),
        "switches" => dbg.switches_text(&after_words(line, 1)),
        "cascades" => dbg.cascades_text(&after_words(line, 1)),
        "loops" => dbg.loops_text(&after_words(line, 1)),
        "predict" => dbg.predict_text(),
        "watch" => {
            let expr = after_words(line, 1);
            dbg.add_watch(expr.trim())?;
            Ok(format!("watching {}", expr.trim()))
        }
        "watches" => Ok(fmt_watches(dbg)),
        "unwatch" => {
            let expr = after_words(line, 1);
            dbg.remove_watch(expr.trim())?;
            Ok(format!("removed watch {}", expr.trim()))
        }
        "trace" => cmd_trace(dbg, line, &args),
        "unhit" => {
            let stop = dbg.run_until_unhit()?;
            Ok(fmt_stop(dbg, &stop))
        }
        "bprange" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let len = dbg.eval(need(&args, 2)?)?;
            let n = dbg.break_range(addr, len)?;
            Ok(format!("{n} breakpoints from {addr:#x}"))
        }
        "tracefind" => Ok(dbg.trace_find(&after_words(line, 1))),
        "traceload" => {
            let index = need(&args, 1)?.parse::<usize>().map_err(|_| err("trace row is not an integer"))?;
            dbg.trace_load(index)?;
            Ok(format!("loaded trace row {index}"))
        }
        "traceview" => {
            if args.get(1).map(String::as_str) == Some("off") {
                dbg.trace_view_clear();
                return Ok("live registers".into());
            }
            let index = need(&args, 1)?.parse::<usize>().map_err(|_| err("trace row is not an integer"))?;
            dbg.trace_view(index)
        }
        "hittrace" => Ok(dbg.hittrace()),
        "hitdec" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.hit_decompile(addr)
        }
        "complete" => Ok(complete(args.get(1).map(String::as_str).unwrap_or(""))),
        "struct" => cmd_struct(dbg, &args[1..]),
        "decode" => cmd_decode(dbg, &args[1..]),
        "limits" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            Ok(dbg.limits(addr))
        }
        "calltree" => {
            let addr = if args.len() < 2 {
                dbg.stop().map(|s| s.rip).ok_or_else(|| err("calltree <expr>"))?
            } else {
                dbg.eval(&args[1])?
            };
            Ok(dbg.call_tree(addr))
        }
        "refs" => {
            if args.get(1).is_some_and(|s| s == "keep") {
                let addr = dbg.eval(need(&args, 2)?)?;
                dbg.keep_ref(addr);
                Ok(format!("kept {addr:#x}"))
            } else {
                dbg.refs_text()
            }
        }
        "sig" => dbg.signatures(args.get(1).map(String::as_str).unwrap_or("")),
        "libscan" => {
            if args.len() < 2 {
                Err(err("libscan <path>"))
            } else {
                dbg.library_scan(&args[1..])
            }
        }
        "profile" => {
            if args.get(1).is_some_and(|word| word == "time") {
                Ok(dbg.profile_time())
            } else if args.len() == 1 {
                Ok(dbg.profile())
            } else {
                Err(err("profile [time]"))
            }
        }
        "graph" => {
            let rest = after_words(line, 1);
            let addr = if rest.trim().is_empty() {
                dbg.stop().map(|s| s.rip).ok_or_else(|| err("graph needs an address"))?
            } else {
                dbg.eval(rest.trim())?
            };
            dbg.graph(addr)
        }
        "dec" | "decompile" => dbg.decompile(&after_words(line, 1)),
        "find" => cmd_find(dbg, line),
        "findnext" => cmd_findnext(dbg),
        "findasm" => dbg.find_asm(&after_words(line, 1)),
        "findseq" => dbg.find_seq(&after_words(line, 1)),
        "findconst" => dbg.find_const(&after_words(line, 1)),
        "findinter" => dbg.find_inter(&after_words(line, 1)),
        "searchhist" => cmd_searchhist(dbg, &args),
        "xref" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.note_ref_target(addr);
            let xs = dbg.xrefs(addr);
            if xs.is_empty() {
                Ok(format!("no xrefs to {addr:#x}"))
            } else {
                Ok(xs.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join("\n"))
            }
        }
        "analyze" => dbg.analyze(),
        "mark" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            Ok(dbg.mark_proc(addr))
        }
        "unmark" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.unmark_proc(addr)
        }
        "procs" => {
            let rows = dbg.procedures();
            if rows.is_empty() {
                Ok("no procedures".into())
            } else {
                Ok(rows.iter().map(|addr| format!("{addr:#x}")).collect::<Vec<_>>().join("\n"))
            }
        }
        "nproc" | "nextproc" => cmd_neighbor_proc(dbg, &args[1..], true),
        "pproc" | "prevproc" => cmd_neighbor_proc(dbg, &args[1..], false),
        "nref" | "nextref" => cmd_neighbor_ref(dbg, &args[1..], true),
        "pref" | "prevref" => cmd_neighbor_ref(dbg, &args[1..], false),
        "reanalyze" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let len = opt_u64(&args, 2, 0x40)?;
            dbg.reanalyze(addr, len)
        }
        "scan" => cmd_scan(dbg, &args[1..], true),
        "nextscan" => cmd_scan(dbg, &args[1..], false),
        "scanlist" => Ok(fmt_hits(dbg)),
        "freeze" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let len = opt_usize(&args, 2, 4)?;
            dbg.freeze_at(addr, len)?;
            Ok(format!("frozen {len} bytes at {addr:#x}"))
        }
        "unfreeze" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.unfreeze_at(addr);
            Ok(format!("unfrozen {addr:#x}"))
        }
        "freezes" => Ok(fmt_freezes(dbg)),
        "ptr" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let depth = opt_u8(&args, 2, 1)?;
            let rows = dbg.pointer_chains(addr, depth)?;
            if rows.is_empty() {
                Ok(format!("no pointers to {addr:#x}"))
            } else {
                Ok(rows
                    .iter()
                    .take(40)
                    .map(|chain| {
                        chain.iter().map(|addr| format!("{addr:#x}")).collect::<Vec<_>>().join(" -> ")
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
        }
        "speed" => {
            if args.len() == 1 {
                Ok(format!("{}", dbg.speed()))
            } else {
                let factor = args[1].parse::<f64>().map_err(|_| err("speed <factor>, decimal"))?;
                dbg.set_speed(factor)
            }
        }
        "table" => cmd_table(dbg, line, &args[1..]),
        "asm" => cmd_asm(dbg, line, &args[1..]),
        "column" => {
            let which = need(&args, 1)?;
            let on = args.get(2).is_none_or(|s| s != "off");
            if which != "bytes" {
                return Err(err("column bytes on|off"));
            }
            dbg.set_show_bytes(on);
            Ok(if on { "column bytes on".into() } else { "column bytes off".into() })
        }
        "patches" => Ok(fmt_patches(dbg)),
        "filediff" => dbg.file_diff_text(),
        "patchfile" => {
            let path = need(&args, 1)?;
            let n = dbg.write_patch_file(std::path::Path::new(path))?;
            Ok(format!("wrote {n} bytes to {path}"))
        },
        "restore" => {
            if args.len() == 1 {
                let n = dbg.restore_patches()?;
                Ok(format!("restored {n} patches"))
            } else {
                let addr = dbg.eval(need(&args, 1)?)?;
                dbg.restore_patch(addr)?;
                Ok(format!("restored patch at {addr:#x}"))
            }
        }
        "session" => cmd_session(dbg, &args[1..]),
        "plugin" => {
            if args.get(1).map(|s| s.as_str()) != Some("load") {
                return Err(err("plugin load <path>"));
            }
            let path = need(&args, 2)?;
            let name = dbg.load_plugin(Path::new(path))?;
            Ok(format!("loaded {name}"))
        }
        "plugins" => {
            let list = dbg.plugins();
            if list.is_empty() {
                Ok("no plugins".into())
            } else {
                Ok(list.join("\n"))
            }
        }
        "caps" => Ok(dbg
            .capabilities()
            .into_iter()
            .map(|(name, state)| format!("{state}\t{name}"))
            .collect::<Vec<_>>()
            .join("\n")),
        "log" => {
            if args.get(1).is_some_and(|s| s == "save") {
                let path = need(&args, 2)?;
                let lines = dbg.log();
                let n = lines.len();
                std::fs::write(path, lines.join("\n")).map_err(|e| err(format!("log save: {e}")))?;
                Ok(format!("wrote {n} lines to {path}"))
            } else if args.len() == 1 {
                Ok(dbg.log().join("\n"))
            } else {
                Err(err("log [save <path>]"))
            }
        }
        "eval" => {
            let expr = after_words(line, 1);
            let v = dbg.eval_val(expr.trim())?;
            Ok(expr::show(v))
        }
        "signal" => {
            let which = need(&args, 1)?;
            if let Ok(sig) = which.parse::<i32>() {
                dbg.set_sig_act(sig, &need(&args, 2)?.to_ascii_lowercase())?;
                return Ok(format!("signal {sig} {}", args[2].to_ascii_lowercase()));
            }
            match which.to_ascii_lowercase().as_str() {
                "swallow" => dbg.signal_policy(true),
                "pass" => dbg.signal_policy(false),
                _ => Err(err("signal swallow|pass | signal <number> stop|pass|ignore")),
            }
        }
        other => resolve_prefix(dbg, line, other),
    };
    if let Ok(text) = &out {
        if listed_command(&cmd, &args) {
            let rows = result_rows(text);
            dbg.set_listed(&cmd, text, rows.clone());
            if keep_search(&cmd, &args) {
                dbg.remember_search(line, &cmd, text, rows);
            }
        }
    }
    out
}

fn listed_command(cmd: &str, args: &[String]) -> bool {
    if cmd == "refs" && args.get(1).is_some_and(|word| word == "keep") {
        return false;
    }
    matches!(
        cmd,
        "find" | "findnext" | "findasm" | "findseq" | "findconst" | "findinter" | "xref" | "refs" | "scanlist"
            | "nproc" | "nextproc" | "pproc" | "prevproc"
            | "nref" | "nextref" | "pref" | "prevref"
            | "comments"
            | "switches"
            | "cascades"
            | "loops"
    )
}

/// A new search keeps its list. `find` with no argument, and `findnext`, continue the last find.
fn keep_search(cmd: &str, args: &[String]) -> bool {
    if cmd == "find" && args.len() == 1 {
        return false;
    }
    if cmd == "refs" && args.get(1).is_some_and(|word| word == "keep") {
        return false;
    }
    matches!(
        cmd,
        "find" | "findasm" | "findseq" | "findconst" | "findinter" | "xref" | "refs"
    )
}

fn cmd_searchhist(dbg: &Debugger, args: &[String]) -> Result<String> {
    if args.len() == 1 {
        return Ok(fmt_searchhist(dbg));
    }
    if args.len() != 2 {
        return Err(err("searchhist [n]"));
    }
    let n = args[1]
        .parse::<usize>()
        .map_err(|_| err("searchhist [n]"))?;
    dbg.recall_search(n)
}

fn fmt_searchhist(dbg: &Debugger) -> String {
    let kept = dbg.search_hist();
    if kept.is_empty() {
        return "no searches".into();
    }
    kept.iter()
        .enumerate()
        .map(|(i, item)| format!("{}  {}", i + 1, item.name))
        .collect::<Vec<_>>()
        .join("\n")
}

/// First address on a search or reference line. `refs` prints `code <from> -> <to>`,
/// and the click follows the instruction that named the target.
pub fn result_rows(text: &str) -> Vec<crate::debugger::ResultRow> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if let Some(addr) = result_addr(line) {
            rows.push(crate::debugger::ResultRow {
                addr,
                text: line.to_string(),
            });
        }
        if rows.len() >= crate::error::MAX_SEARCH_HITS {
            break;
        }
    }
    rows
}

fn result_addr(line: &str) -> Option<u64> {
    let line = line.trim();
    if line.is_empty()
        || line.starts_with("not ")
        || line.starts_with("no ")
        || line.ends_with(" shown")
    {
        return None;
    }
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;
    let tok = if first == "code" || first == "const" {
        tokens.next()?
    } else {
        first
    };
    let hex = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")).unwrap_or(tok);
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // A bare decimal count is not an address. Search output writes 0x.
    if !tok.starts_with("0x") && !tok.starts_with("0X") && hex.len() < 4 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn cmd_trace(dbg: &Debugger, line: &str, args: &[String]) -> Result<String> {
    match args.get(1).map(String::as_str) {
        Some("save") => {
            let path = need(args, 2)?;
            return dbg.trace_save(Path::new(path));
        }
        Some("diff") => {
            let left = std::fs::read_to_string(need(args, 2)?).map_err(|e| err(format!("trace diff: {e}")))?;
            let right = if args.len() > 3 {
                std::fs::read_to_string(&args[3]).map_err(|e| err(format!("trace diff: {e}")))?
            } else {
                dbg.trace_lines().join("\n")
            };
            return Ok(compare_trace_text(&left, &right));
        }
        _ => {}
    }
    let over = args.get(1).is_some_and(|s| s == "over");
    let count_at = if over { 2 } else { 1 };
    let n = need(args, count_at)?
        .parse::<u32>()
        .map_err(|_| err("trace count is not an integer"))?;
    let rest = after_words(line, count_at + 1);
    let (cond, text, range) = parse_trace_tail(dbg, rest.trim())?;
    dbg.set_trace_limits(cond, text, range);
    if over {
        resume(dbg, Resume::TraceOver(n))
    } else {
        resume(dbg, Resume::Trace(n))
    }
}

fn parse_trace_tail(dbg: &Debugger, rest: &str) -> Result<(Option<String>, Option<String>, Option<(u64, u64)>)> {
    const USAGE: &str = "trace [over] <count> [if <expr> | text <words> | range <start> <end>]";
    if rest.is_empty() {
        return Ok((None, None, None));
    }
    if let Some(expr) = clause(rest, "if") {
        if expr.is_empty() {
            return Err(err("trace condition is empty"));
        }
        return Ok((Some(expr.to_string()), None, None));
    }
    if let Some(body) = clause(rest, "text") {
        if body.is_empty() {
            return Err(err("trace text is empty"));
        }
        return Ok((None, Some(body.to_string()), None));
    }
    if let Some(body) = clause(rest, "range") {
        let mut parts = body.split_whitespace();
        let start_tok = parts.next().ok_or_else(|| err("trace range needs a start and an end"))?;
        let end_tok = parts.next().ok_or_else(|| err("trace range needs a start and an end"))?;
        if parts.next().is_some() {
            return Err(err("trace range takes a start and an end"));
        }
        let start = dbg.eval(start_tok)?;
        let end = dbg.eval(end_tok)?;
        let (start, end) = if start <= end { (start, end) } else { (end, start) };
        return Ok((None, None, Some((start, end))));
    }
    Err(err(USAGE))
}

/// The words after `word` when `rest` starts with that word and a space.
fn clause<'a>(rest: &'a str, word: &str) -> Option<&'a str> {
    let body = rest.strip_prefix(word)?;
    if body.starts_with(|c: char| !c.is_whitespace()) {
        return None;
    }
    Some(body.trim())
}

const COMMANDS: &[&str] = &[
    "help", "quit", "q", "exit", "launch", "open", "loadlib", "call", "cwd", "core", "attach", "detach", "kill", "restart", "run", "g",
    "go", "cont", "pause", "break", "step", "si", "t", "sti", "ai", "animate", "ao", "srcstep", "ss",
    "srcnext", "sn", "stepover", "so", "p", "sto", "stepout", "rtr", "rtu", "tilluser", "runto", "rt", "bp", "bpo", "bph",
    "bpm", "whatwrite", "bplog", "bc", "bl", "bd", "be", "regs", "r", "flag", "set", "fpu", "u",
    "disasm", "listing", "explain", "db", "dump", "elf", "heap", "source", "eb", "stack", "d", "callstack", "k", "locals", "modules", "lm", "sysmod", "imports", "exports", "maps", "mapdump", "column",
    "threads", "threadbreak", "threadexit", "thread", "threadstart", "only", "suspend", "resume", "killthread", "priority", "threadname", "modbreak", "forkfollow", "entrypause", "children", "child", "lua", "font", "color", "shortcut", "dock", "note", "sym", "names", "bm", "bookmark", "bm-", "label", "comment", "comments", "prototype",
    "watch", "watches", "unwatch", "trace", "tracefind", "traceload", "traceview", "unhit", "bprange", "hittrace", "hitdec", "complete", "struct", "decode", "profile", "graph", "dec", "decompile", "find",
    "findasm", "findseq", "findconst", "findinter", "findnext", "findwrite", "findaccess", "mapalloc", "mapprot", "xref", "searchhist", "analyze", "mark", "unmark", "procs", "nproc", "nextproc", "pproc", "prevproc", "nref", "nextref", "pref", "prevref", "reanalyze", "scan", "nextscan", "scanlist",
    "freeze", "unfreeze", "freezes", "ptr", "speed", "table", "asm", "patches", "filediff", "patchfile", "restore", "session", "plugin", "plugins",
    "caps", "log", "eval", "signal", "limits", "calltree", "refs", "sig", "libscan", "switches", "cascades", "loops", "predict",
];

/// Unique command-field completion. Ambiguous and unknown prefixes stay unreplaced.
pub fn complete_field(text: &str) -> Option<String> {
    let prefix = text.trim();
    if prefix.is_empty() || prefix.contains(char::is_whitespace) {
        return None;
    }
    let reply = complete(prefix);
    if reply.starts_with("no command") || reply.contains(' ') {
        None
    } else {
        Some(reply)
    }
}

pub fn complete(prefix: &str) -> String {
    let mut hits: Vec<&str> = COMMANDS.iter().copied().filter(|name| name.starts_with(prefix)).collect();
    hits.sort_unstable();
    hits.dedup();
    if hits.iter().any(|name| *name == prefix) {
        return prefix.to_string();
    }
    match hits.as_slice() {
        [] => format!("no command {prefix}"),
        [one] => (*one).to_string(),
        many => many.join(" "),
    }
}

fn cmd_decode(dbg: &Debugger, args: &[String]) -> Result<String> {
    let addr = dbg.eval(args.first().ok_or_else(|| err("decode <addr> ptr|str|struct <name>"))?)?;
    match args.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("ptr") | Some("pointer") => {
            let bytes = dbg.read_mem(addr, 8)?;
            let value = u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]));
            Ok(format!("pointer {value:#x}"))
        }
        Some("str") | Some("string") => {
            let bytes = dbg.read_mem(addr, 64)?;
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            let text = String::from_utf8_lossy(&bytes[..end]);
            Ok(format!("string {text}"))
        }
        Some("struct") => {
            let name = args.get(2).ok_or_else(|| err("decode <addr> struct <name>"))?;
            dbg.show_struct(name, addr)
        }
        _ => Err(err("decode <addr> ptr|str|struct <name>")),
    }
}

fn cmd_struct(dbg: &Debugger, args: &[String]) -> Result<String> {
    if args.first().map(String::as_str) == Some("define") {
        let name = args.get(1).ok_or_else(|| err("struct define <name> <field> <off> <size> ..."))?;
        let rest = &args[2..];
        if rest.len() < 6 || rest.len() % 3 != 0 {
            return Err(err("struct define <name> <field> <off> <size> <field> <off> <size>"));
        }
        let mut fields = Vec::new();
        for chunk in rest.chunks(3) {
            let offset = parse_dec_or_hex(&chunk[1])?;
            fields.push((chunk[0].clone(), offset, chunk[2].clone()));
        }
        dbg.define_struct(name, fields)?;
        return Ok(format!("struct {name}"));
    }
    let name = args.first().ok_or_else(|| err("struct <name> <addr>"))?;
    let addr = dbg.eval(args.get(1).ok_or_else(|| err("struct <name> <addr>"))?)?;
    dbg.show_struct(name, addr)
}

fn parse_dec_or_hex(text: &str) -> Result<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| err("not a number"))
    } else {
        text.parse::<u64>().map_err(|_| err("not a number"))
    }
}

fn resolve_prefix(dbg: &Debugger, line: &str, cmd: &str) -> Result<String> {
    let mut hits: Vec<&str> = COMMANDS.iter().copied().filter(|name| name.starts_with(cmd)).collect();
    hits.sort_unstable();
    hits.dedup();
    match hits.as_slice() {
        [] => Err(err(format!("unknown command {cmd}. try help"))),
        [one] => {
            let rest = after_words(line, 1);
            let rewritten = if rest.trim().is_empty() {
                (*one).to_string()
            } else {
                format!("{one} {}", rest.trim())
            };
            execute(dbg, &rewritten)
        }
        many => Err(err(format!("ambiguous: {}", many.join(", ")))),
    }
}

fn animate_count(args: &[String]) -> Result<u32> {
    let n = match args.get(1) {
        Some(text) => text.parse::<u32>().map_err(|_| err("animate count is not an integer"))?,
        None => 100,
    };
    Ok(n.clamp(1, 10_000))
}

fn resume(dbg: &Debugger, how: Resume) -> Result<String> {
    dbg.begin(how)?;
    if dbg.blocking() && dbg.animating() {
        return Ok(fmt_stop(dbg, &dbg.wait()?));
    }
    if let Some(stop) = dbg.poll()? {
        return Ok(fmt_stop(dbg, &stop));
    }
    if dbg.blocking() && dbg.is_running() {
        return Ok(fmt_stop(dbg, &dbg.wait()?));
    }
    if dbg.is_running() {
        Ok("running".into())
    } else {
        Ok(dbg.stop().map(|s| fmt_stop(dbg, &s)).unwrap_or_else(|| "stopped".into()))
    }
}

fn cmd_call(dbg: &Debugger, args: &[String]) -> Result<String> {
    let target = dbg.eval(args.first().ok_or_else(|| err("call <expr> [args...]"))?)?;
    let mut values = Vec::new();
    for arg in args.iter().skip(1) {
        values.push(dbg.eval(arg)?);
    }
    dbg.call_function(target, &values)
}

fn cmd_launch(dbg: &Debugger, args: &[String]) -> Result<String> {
    let mut rest = args;
    if rest.first().map(String::as_str) == Some("--cwd") {
        let dir = rest.get(1).ok_or_else(|| err("launch [--cwd <dir>] <path> [args...]"))?;
        dbg.set_launch_cwd(Some(dir))?;
        rest = rest.get(2..).unwrap_or(&[]);
    }
    let path = rest.first().ok_or_else(|| err("launch [--cwd <dir>] <path> [args...]"))?;
    let prog_args = rest.get(1..).unwrap_or(&[]).to_vec();
    let stop = dbg.launch(Path::new(path), &prog_args)?;
    Ok(fmt_launch(dbg, &stop))
}

fn fmt_launch(dbg: &Debugger, stop: &StopInfo) -> String {
    if dbg.is_running() {
        "running".into()
    } else {
        fmt_stop(dbg, stop)
    }
}

fn cmd_bp(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr_tok = need(&args, 1)?;
    let addr = dbg.eval(addr_tok)?;
    let rest = after_words(line, 2);
    let (log, log_text, condition, log_args, log_ret) = parse_bp_actions(&rest, false)?;
    dbg.set_soft_bp_full(addr, condition, false, log.then_some(log_text.unwrap_or_default()), false)?;
    dbg.set_call_log(addr, log_args, log_ret)?;
    Ok(format!("soft breakpoint at {addr:#x}"))
}

fn cmd_bpo(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(need(&args, 1)?)?;
    let rest = after_words(line, 2);
    let (_, _, condition, log_args, log_ret) = parse_bp_actions(&rest, false)?;
    dbg.set_soft_bp_full(addr, condition, false, None, true)?;
    dbg.set_call_log(addr, log_args, log_ret)?;
    Ok(format!("one-shot breakpoint at {addr:#x}"))
}

fn cmd_bplog(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(need(&args, 1)?)?;
    let rest = after_words(line, 2);
    let (_, log_text, condition, log_args, log_ret) = parse_bp_actions(&rest, true)?;
    dbg.set_soft_bp_full(addr, condition, true, log_text, false)?;
    dbg.set_call_log(addr, log_args, log_ret)?;
    Ok(format!("log breakpoint at {addr:#x}"))
}

/// Leading `args` and `ret` ask to log decoded arguments and the return value.
fn take_call_flags(body: &str) -> (bool, bool, &str) {
    let mut log_args = false;
    let mut log_ret = false;
    let mut rest = body.trim();
    loop {
        let Some(word) = rest.split_whitespace().next() else {
            break;
        };
        if word.eq_ignore_ascii_case("args") && !log_args {
            log_args = true;
            rest = rest[word.len()..].trim_start();
        } else if (word.eq_ignore_ascii_case("ret") || word.eq_ignore_ascii_case("retval")) && !log_ret {
            log_ret = true;
            rest = rest[word.len()..].trim_start();
        } else {
            break;
        }
    }
    (log_args, log_ret, rest)
}

/// `log` marks a breakpoint that writes its text. `if` is the stop or log condition.
/// `bplog` treats the whole remainder as log text, except a trailing `if`.
/// `args` and `ret` come first and are not log text.
fn parse_bp_actions(
    rest: &str,
    log_only: bool,
) -> Result<(bool, Option<String>, Option<String>, bool, bool)> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok((log_only, None, None, false, false));
    }
    let (body, condition) = split_if(rest);
    let condition = match condition {
        Some(expr) if expr.is_empty() => {
            return Err(err(if log_only {
                "bplog <addr> [args] [ret] [text] [if <expr>]"
            } else {
                "bp <addr> [args] [ret] [log [text]] [if <expr>]"
            }));
        }
        Some(expr) => Some(expr.to_string()),
        None => None,
    };
    let (log_args, log_ret, body) = take_call_flags(body);
    if log_only {
        let text = body.trim();
        let log_text = if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
        return Ok((true, log_text, condition, log_args, log_ret));
    }
    if body.is_empty() {
        return Ok((false, None, condition, log_args, log_ret));
    }
    let mut words = body.splitn(2, char::is_whitespace);
    let head = words.next().unwrap_or("");
    if !head.eq_ignore_ascii_case("log") {
        return Err(err("bp <addr> [args] [ret] [log [text]] [if <expr>]"));
    }
    let text = words.next().unwrap_or("").trim();
    let log_text = if text.is_empty() {
        Some(String::new())
    } else {
        Some(text.to_string())
    };
    Ok((true, log_text, condition, log_args, log_ret))
}

fn split_if(rest: &str) -> (&str, Option<&str>) {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let at_word = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if at_word
            && bytes.len() >= i + 2
            && bytes[i..].len() >= 2
            && rest[i..].get(..2).is_some_and(|w| w.eq_ignore_ascii_case("if"))
            && (i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace())
        {
            let before = rest[..i].trim_end();
            let after = rest[i + 2..].trim();
            return (before, Some(after));
        }
        i += 1;
    }
    (rest, None)
}

fn cmd_bph(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(need(&args, 1)?)?;
    let rest = after_words(line, 2);
    let (log, log_text, condition, log_args, log_ret) = parse_bp_actions(&rest, false).map_err(|_| {
        err("bph <addr> [args] [ret] [log [text]] [if <expr>]")
    })?;
    dbg.set_hw_bp_full(
        addr,
        "x",
        1,
        condition,
        false,
        log.then_some(log_text.unwrap_or_default()),
    )?;
    dbg.set_call_log(addr, log_args, log_ret)?;
    Ok(format!("hw exec at {addr:#x}"))
}

fn cmd_bpm(dbg: &Debugger, cmd: &str, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(args.get(1).map(String::as_str).ok_or_else(|| {
        err(if cmd == "whatwrite" {
            "whatwrite <addr> [size] [log [text]] [if <expr>]"
        } else {
            "bpm <addr> w|rw|x [size] [log [text]] [if <expr>]"
        })
    })?)?;
    let rest = after_words(line, 2);
    let (access, len, log, log_text, condition) = parse_mem_bp(&rest, cmd == "whatwrite")?;
    let placed = dbg.set_memory_bp_full(
        addr,
        &access,
        len,
        condition,
        false,
        log.then_some(log_text.unwrap_or_default()),
    )?;
    Ok(placed)
}

/// `bpm` keeps the access and size in front of the same `log` and `if` actions as `bp`.
fn parse_mem_bp(
    rest: &str,
    whatwrite: bool,
) -> Result<(String, u64, bool, Option<String>, Option<String>)> {
    let (body, condition) = split_if(rest);
    let condition = match condition {
        Some(expr) if expr.is_empty() => {
            return Err(err(if whatwrite {
                "whatwrite <addr> [size] [log [text]] [if <expr>]"
            } else {
                "bpm <addr> w|rw|x [size] [log [text]] [if <expr>]"
            }));
        }
        Some(expr) => Some(expr.to_string()),
        None => None,
    };
    let mut words = body.split_whitespace();
    let mut access = "w".to_string();
    if !whatwrite {
        if let Some(word) = words.clone().next() {
            let lower = word.to_ascii_lowercase();
            if matches!(lower.as_str(), "w" | "write" | "rw" | "access" | "x" | "exec") {
                access = lower;
                words.next();
            }
        }
    }
    let mut len = if access == "x" || access == "exec" { 1 } else { 4 };
    if let Some(word) = words.clone().next() {
        if word.eq_ignore_ascii_case("log") {
            // size stays at the default
        } else if let Ok(size) = parse_bp_size(word) {
            len = size;
            words.next();
        } else {
            return Err(err(format!("not an integer: {word}")));
        }
    }
    let tail: Vec<&str> = words.collect();
    let (log, log_text) = if tail.is_empty() {
        (false, None)
    } else if tail[0].eq_ignore_ascii_case("log") {
        let text = tail[1..].join(" ");
        (true, Some(text))
    } else {
        return Err(err(if whatwrite {
            "whatwrite <addr> [size] [log [text]] [if <expr>]"
        } else {
            "bpm <addr> w|rw|x [size] [log [text]] [if <expr>]"
        }));
    };
    Ok((access, len, log, log_text, condition))
}

fn parse_bp_size(word: &str) -> Result<u64> {
    if let Some(hex) = word.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|_| err(format!("not an integer: {word}")))
    } else {
        word.parse().map_err(|_| err(format!("not an integer: {word}")))
    }
}

fn cmd_asm(dbg: &Debugger, line: &str, args: &[String]) -> Result<String> {
    let verb = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    match verb.as_str() {
        "nops" => {
            let addr = dbg.eval(args.get(1).ok_or_else(|| err("asm nops <addr> <len>"))?)?;
            let len = parse_dec_or_hex(args.get(2).ok_or_else(|| err("asm nops <addr> <len>"))?)? as usize;
            let n = dbg.nop_fill(addr, len)?;
            Ok(format!("nops {n} at {addr:#x}"))
        }
        "copy" => {
            let addr = dbg.eval(args.get(1).ok_or_else(|| err("asm copy <addr> <len>"))?)?;
            let len = parse_dec_or_hex(args.get(2).ok_or_else(|| err("asm copy <addr> <len>"))?)? as usize;
            let n = dbg.byte_copy(addr, len)?;
            Ok(format!("copied {n}"))
        }
        "paste" => {
            let addr = dbg.eval(args.get(1).ok_or_else(|| err("asm paste <addr>"))?)?;
            let n = dbg.byte_paste(addr)?;
            Ok(format!("pasted {n} at {addr:#x}"))
        }
        "fill" => {
            let addr = dbg.eval(args.get(1).ok_or_else(|| err("asm fill <addr> <len> <byte>"))?)?;
            let len = parse_dec_or_hex(args.get(2).ok_or_else(|| err("asm fill <addr> <len> <byte>"))?)? as usize;
            let byte = parse_dec_or_hex(args.get(3).ok_or_else(|| err("asm fill <addr> <len> <byte>"))?)? as u8;
            let n = dbg.byte_fill(addr, len, byte)?;
            Ok(format!("filled {n} at {addr:#x}"))
        }
        _ => {
            let addr = dbg.eval(args.first().ok_or_else(|| err("asm <addr> <instruction>"))?)?;
            let text = after_words(line, 2);
            if text.trim().is_empty() {
                return Err(err("asm needs an instruction"));
            }
            let n = dbg.assemble_at(addr, text.trim())?;
            Ok(format!("assembled {n} bytes at {addr:#x}"))
        }
    }
}

fn cmd_listing(dbg: &Debugger, args: &[String]) -> Result<String> {
    let verb = args.first().ok_or_else(|| err("listing save <path> [addr]"))?;
    if !verb.eq_ignore_ascii_case("save") {
        return Err(err("listing save <path> [addr]"));
    }
    let path = Path::new(args.get(1).ok_or_else(|| err("listing save <path> [addr]"))?);
    let addr_args: Vec<String> = args.get(2).cloned().into_iter().collect();
    let text = cmd_disasm(dbg, &addr_args)?;
    std::fs::write(path, &text).map_err(|e| err(e.to_string()))?;
    Ok(format!("saved listing {}", path.display()))
}

fn cmd_neighbor_proc(dbg: &Debugger, args: &[String], forward: bool) -> Result<String> {
    let addr = if let Some(tok) = args.first() {
        dbg.eval(tok)?
    } else {
        dbg.stop().map(|stop| stop.rip).ok_or_else(|| err("no address"))?
    };
    let (found, name) = dbg.neighbor_proc(addr, forward)?;
    if name.is_empty() {
        Ok(format!("{found:#x}"))
    } else {
        Ok(format!("{found:#x}  {name}"))
    }
}

fn cmd_neighbor_ref(dbg: &Debugger, args: &[String], forward: bool) -> Result<String> {
    let addr = if let Some(tok) = args.first() {
        dbg.eval(tok)?
    } else {
        dbg.stop().map(|stop| stop.rip).ok_or_else(|| err("no address"))?
    };
    let (found, name) = dbg.neighbor_ref(addr, forward)?;
    if name.is_empty() {
        Ok(format!("{found:#x}"))
    } else {
        Ok(format!("{found:#x}  {name}"))
    }
}

fn cmd_disasm(dbg: &Debugger, args: &[String]) -> Result<String> {
    let addr = if let Some(tok) = args.first() {
        dbg.eval(tok)?
    } else {
        dbg.stop().map(|s| s.rip).ok_or_else(|| err("no address"))?
    };
    let n = opt_usize(args, 1, 12)?;
    let rows = dbg.disasm(addr, n)?;
    let mut out = String::new();
    for row in rows {
        let mark = if row.is_ip { ">" } else if row.is_bp { "*" } else { " " };
        let label = if row.label.is_empty() { String::new() } else { format!("{}:\n", row.label) };
        out.push_str(&label);
        let source = if row.source.is_empty() {
            String::new()
        } else {
            format!("  {}", row.source)
        };
        let gutter = match row.gutter.as_str() {
            "back" => "<",
            "forward" => ">",
            "loop" => "L",
            depth if depth.len() == 1 && depth.as_bytes()[0].is_ascii_digit() => depth,
            _ => " ",
        };
        let bytes = if dbg.show_bytes() { format!("{:<22} ", row.bytes) } else { String::new() };
        let hits = if row.hits > 0 {
            format!(" hits {}", row.hits)
        } else {
            String::new()
        };
        let at = dbg.loc(row.addr);
        out.push_str(&format!(
            "{mark}{gutter}{at:<16} [{:<11}] {bytes}{} {}{hits}{source}\n",
            row.class, row.text, row.comment
        ));
    }
    Ok(out)
}

const DUMP_USAGE: &str = "dump f32|f64|f80|utf16|dis|ascii|addr|u8|u16|u32|u64|i8|i16|i32|i64|x8|x16|x32|x64 <addr>";

fn cmd_dump(dbg: &Debugger, args: &[String]) -> Result<String> {
    let kind = args.first().map(|s| s.to_ascii_lowercase()).ok_or_else(|| err(DUMP_USAGE))?;
    let addr = dbg.eval(args.get(1).ok_or_else(|| err(DUMP_USAGE))?)?;
    if let Some((width, view)) = int_dump_kind(&kind) {
        return cmd_dump_int(dbg, addr, args, width, view);
    }
    match kind.as_str() {
        "f80" | "ld" | "tbyte" => {
            let n = opt_usize(args, 2, 1)?.clamp(1, 64);
            let bytes = dbg.read_mem(addr, n * 10)?;
            let mut out = String::new();
            for (i, chunk) in bytes.chunks(10).enumerate() {
                let mut buf = [0u8; 10];
                buf.copy_from_slice(chunk);
                out.push_str(&format!("{:016x}  {}\n", addr + i as u64 * 10, format_f80(buf)));
            }
            Ok(out)
        }
        "f32" => {
            let n = opt_usize(args, 2, 1)?.clamp(1, 64);
            let bytes = dbg.read_mem(addr, n * 4)?;
            let mut out = String::new();
            for (i, chunk) in bytes.chunks(4).enumerate() {
                let bits = u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4]));
                out.push_str(&format!("{:016x}  {}\n", addr + i as u64 * 4, f32::from_bits(bits)));
            }
            Ok(out)
        }
        "f64" => {
            let n = opt_usize(args, 2, 1)?.clamp(1, 64);
            let bytes = dbg.read_mem(addr, n * 8)?;
            let mut out = String::new();
            for (i, chunk) in bytes.chunks(8).enumerate() {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(chunk);
                out.push_str(&format!("{:016x}  {}\n", addr + i as u64 * 8, f64::from_bits(u64::from_le_bytes(buf))));
            }
            Ok(out)
        }
        "utf16" => {
            let n = opt_usize(args, 2, 16)?.clamp(1, 256);
            let bytes = dbg.read_mem(addr, n * 2)?;
            let mut units = Vec::new();
            for chunk in bytes.chunks(2) {
                if chunk.len() < 2 {
                    break;
                }
                let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
                if unit == 0 {
                    break;
                }
                units.push(unit);
            }
            Ok(String::from_utf16_lossy(&units))
        }
        "dis" => cmd_disasm(dbg, &args[1..]),
        "ascii" => {
            let n = opt_usize(args, 2, 16)?.clamp(1, 256);
            let bytes = dbg.read_mem(addr, n)?;
            Ok(bytes.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect())
        }
        "addr" => {
            let n = opt_usize(args, 2, 2)?.clamp(1, 32);
            let bytes = dbg.read_mem(addr, n * 8)?;
            let mut out = String::new();
            for (i, chunk) in bytes.chunks(8).enumerate() {
                let mut buf = [0u8; 8];
                buf[..chunk.len()].copy_from_slice(chunk);
                out.push_str(&format!("{:016x}  {:#x}\n", addr + i as u64 * 8, u64::from_le_bytes(buf)));
            }
            Ok(out)
        }
        _ => Err(err(DUMP_USAGE)),
    }
}

fn int_dump_kind(kind: &str) -> Option<(usize, char)> {
    let view = kind.chars().next()?;
    if view != 'u' && view != 'i' && view != 'x' {
        return None;
    }
    let width = match &kind[1..] {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        "64" => 8,
        _ => return None,
    };
    Some((width, view))
}

fn le_int(chunk: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf[..chunk.len()].copy_from_slice(chunk);
    u64::from_le_bytes(buf)
}

fn fmt_int(value: u64, width: usize, view: char) -> String {
    match view {
        'i' => match width {
            1 => format!("{}", value as i8),
            2 => format!("{}", value as i16),
            4 => format!("{}", value as i32),
            _ => format!("{}", value as i64),
        },
        'x' => format!("{:0width$x}", value, width = width * 2),
        _ => format!("{value}"),
    }
}

fn cmd_dump_int(dbg: &Debugger, addr: u64, args: &[String], width: usize, view: char) -> Result<String> {
    let n = opt_usize(args, 2, 1)?.clamp(1, 64);
    let bytes = dbg.read_mem(addr, n * width)?;
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(width).enumerate() {
        if chunk.len() < width {
            break;
        }
        out.push_str(&format!(
            "{:016x}  {}\n",
            addr + i as u64 * width as u64,
            fmt_int(le_int(chunk), width, view)
        ));
    }
    Ok(out)
}

/// Decode a 10-byte x87 extended value and print it the way `dump f32` prints a float.
pub(crate) fn format_f80(bytes: [u8; 10]) -> String {
    format!("{}", f80_to_f64(bytes))
}

fn f80_to_f64(bytes: [u8; 10]) -> f64 {
    let sig = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let se = u16::from_le_bytes([bytes[8], bytes[9]]);
    let sign = se & 0x8000 != 0;
    let exp = (se & 0x7fff) as i32;
    let signed = |bits: u64| f64::from_bits(bits | if sign { 1 << 63 } else { 0 });

    if exp == 0x7fff {
        if sig == 0x8000_0000_0000_0000 {
            return signed(0x7ff0_0000_0000_0000);
        }
        return f64::NAN;
    }
    if sig == 0 {
        return signed(0);
    }

    let mut mant = sig;
    let mut unbiased = if exp == 0 { -16382 } else { exp - 16383 };
    while mant & 0x8000_0000_0000_0000 == 0 {
        mant <<= 1;
        unbiased -= 1;
        if unbiased < -16446 {
            return signed(0);
        }
    }

    // Drop the explicit integer bit. 63 fraction bits round to the 52-bit f64 field.
    let frac = mant & 0x7fff_ffff_ffff_ffff;
    let mut fexp = unbiased + 1023;
    if fexp >= 0x7ff {
        return signed(0x7ff0_0000_0000_0000);
    }
    if fexp <= 0 {
        let shift = (12 - fexp) as u32;
        if shift >= 64 {
            return signed(0);
        }
        let extra = mant & ((1u64 << shift) - 1);
        let kept = mant >> shift;
        let halfway = 1u64 << (shift - 1);
        let mut rounded = kept;
        if extra > halfway || (extra == halfway && kept & 1 == 1) {
            rounded += 1;
        }
        if rounded >= 1 << 52 {
            return signed(1 << 52);
        }
        return signed(rounded);
    }

    let discarded = frac & 0x7ff;
    let mut frac52 = frac >> 11;
    if discarded > 0x400 || (discarded == 0x400 && frac52 & 1 == 1) {
        frac52 += 1;
        if frac52 == 1 << 52 {
            frac52 = 0;
            fexp += 1;
            if fexp >= 0x7ff {
                return signed(0x7ff0_0000_0000_0000);
            }
        }
    }
    signed(((fexp as u64) << 52) | frac52)
}

fn cmd_db(dbg: &Debugger, args: &[String]) -> Result<String> {
    let addr = dbg.eval(args.first().ok_or_else(|| err("db <addr> [len]"))?)?;
    let len = opt_usize(args, 1, 64)?.min(4096);
    let bytes = dbg.read_mem(addr, len)?;
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let mut hex = String::new();
        let mut ascii = String::new();
        for b in chunk {
            hex.push_str(&format!("{b:02x} "));
            ascii.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
        }
        out.push_str(&format!("{:016x}  {:<48} {ascii}\n", addr + i as u64 * 16, hex));
    }
    Ok(out)
}

fn cmd_eb(dbg: &Debugger, args: &[String]) -> Result<String> {
    let addr = dbg.eval(args.first().ok_or_else(|| err("eb <addr> <bytes...>"))?)?;
    if args.len() < 2 {
        return Err(err("eb <addr> <bytes...>"));
    }
    let mut bytes = Vec::new();
    for tok in &args[1..] {
        let v = u8::from_str_radix(tok.trim_start_matches("0x"), 16).map_err(|_| err(format!("bad byte {tok}")))?;
        bytes.push(v);
    }
    dbg.write_mem(addr, &bytes, true)?;
    Ok(format!("wrote {} bytes at {addr:#x}", bytes.len()))
}

fn cmd_find(dbg: &Debugger, line: &str) -> Result<String> {
    let text = after_words(line, 1).trim().to_string();
    if text.is_empty() {
        return cmd_findnext(dbg);
    }
    let pattern = parse_find(&text)?;
    fmt_find(dbg.find_pattern(pattern, 32, false)?)
}

fn cmd_findnext(dbg: &Debugger) -> Result<String> {
    fmt_find(dbg.find_again(32)?)
}

fn parse_find(text: &str) -> Result<Pattern> {
    let (utf16, body) = if let Some(rest) = text.strip_prefix("utf16").or_else(|| text.strip_prefix("utf-16")).or_else(|| text.strip_prefix("str16")) {
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            (true, rest.trim())
        } else {
            (false, text)
        }
    } else {
        (false, text)
    };
    if body.is_empty() {
        return Err(err("find <text or hex bytes>"));
    }
    if utf16 {
        let mut bytes = Vec::new();
        for unit in body.encode_utf16() {
            bytes.push(Some(unit.to_le_bytes()[0]));
            bytes.push(Some(unit.to_le_bytes()[1]));
        }
        if bytes.is_empty() {
            return Err(err("empty search"));
        }
        return Ok(Pattern { bytes });
    }
    let tokens: Vec<&str> = body.split_whitespace().collect();
    if tokens.len() > 1 && tokens.iter().all(|tok| pattern_token(tok)) {
        return Pattern::parse(body);
    }
    Ok(Pattern {
        bytes: body.as_bytes().iter().copied().map(Some).collect(),
    })
}

fn pattern_token(tok: &str) -> bool {
    tok == "?" || tok == "??" || tok == "*" || (tok.len() <= 2 && tok.chars().all(|c| c.is_ascii_hexdigit()))
}

fn fmt_find(hits: Vec<u64>) -> Result<String> {
    if hits.is_empty() {
        Ok("not found".into())
    } else {
        Ok(hits.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join("\n"))
    }
}

fn cmd_scan(dbg: &Debugger, args: &[String], first: bool) -> Result<String> {
    if !first {
        let mode = ScanMode::parse(args.first().ok_or_else(|| err("nextscan <mode> [value] [hi]"))?)?;
        let ty = dbg.scan_type().ok_or_else(|| err("no previous scan"))?;
        let (sample, hi) = scan_samples_ty(ty, args.get(1), args.get(2))?;
        let n = dbg.scan_next(mode, sample, hi)?;
        return Ok(format!("{n} hits"));
    }
    let ty = ValueType::parse(args.first().ok_or_else(|| err("scan <type> <mode> [value] [hi]"))?)?;
    let mode = ScanMode::parse(args.get(1).ok_or_else(|| err("scan <type> <mode> [value] [hi]"))?)?;
    if ty == ValueType::Aob {
        let pat = Pattern::parse(args.get(2).map(|s| s.as_str()).unwrap_or(""))?;
        let n = dbg.scan_first(ty, mode, None, None, Some(pat))?;
        return Ok(format!("{n} hits"));
    }
    let (sample, hi) = scan_samples_ty(ty, args.get(2), args.get(3))?;
    let n = dbg.scan_first(ty, mode, sample, hi, None)?;
    Ok(format!("{n} hits"))
}

fn scan_samples_ty(ty: ValueType, value: Option<&String>, hi: Option<&String>) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    let sample = match value {
        Some(v) if !v.is_empty() => Some(scan::encode_number(ty, v)?),
        _ => None,
    };
    let hi = match hi {
        Some(v) if !v.is_empty() => Some(scan::encode_number(ty, v)?),
        _ => None,
    };
    Ok((sample, hi))
}

fn cmd_table(dbg: &Debugger, _line: &str, args: &[String]) -> Result<String> {
    let verb = args.first().ok_or_else(|| err("table add <name> <addr> <type> <value> | save|load <path> | apply <name>"))?;
    match verb.to_ascii_lowercase().as_str() {
        "add" => {
            let name = need(args, 1)?;
            let addr = dbg.eval(need(args, 2)?)?;
            let ty = need(args, 3)?;
            let value = dbg.eval(need(args, 4)?)?;
            dbg.table_add(name, addr, ty, value)
        }
        "save" => {
            let path = Path::new(need(args, 1)?);
            dbg.table_save(path)?;
            Ok(format!("saved {}", path.display()))
        }
        "load" => {
            let path = Path::new(need(args, 1)?);
            let n = dbg.table_load(path)?;
            Ok(format!("loaded {n}"))
        }
        "apply" => {
            let name = need(args, 1)?;
            let addr = dbg.table_apply(name)?;
            Ok(format!("applied {name} at {addr:#x}"))
        }
        _ => Err(err("table add|save|load|apply")),
    }
}

fn cmd_session(dbg: &Debugger, args: &[String]) -> Result<String> {
    let verb = args.first().ok_or_else(|| err("session save|load <path>"))?;
    let path = Path::new(args.get(1).ok_or_else(|| err("session save|load <path>"))?);
    match verb.to_ascii_lowercase().as_str() {
        "save" => {
            dbg.save_session(path)?;
            Ok(format!("saved {}", path.display()))
        }
        "load" => {
            dbg.load_session(path)?;
            Ok(format!("loaded {}", path.display()))
        }
        _ => Err(err("session save|load <path>")),
    }
}

fn fmt_stop(dbg: &Debugger, stop: &StopInfo) -> String {
    let why = match &stop.reason {
        StopReason::Entry => "entry".to_string(),
        StopReason::Breakpoint { addr, kind } => format!("{kind} breakpoint {addr:#x}"),
        StopReason::Step => "step".into(),
        StopReason::Signal { name, signo } => format!("{name} ({signo})"),
        StopReason::Interrupt => "interrupt".into(),
        StopReason::Exit { code } => format!("exit {code}"),
        StopReason::Exec => "exec".into(),
        StopReason::NewThread { tid } => format!("new thread {tid}"),
        StopReason::ThreadExit { tid, code } => format!("thread exit {tid} ({code})"),
        StopReason::NewModule { name } => format!("new module {name}"),
        StopReason::Unload { name } => format!("unmapped {name}"),
        StopReason::Init { addr } => format!("init_array {addr:#x}"),
        StopReason::Fork => "fork child".into(),
    };
    let mut text = format!("pid {} tid {} rip {:#x} {why}", stop.pid, stop.tid, stop.rip);
    if let Some(line) = dbg.source_line(stop.rip) {
        text.push(' ');
        text.push_str(&line);
    }
    text
}

fn fmt_regs(dbg: &Debugger) -> Result<String> {
    let rows = dbg.registers()?;
    let mut out = String::new();
    if let Some(index) = dbg.trace_selected() {
        out.push_str(&format!("trace row {index}\n"));
    }
    for row in rows {
        let mark = if row.changed { "*" } else { " " };
        if row.text.is_empty() {
            out.push_str(&format!("{mark}{:<8} {:x}\n", row.name, row.value));
        } else {
            out.push_str(&format!("{mark}{:<8} {:x}  {}\n", row.name, row.value, row.text));
        }
    }
    Ok(out)
}

fn fmt_stack(dbg: &Debugger, n: usize) -> Result<String> {
    let rows = dbg.stack(n)?;
    let mut out = String::new();
    let decode = dbg.stack_decode();
    if !decode.is_empty() {
        out.push_str(&decode);
        out.push('\n');
    }
    for row in rows {
        let slot = dbg.loc(row.addr);
        let value = dbg.loc(row.value);
        out.push_str(&format!("{slot:<16}  {value:<16}  {}\n", row.symbol));
    }
    Ok(out)
}

fn fmt_callstack(dbg: &Debugger) -> Result<String> {
    let rows = dbg.callstack()?;
    let mut out = String::new();
    for row in rows {
        let at = dbg.loc(row.addr);
        out.push_str(&format!("{at:<16}  {}  {}\n", row.via, row.symbol));
    }
    Ok(out)
}

fn fmt_bps(dbg: &Debugger) -> String {
    let rows = dbg.breakpoints();
    if rows.is_empty() {
        return "no breakpoints".into();
    }
    let mut out = String::new();
    for bp in rows {
        let on = if bp.enabled { "on " } else { "off" };
        let source = if bp.source.is_empty() {
            String::new()
        } else {
            format!("  {}", bp.source)
        };
        let log = if bp.log.is_empty() {
            String::new()
        } else {
            format!("  {}", bp.log)
        };
        out.push_str(&format!(
            "{on} {} {} hits {} {}{log}{source}\n",
            dbg.loc(bp.addr), bp.kind, bp.hits, bp.condition
        ));
    }
    out
}

fn cmd_sysmod(dbg: &Debugger, args: &[String]) -> Result<String> {
    match args {
        [] => dbg.sysmod_text(),
        [name] => Err(err(format!("sysmod {name} system|user|auto"))),
        [name, role] => {
            let role = match role.to_ascii_lowercase().as_str() {
                "system" | "on" => Some(true),
                "user" | "off" => Some(false),
                "auto" => None,
                _ => return Err(err("sysmod <name> system|user|auto")),
            };
            dbg.set_sysmod(name, role)
        }
        _ => Err(err("sysmod [name system|user|auto]")),
    }
}

fn fmt_modules(dbg: &Debugger) -> String {
    let mut out = String::new();
    for m in dbg.modules() {
        let facts = crate::symbols::module_facts(&m.name);
        let (entry, format, version) = match facts {
            Some(facts) => (facts.entry.wrapping_add(m.bias), facts.format, facts.version),
            None => (0, "none", "none".into()),
        };
        let size = m.end.saturating_sub(m.base);
        out.push_str(&format!(
            "{:016x}-{:016x}  entry {entry:#x}  size {size:#x}  {format}  version {version}  {}\n",
            m.base,
            m.end,
            m.short()
        ));
    }
    if out.is_empty() {
        "no modules".into()
    } else {
        out
    }
}

fn fmt_maps(dbg: &Debugger) -> String {
    let mut out = String::new();
    for r in dbg.maps() {
        out.push_str(&format!(
            "{} {:016x}-{:016x} {} {}\n",
            r.kind(),
            r.start,
            r.end,
            r.perms,
            r.path
        ));
    }
    out
}

fn cmd_threadbreak(dbg: &Debugger, args: &[String]) -> Result<String> {
    match args.first().map(String::as_str) {
        None => Ok(if dbg.break_on_thread() { "threadbreak on" } else { "threadbreak off" }.into()),
        Some("on") => {
            dbg.set_break_on_thread(true)?;
            Ok("threadbreak on".into())
        }
        Some("off") => {
            dbg.set_break_on_thread(false)?;
            Ok("threadbreak off".into())
        }
        Some(_) => Err(err("threadbreak on|off")),
    }
}

fn cmd_modbreak(dbg: &Debugger, args: &[String]) -> Result<String> {
    match args {
        [] => Ok(dbg.mod_break_text()),
        [one] if one == "off" => {
            dbg.set_mod_break(false)?;
            Ok("modbreak off".into())
        }
        [one] if one == "on" => {
            dbg.set_mod_break(true)?;
            Ok("modbreak on".into())
        }
        [only, names @ ..] if only == "only" => dbg.set_mod_break_only(names),
        _ => Err(err("modbreak [on|off|only <name>...]")),
    }
}

fn cmd_threadexit(dbg: &Debugger, args: &[String]) -> Result<String> {
    match args.first().map(String::as_str) {
        None => Ok(if dbg.break_on_thread_exit() { "threadexit on" } else { "threadexit off" }.into()),
        Some("on") => {
            dbg.set_break_on_thread_exit(true)?;
            Ok("threadexit on".into())
        }
        Some("off") => {
            dbg.set_break_on_thread_exit(false)?;
            Ok("threadexit off".into())
        }
        Some(_) => Err(err("threadexit on|off")),
    }
}

fn fmt_threads(dbg: &Debugger) -> String {
    let mut out = String::new();
    for t in dbg.threads() {
        let mark = if t.current { "*" } else { " " };
        let state = if t.held {
            "held"
        } else if t.suspended {
            "suspended"
        } else {
            "running"
        };
        out.push_str(&format!(
            "{mark}{} {state} priority {} nice {} {} fs {:#x}\n",
            t.tid, t.priority, t.nice, t.name, t.fs_base
        ));
    }
    out
}

fn fmt_watches(dbg: &Debugger) -> String {
    let rows = dbg.watches();
    if rows.is_empty() {
        return "no watches".into();
    }
    rows.into_iter().map(|(e, v)| format!("{e} = {v}")).collect::<Vec<_>>().join("\n")
}

fn fmt_hits(dbg: &Debugger) -> String {
    let rows = dbg.scan_hits();
    if rows.is_empty() {
        return "no hits".into();
    }
    let mut out = format!("{} shown\n", rows.len());
    for row in rows.iter().take(40) {
        out.push_str(&format!("{:#x}  {}\n", row.addr, row.value));
    }
    out
}

fn fmt_freezes(dbg: &Debugger) -> String {
    let rows = dbg.freeze_list();
    if rows.is_empty() {
        return "no freezes".into();
    }
    rows.into_iter()
        .map(|(a, b)| format!("{a:#x}  {}", b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn fmt_patches(dbg: &Debugger) -> String {
    let rows = dbg.patches();
    if rows.is_empty() {
        return "no patches".into();
    }
    rows.into_iter()
        .map(|p| {
            let was = p.original.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
            let now = p.current.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
            format!("{:#x}  {was} -> {now}", p.addr)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn cmd_source(dbg: &Debugger, args: &[String], line: &str) -> Result<String> {
    match args {
        [] => dbg.source_follow_text(),
        [one] if one == "files" => dbg.source_files_text(),
        _ => dbg.source_open_text(&after_words(line, 1)),
    }
}

fn need<'a>(args: &'a [String], i: usize) -> Result<&'a str> {
    args.get(i).map(|s| s.as_str()).ok_or_else(|| err("missing argument"))
}

fn opt_usize(args: &[String], i: usize, default: usize) -> Result<usize> {
    match args.get(i) {
        Some(s) => s.parse().map_err(|_| err(format!("not an integer: {s}"))),
        None => Ok(default),
    }
}

fn opt_u64(args: &[String], i: usize, default: u64) -> Result<u64> {
    match args.get(i) {
        Some(s) => {
            if let Some(hex) = s.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).map_err(|_| err(format!("not an integer: {s}")))
            } else {
                s.parse().map_err(|_| err(format!("not an integer: {s}")))
            }
        }
        None => Ok(default),
    }
}

fn opt_u8(args: &[String], i: usize, default: u8) -> Result<u8> {
    match args.get(i) {
        Some(s) => s.parse().map_err(|_| err(format!("not an integer: {s}"))),
        None => Ok(default),
    }
}

pub fn split_args(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn after_words(line: &str, n: usize) -> String {
    let mut seen = 0usize;
    let mut quote: Option<char> = None;
    let mut in_word = false;
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => {
                if !in_word {
                    in_word = true;
                    seen += 1;
                }
                quote = Some(c);
            }
            None if c.is_whitespace() => {
                if in_word {
                    in_word = false;
                    if seen == n {
                        return line[i..].trim().to_string();
                    }
                }
            }
            None => {
                if !in_word {
                    in_word = true;
                    seen += 1;
                }
            }
        }
    }
    String::new()
}

const HELP: &str = "\
launch [--cwd <dir>] <path> [args...]  start a program and stop at the loader
loadlib <path>             map a shared library and stop after it is loaded
call <expr> [args...]      call that address. integer arguments, hex by default. prints the return
cwd [dir|inherit]          working directory for the next launch
core <path>                open a core dump. registers and memory, read-only
attach <pid>               attach. Needs the target to be a child, or ptrace_scope=0
detach | kill | restart    restart runs the last launch again, including while it is running. breakpoints stay
g | run                    continue
pause                      interrupt a running target
t | si                     step into. a pending signal enters its handler
ss | srcstep               step until the source line changes
sn | srcnext               step over calls until the source line changes
p | so                     step over a call or a repeated string instruction
rtr                        run until this function returns to its caller
rtu | tilluser             run until the instruction pointer leaves system code
sysmod [name system|user|auto]  list or mark a module as system or user
rt <expr>                  run until address
bp <expr> [args] [ret] [log [text]] [if <expr>]  software breakpoint. args logs decoded arguments. at a call that is a known or user prototype, or the guessed call. at a function entry that is the same paused decode as stack: a known prototype, a user prototype, or the guessed SysV registers and ARG.n slots. a stop with no prototype and no guess still logs rdi through r9. ret logs the return. log writes and still stops. file:line is decimal. hits is the count
bpo <expr> [args] [ret] [if <expr>]  one-shot breakpoint. it fires once and is removed
bph <expr> [args] [ret] [log [text]] [if <expr>]  hardware execute breakpoint. same log and condition as bp
bpm <expr> w|rw|x [size] [log [text]] [if <expr>]  memory breakpoint on that range. aligned size 1/2/4/8 uses DR. a longer range stops only inside it
whatwrite <expr> [size] [log [text]] [if <expr>]  hardware write watch
bplog <expr> [args] [ret] [text] [if <expr>]  log and continue. args logs decoded arguments. at a call that is a known or user prototype, or the guessed call. at a function entry that is the same paused decode as stack: a known prototype, a user prototype, or the guessed SysV registers and ARG.n slots. a stop with no prototype and no guess still logs rdi through r9. ret logs the return value. {expr} is evaluated, including hits. if skips the log when false
bc | bd | be <expr>|*      clear, disable, or enable. * is every breakpoint
bl                         list breakpoints
regs | set <reg> <expr>    a general register that points at a C string or a module is annotated. set zf 0 clears that flag. any other value sets it
flag <name>                toggle CF PF AF ZF SF TF IF DF OF
fpu                        ST0–ST7 as hex, 80-bit bytes, the decoded float, and the MMX view
u [expr] [count]           disassemble. file:line when DWARF has it
back | fwd                 earlier or later disassembly address. the window keeps 64
bm [expr] | bm- <expr>     toggle, list, or remove a bookmark. 64 marks
explain [expr]             selected instruction: operands, jump, incoming
db <expr> [len]            hex dump
dump f32|f64|f80|utf16|dis|ascii|addr <expr>   float, 80-bit float, UTF-16, disassembly, ASCII, or address. f80 also accepts ld and tbyte
dump u8|u16|u32|u64 <expr> [count]   unsigned integers. i8|i16|i32|i64 signed. x8|x16|x32|x64 hexadecimal. db stays the byte hex dump
elf [module]               ELF header, segments, sections, and named relocations of the program or a module
heap                       glibc chunks: user pointer, usable size, used, free, or top. mmap and thread arenas are included
source [files|file|file:line]  list source files, or show one file. file:line is decimal. no argument follows the instruction pointer
eb <expr> <hex bytes>
stack [count] | k          when the stop is inside a procedure, the first line decodes that procedure's arguments from a known prototype, a user prototype, or the guessed SysV registers and ARG.n slots. stack words of the current procedure are RETADDR, LOCAL.n, or ARG.n. the value still shows a C string, symbol, or module name when it is one. k is the call stack. each frame also shows that frame's decoded arguments. frame 0 uses the paused decode. a parent frame recovers arguments from the call its return address follows
locals                     parameters and locals at the instruction pointer
lm | maps | threads | thread <tid>
imports [module] | exports [module]  imported PLT and GOT names, and defined symbols of the executable or a module
mapdump <expr> <path>      write that mapping. the file matches a read of it
entrypause [loader|entry|main|run]  first stop after launch. on is entry, off is loader
cwd [dir|inherit]          working directory for the next launch. restart keeps it
children [on|off]          keep fork and vfork children stopped and list them
child <n>                  registers and memory then use that child
lua <path>                 run a script. command() runs one debugger command
threadbreak [on|off]       stop when a thread is created
threadexit [on|off]        stop when a thread is exiting and another thread remains
only <tid>                 continue one thread. the others stay stopped
suspend <tid>              hold that thread. run and only leave it stopped
resume <tid>               let a held thread run again
killthread <tid>           end that thread. not the thread-group leader, and not the last thread
priority <tid> <nice>      set that thread's nice value, -20 to 19. decimal
threadname <tid> [name]    show or set the thread name, at most 15 bytes
modbreak [on|off|only <name>...]  stop on a new ELF, its constructor, or an unmap. only limits that to the named modules
forkfollow [on|off]        follow the child after fork or vfork. registers and memory then use it
font <size>                window font size, 8 to 32. loaded on the next start
color <rrggbb>             window panel color. loaded on the next start
shortcut step <key>        key that steps. F7 is the default. loaded on the next start
dock <tab> [tab...]        tab order. loaded on the next start
note [text]                session note. saved and loaded with the session
mapalloc <len>             anonymous mapping, readable and writable
mapprot <addr> <rwx>       set that mapping's protection
threadstart <addr>         start a thread at that address
findwrite <expr> [cap]     log the writer and continue, then stop at the cap
findaccess <expr> [cap]    log the access and continue, then stop at the cap
sym <name> | label <expr> <name> | comment <expr> <text>
comments [text]            list every user comment. text keeps a name or comment that contains it. a click follows that address
switches [text]            list jump tables. text keeps a name, jump, or case that contains it. a click follows the jump
cascades [text]            list cascaded comparisons. text keeps a name, value, or case that contains it. a click follows the first compare
loops [text]               list loops. text keeps a name, end, depth, or variable that contains it. a click follows the loop start
predict                    walk procedures and store predicted general-register values. stack slots are RETADDR, LOCAL.n, and ARG.n. an unknown call shows a guessed argument count, a readable C string on a constant address, and a printf-like format with the later arguments decoded from it
prototype [name|name(args)]  record a user prototype in the same form as a known call. that name then fills the named arguments. a name alone shows it. no argument lists them. name - removes one
names [text]               current module, or every module when text is given
watch <expr> | watches | unwatch <expr>
trace [over] <count>       steps. over skips a call that leaves the module and a repeated string instruction. if <expr> stops on the expression. text <words> stops when the instruction matches. range <a> <b> stops when rip enters [a, b)
trace save|diff <path>     write the trace, or name an address only one side has
tracefind <text>           trace rows whose address or text contains that
traceview <row>            show that row's saved registers, with the same comments. live registers stay
traceview off              show the live registers again
traceload <row>            copy that row's general registers back. memory stays
unhit                      step until an instruction the hit trace has not recorded
profile [time]             most hits first, or most time when time is asked
bprange <expr> <len>       breakpoint on every instruction in that many bytes
ai [count] | ao [count]    animate into or over. pause stops it. default 100
hittrace                   executed instructions and hit counts
hitdec <expr>              which conditional arm the hit trace executed
complete <prefix>          the command that prefix names, or the matches. does not run it
struct define <name> ...   fields at an offset and a size, then struct <name> <addr>
graph [expr]               procedure graph from here or the current instruction
dec <symbol|addr>          decompile that function with Ghidra
findasm <mnemonic> [text]  every instruction with that mnemonic. JCC, SETCC, CMOVCC, and FCMOVCC match that mnemonic class. JCC does not match jmp. ? is any operand. ANY, CONST, R8, R16, R32, and R64 match that class, including [R64+CONST]. SSEREG, FPUREG, MMXREG, SEG, CRREG, and DRREG match that operand class. SSEREG is XMM0 through XMM15. SEG also matches a segment prefix such as fs:[28h]. RA and RB bind one 32-bit register each. R8A, R8B, R16A, R16B, R32A, R32B, R64A, and R64B bind that width. a later A is that same register, and B is a different register
findseq [ignore] [nojumps] <insn> ; <insn>  instructions in order. one invalid byte may sit between them. ignore skips intervening instructions that leave the sequence's bound or named registers and flags alone, stops at a call or an unconditional jump, and caps how many instructions one gap may skip. a jump from outside may land between the parts unless nojumps is set. the same mnemonic classes and imprecise tokens as findasm, and RA or RB stay bound across the sequence
findconst <expr>           instructions whose immediate is that number
findinter [name]           calls from the program to an import, including a GOT slot or a register loaded from a GOT slot
find [utf16] <text or hex bytes>  ? is a wildcard. find with no argument, or findnext, continues
findnext                   continue the last find after the previous hit
searchhist [n]             list the last eight searches, or recall that list. a new find, findasm, findseq, findconst, findinter, xref, or refs adds a list. find with no argument, and findnext, keep the last find
xref <expr>                callers, jumps, and RIP-relative data references
analyze                    functions, xrefs, referenced strings, and register predictions
nproc [expr] | pproc [expr]  next or previous procedure. no address uses the instruction pointer
nref [expr] | pref [expr]    next or previous reference. no address uses the instruction pointer
sig [name]                 library functions recognized from signatures
libscan <path>             name functions by matching object files or archives
scan <type> <mode> [value] [hi]    scan numbers are decimal unless 0x
nextscan <mode> [value] [hi] | scanlist
freeze <expr> [len] | unfreeze <expr> | freezes
ptr <expr> [depth]        pointer chains. depth 1..=6. a chain still reads the value
speed <factor>             decimal. 1 leaves the process clock alone
table add|save|load|apply  named module-relative entries and a value type
asm <expr> <instruction>
patches | filediff | patchfile <path> | restore [expr]
session save|load <path>   a launch or attach also restores that program's automatic session
plugin load <path> | plugins | caps | log [save <path>]
eval <expr>                expression, hex by default, 0n for decimal. module!name is that symbol in that module. module.name may name it when the split is unambiguous
signal <n> stop|pass|ignore   or signal swallow|pass for the one just raised
help | quit
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f80_one_decodes_from_the_x87_bytes() {
        let one = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x3f];
        assert_eq!(format_f80(one), "1");
        let two = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x40];
        assert_eq!(format_f80(two), "2");
        let half = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xfe, 0x3f];
        assert_eq!(format_f80(half), "0.5");
        let neg = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0xbf];
        assert_eq!(format_f80(neg), "-1");
        assert_eq!(format_f80([0; 10]), "0");
    }

    #[test]
    fn quotes_and_help() {
        let args = split_args(r#"launch "/tmp/my app" hello"#);
        assert_eq!(args, vec!["launch", "/tmp/my app", "hello"]);
        let dbg = Debugger::new();
        let help = execute(&dbg, "help").unwrap();
        assert!(help.contains("bpm"));
        assert!(help.contains("findnext"));
        assert!(help.contains("utf16"));
        assert!(help.contains("imports [module]"));
        assert!(help.contains("elf [module]"));
        assert!(help.contains("sig [name]"));
        assert!(help.contains("libscan <path>"));
        assert!(help.contains("mmap and thread arenas"));
        assert!(help.contains("source [files|file|file:line]"));
        assert!(help.contains("nproc [expr] | pproc [expr]"));
        assert!(help.contains("nref [expr] | pref [expr]"));
        assert!(help.contains("comments [text]"));
        assert!(help.contains("switches [text]"));
        assert!(help.contains("cascades [text]"));
        assert!(help.contains("loops [text]"));
        assert!(help.contains("predict"));
        assert!(help.contains("prototype [name|name(args)]"));
        assert!(help.contains("GOT slot or a register loaded from a GOT slot"));
        assert!(help.contains("JCC, SETCC, CMOVCC, and FCMOVCC"));
        assert!(help.contains("ANY, CONST, R8, R16, R32, and R64"));
        assert!(help.contains("SSEREG, FPUREG, MMXREG, SEG, CRREG, and DRREG"));
        assert!(help.contains("RA and RB bind one 32-bit register each"));
        assert!(help.contains("R64A, and R64B"));
        assert!(help.contains("findseq [ignore] [nojumps]"));
        assert!(help.contains("a jump from outside may land between the parts unless nojumps is set"));
        assert!(help.contains("searchhist [n]"));
        assert!(help.contains("module!name"));
        assert!(help.contains("dump u8|u16|u32|u64"));
        assert!(help.contains("i8|i16|i32|i64"));
        assert!(help.contains("x8|x16|x32|x64"));
        assert!(help.contains("ascii|addr"));
        assert!(help.contains("f80"));
        assert!(help.contains("ld and tbyte"));
        let err = execute(&dbg, "nope").unwrap_err();
        assert!(err.to_string().contains("unknown command"));
    }

    #[test]
    fn comment_keeps_the_rest() {
        assert_eq!(after_words("comment rip hello there", 2), "hello there");
    }

    #[test]
    fn complete_returns_one_name_or_lists_matches() {
        assert_eq!(complete("profi"), "profile");
        assert_eq!(complete("comment"), "comment");
        assert_eq!(complete("prototype"), "prototype");
        assert_eq!(complete_field("profi").as_deref(), Some("profile"));
        assert_eq!(complete_field("comment").as_deref(), Some("comment"));
        assert!(complete_field("b").is_none());
        let many = complete("b");
        assert!(many.split_whitespace().any(|name| name == "bp"), "{many}");
        assert!(many.split_whitespace().count() > 1, "{many}");
        assert!(complete("zzzz").starts_with("no command"));
        assert!(!complete("zzzz").contains("profile"));
    }

    #[test]
    fn call_log_flags_stay_in_front_of_the_text() {
        let (log, text, cond, args, ret) = parse_bp_actions("args ret seen={hits} if hits == 2", true).unwrap();
        assert!(log && args && ret);
        assert_eq!(text.as_deref(), Some("seen={hits}"));
        assert_eq!(cond.as_deref(), Some("hits == 2"));
        let (_, _, _, args, ret) = parse_bp_actions("args", false).unwrap();
        assert!(args && !ret);
        let (log, text, _, args, ret) = parse_bp_actions("log args", false).unwrap();
        assert!(log && !args && !ret);
        assert_eq!(text.as_deref(), Some("args"));
    }

    #[test]
    fn find_parses_masks_utf16_and_plain_text() {
        let masked = parse_find("de ad ? f1").unwrap();
        assert_eq!(masked.bytes, vec![Some(0xde), Some(0xad), None, Some(0xf1)]);
        let wide = parse_find("utf16 Hi").unwrap();
        assert_eq!(wide.bytes, vec![Some(b'H'), Some(0), Some(b'i'), Some(0)]);
        let text = parse_find("oliverdbg-unique-string").unwrap();
        assert_eq!(text.bytes, b"oliverdbg-unique-string".iter().copied().map(Some).collect::<Vec<_>>());
        let exact = parse_find("48 8b 01").unwrap();
        assert_eq!(exact.bytes, vec![Some(0x48), Some(0x8b), Some(0x01)]);
    }

    #[test]
    fn search_and_reference_lines_keep_a_follow_address() {
        let find = result_rows("0x401000\n0x401010");
        assert_eq!(find.iter().map(|row| row.addr).collect::<Vec<_>>(), vec![0x401000, 0x401010]);
        let asm = result_rows("0x401020  call 401100h  usleep");
        assert_eq!(asm[0].addr, 0x401020);
        assert!(asm[0].text.contains("call"));
        let refs = result_rows("code 0x401030 -> 0x402000\nconst 0x403000 -> 0x402000");
        assert_eq!(refs.iter().map(|row| row.addr).collect::<Vec<_>>(), vec![0x401030, 0x403000]);
        let scan = result_rows("2 shown\n0x7fff0000  12\n0x7fff0004  12");
        assert_eq!(scan.iter().map(|row| row.addr).collect::<Vec<_>>(), vec![0x7fff0000, 0x7fff0004]);
        assert!(result_rows("not found").is_empty());
        assert!(result_rows("no xrefs to 0x401000").is_empty());
        assert!(result_rows("no hits").is_empty());
        let proc = result_rows("0x401100  hit");
        assert_eq!(proc[0].addr, 0x401100);
        let refer = result_rows("0x401030  box");
        assert_eq!(refer[0].addr, 0x401030);
        let comments = result_rows("0x401100  hit  increments box\n0x401200  loop");
        assert_eq!(comments.iter().map(|row| row.addr).collect::<Vec<_>>(), vec![0x401100, 0x401200]);
        assert!(result_rows("no comments").is_empty());
        let switches = result_rows("0x401300  sw+0x19  6 cases  0x401310");
        assert_eq!(switches[0].addr, 0x401300);
        assert!(result_rows("no switches").is_empty());
        let cascades = result_rows("0x401400  cascade+0x4  3 cases  0x1=0x401410");
        assert_eq!(cascades[0].addr, 0x401400);
        assert!(result_rows("no cascades").is_empty());
        let loops = result_rows("0x401500  nest_loops+0x2  0x401520  depth 1  rcx +2");
        assert_eq!(loops[0].addr, 0x401500);
        assert!(result_rows("no loops").is_empty());
    }

    #[test]
    fn comments_lists_user_comments_in_address_order() {
        let dbg = Debugger::new();
        assert_eq!(execute(&dbg, "comments").unwrap(), "no comments");
        dbg.set_comment(0x401200, "later");
        dbg.set_comment(0x401100, "increments box");
        let listed = execute(&dbg, "comments").unwrap();
        let lines: Vec<&str> = listed.lines().collect();
        assert_eq!(lines.len(), 2, "{listed}");
        assert!(lines[0].starts_with("0x401100"), "{listed}");
        assert!(lines[0].contains("increments box"), "{listed}");
        assert!(lines[1].starts_with("0x401200"), "{listed}");
        assert!(lines[1].contains("later"), "{listed}");
        assert_eq!(execute(&dbg, "comments later").unwrap(), "0x401200  later");
        assert!(dbg.listed_rows().iter().any(|row| row.addr == 0x401200));
        assert_eq!(execute(&dbg, "comments missing").unwrap(), "no comments");
    }

    #[test]
    fn switches_needs_a_process() {
        let dbg = Debugger::new();
        let err = execute(&dbg, "switches").unwrap_err();
        assert!(err.to_string().contains("no process"), "{err}");
    }

    #[test]
    fn cascades_needs_a_process() {
        let dbg = Debugger::new();
        let err = execute(&dbg, "cascades").unwrap_err();
        assert!(err.to_string().contains("no process"), "{err}");
    }

    #[test]
    fn loops_needs_a_process() {
        let dbg = Debugger::new();
        let err = execute(&dbg, "loops").unwrap_err();
        assert!(err.to_string().contains("no process"), "{err}");
    }

    #[test]
    fn predict_needs_a_process() {
        let dbg = Debugger::new();
        let err = execute(&dbg, "predict").unwrap_err();
        assert!(err.to_string().contains("no process"), "{err}");
    }

    #[test]
    fn prototype_records_a_user_description() {
        let dbg = Debugger::new();
        assert_eq!(execute(&dbg, "prototype").unwrap(), "no prototypes");
        assert_eq!(execute(&dbg, "prototype show_text(s)").unwrap(), "show_text(s)");
        assert_eq!(execute(&dbg, "prototype show_text").unwrap(), "show_text(s)");
        assert_eq!(execute(&dbg, "prototype").unwrap(), "show_text(s)");
        assert_eq!(execute(&dbg, "prototype puts").unwrap(), "puts(s)");
        assert_eq!(execute(&dbg, "prototype show_text -").unwrap(), "removed prototype show_text");
        assert_eq!(execute(&dbg, "prototype").unwrap(), "no prototypes");
        let err = execute(&dbg, "prototype show_text").unwrap();
        assert_eq!(err, "no prototype show_text");
    }

    fn keep_row(addr: u64, text: &str) -> crate::debugger::ResultRow {
        crate::debugger::ResultRow {
            addr,
            text: text.to_string(),
        }
    }

    #[test]
    fn searchhist_keeps_eight_and_recalls_a_list() {
        let dbg = Debugger::new();
        assert_eq!(execute(&dbg, "searchhist").unwrap(), "no searches");
        dbg.remember_search(
            "find oliverdbg-guess-string",
            "find",
            "0x401000",
            vec![keep_row(0x401000, "0x401000")],
        );
        dbg.remember_search(
            "find oliverdbg-unique-string",
            "find",
            "0x401010",
            vec![keep_row(0x401010, "0x401010")],
        );
        assert_eq!(
            execute(&dbg, "searchhist").unwrap(),
            "1  find oliverdbg-unique-string\n2  find oliverdbg-guess-string"
        );
        assert_eq!(execute(&dbg, "searchhist 2").unwrap(), "0x401000");
        assert_eq!(dbg.listed_text(), "0x401000");
        assert_eq!(dbg.listed_kind(), "find");
        assert_eq!(dbg.listed_rows()[0].addr, 0x401000);
        assert_eq!(
            execute(&dbg, "searchhist").unwrap(),
            "1  find oliverdbg-guess-string\n2  find oliverdbg-unique-string"
        );
        for i in 0..8 {
            let name = format!("findasm q{i}");
            let addr = 0x402000 + i;
            dbg.remember_search(&name, "findasm", &format!("{addr:#x}"), vec![keep_row(addr, &format!("{addr:#x}"))]);
        }
        let listed = execute(&dbg, "searchhist").unwrap();
        assert_eq!(listed.lines().count(), 8, "{listed}");
        assert!(listed.starts_with("1  findasm q7"), "{listed}");
        assert!(!listed.contains("find oliverdbg-guess-string"), "{listed}");
        dbg.remember_search(
            "find oldest-keep",
            "find",
            "0x403000",
            vec![keep_row(0x403000, "0x403000")],
        );
        for i in 0..7 {
            dbg.remember_search(
                &format!("findasm later{i}"),
                "findasm",
                "0x404000",
                vec![keep_row(0x404000, "0x404000")],
            );
        }
        assert_eq!(dbg.search_hist().len(), 8);
        assert_eq!(dbg.search_hist()[7].name, "find oldest-keep");
        execute(&dbg, "searchhist 8").unwrap();
        assert_eq!(dbg.search_hist()[0].name, "find oldest-keep");
        dbg.remember_search(
            "findasm after-recall",
            "findasm",
            "0x405000",
            vec![keep_row(0x405000, "0x405000")],
        );
        let kept: Vec<String> = dbg.search_hist().into_iter().map(|item| item.name).collect();
        assert_eq!(kept.len(), 8);
        assert!(kept.iter().any(|name| name == "find oldest-keep"), "{kept:?}");
        assert!(!kept.iter().any(|name| name == "findasm later0"), "{kept:?}");
        let err = execute(&dbg, "searchhist 9").unwrap_err();
        assert!(err.to_string().contains("no search 9"), "{err}");
    }

    #[test]
    fn a_new_listed_search_is_kept_and_a_continue_is_not() {
        let dbg = Debugger::new();
        dbg.set_listed("comments", "0x401100  hit", vec![keep_row(0x401100, "0x401100  hit")]);
        assert!(dbg.search_hist().is_empty());
        assert!(!keep_search("find", &["find".into()]));
        assert!(!keep_search("findnext", &["findnext".into()]));
        assert!(!keep_search("refs", &["refs".into(), "keep".into(), "401000".into()]));
        assert!(keep_search("find", &["find".into(), "oliverdbg-guess-string".into()]));
        assert!(keep_search("findasm", &["findasm".into(), "mov".into(), "edi".into()]));
        assert!(keep_search("xref", &["xref".into(), "main".into()]));
        assert!(keep_search("refs", &["refs".into()]));
        assert_eq!(execute(&dbg, "searchhist").unwrap(), "no searches");
    }
}
