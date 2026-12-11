use crate::debugger::{Debugger, Resume, StopInfo, StopReason};
use crate::error::{err, Result};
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
    match cmd.as_str() {
        "help" | "?" => Ok(HELP.into()),
        "quit" | "q" | "exit" => Ok("quit".into()),
        "launch" | "open" => cmd_launch(dbg, &args[1..]),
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
            Ok(fmt_stop(dbg, &stop))
        }
        "run" | "g" | "go" | "cont" => resume(dbg, Resume::Continue),
        "pause" | "break" => {
            dbg.interrupt()?;
            Ok("pause requested".into())
        }
        "step" | "si" | "t" | "sti" => resume(dbg, Resume::StepIn),
        "srcstep" | "ss" => resume(dbg, Resume::Source),
        "srcnext" | "sn" => resume(dbg, Resume::SourceOver),
        "stepover" | "so" | "p" | "sto" => resume(dbg, Resume::StepOver),
        "stepout" | "rtr" => resume(dbg, Resume::StepOut),
        "runto" | "rt" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            resume(dbg, Resume::RunTo(addr))
        }
        "bp" => cmd_bp(dbg, line),
        "bpo" => cmd_bpo(dbg, line),
        "bph" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.set_hw_bp(addr, "x", 1)?;
            Ok(format!("hw exec at {addr:#x}"))
        }
        "bpm" | "whatwrite" => cmd_bpm(dbg, &cmd, &args[1..]),
        "bplog" => cmd_bplog(dbg, line),
        "bc" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.remove_bp_at(addr)?;
            Ok(format!("cleared {addr:#x}"))
        }
        "bl" => Ok(fmt_bps(dbg)),
        "bd" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.set_bp_enabled(addr, false)?;
            Ok(format!("disabled {addr:#x}"))
        }
        "be" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            dbg.set_bp_enabled(addr, true)?;
            Ok(format!("enabled {addr:#x}"))
        }
        "regs" | "r" => fmt_regs(dbg),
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
        "explain" => dbg.explain(),
        "db" => cmd_db(dbg, &args[1..]),
        "eb" => cmd_eb(dbg, &args[1..]),
        "stack" | "d" => {
            let n = opt_usize(&args, 1, 16)?;
            fmt_stack(dbg, n)
        }
        "callstack" | "k" => fmt_callstack(dbg),
        "locals" => dbg.locals(),
        "modules" | "lm" => Ok(fmt_modules(dbg)),
        "maps" => Ok(fmt_maps(dbg)),
        "threads" => Ok(fmt_threads(dbg)),
        "threadbreak" => cmd_threadbreak(dbg, &args[1..]),
        "thread" => {
            let tid = need(&args, 1)?.parse::<i32>().map_err(|_| err("tid is not an integer"))?;
            dbg.select_thread(tid)?;
            Ok(format!("thread {tid}"))
        }
        "sym" => {
            let name = need(&args, 1)?;
            let addr = dbg.symbol(name)?;
            Ok(format!("{name} = {addr:#x}"))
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
        "trace" => {
            let n = need(&args, 1)?.parse::<u32>().map_err(|_| err("trace count is not an integer"))?;
            resume(dbg, Resume::Trace(n))
        }
        "hittrace" => Ok(dbg.hittrace()),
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
        "findasm" => dbg.find_asm(&after_words(line, 1)),
        "findseq" => dbg.find_seq(&after_words(line, 1)),
        "findconst" => dbg.find_const(&after_words(line, 1)),
        "findinter" => dbg.find_inter(&after_words(line, 1)),
        "xref" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let xs = dbg.xrefs(addr);
            if xs.is_empty() {
                Ok(format!("no xrefs to {addr:#x}"))
            } else {
                Ok(xs.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join("\n"))
            }
        }
        "analyze" => dbg.analyze(),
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
            let rows = dbg.pointer_scan(addr, depth)?;
            if rows.is_empty() {
                Ok(format!("no pointers to {addr:#x}"))
            } else {
                Ok(rows
                    .iter()
                    .take(40)
                    .map(|(p, slot)| format!("{p:#x} -> {slot:#x}"))
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
        }
        "asm" => {
            let addr = dbg.eval(need(&args, 1)?)?;
            let text = after_words(line, 2);
            if text.trim().is_empty() {
                return Err(err("asm needs an instruction"));
            }
            let n = dbg.assemble_at(addr, text.trim())?;
            Ok(format!("assembled {n} bytes at {addr:#x}"))
        }
        "patches" => Ok(fmt_patches(dbg)),
        "restore" => {
            let n = dbg.restore_patches()?;
            Ok(format!("restored {n} patches"))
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
        "log" => Ok(dbg.log().join("\n")),
        "eval" => {
            let expr = after_words(line, 1);
            let v = dbg.eval(expr.trim())?;
            Ok(format!("{v:#x}"))
        }
        "signal" => {
            let which = need(&args, 1)?.to_ascii_lowercase();
            match which.as_str() {
                "swallow" => dbg.signal_policy(true),
                "pass" => dbg.signal_policy(false),
                _ => Err(err("signal swallow|pass")),
            }
        }
        other => Err(err(format!("unknown command {other}. try help"))),
    }
}

fn resume(dbg: &Debugger, how: Resume) -> Result<String> {
    dbg.begin(how)?;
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

fn cmd_launch(dbg: &Debugger, args: &[String]) -> Result<String> {
    let path = args.first().ok_or_else(|| err("launch <path> [args...]"))?;
    let rest = args.get(1..).unwrap_or(&[]).to_vec();
    let stop = dbg.launch(Path::new(path), &rest)?;
    Ok(fmt_stop(dbg, &stop))
}

fn cmd_bp(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr_tok = need(&args, 1)?;
    let addr = dbg.eval(addr_tok)?;
    let mut condition = None;
    if args.get(2).map(|s| s.eq_ignore_ascii_case("if")).unwrap_or(false) {
        let expr = after_words(line, 3);
        if expr.trim().is_empty() {
            return Err(err("bp <addr> if <expr>"));
        }
        condition = Some(expr.trim().to_string());
    }
    dbg.set_soft_bp_full(addr, condition, false, None, false)?;
    Ok(format!("soft breakpoint at {addr:#x}"))
}

fn cmd_bpo(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(need(&args, 1)?)?;
    dbg.set_soft_bp_full(addr, None, false, None, true)?;
    Ok(format!("one-shot breakpoint at {addr:#x}"))
}

fn cmd_bplog(dbg: &Debugger, line: &str) -> Result<String> {
    let args = split_args(line);
    let addr = dbg.eval(need(&args, 1)?)?;
    let text = after_words(line, 2);
    let log_text = if text.trim().is_empty() { None } else { Some(text.trim().to_string()) };
    dbg.set_soft_bp_full(addr, None, true, log_text, false)?;
    Ok(format!("log breakpoint at {addr:#x}"))
}

fn cmd_bpm(dbg: &Debugger, cmd: &str, args: &[String]) -> Result<String> {
    let addr = dbg.eval(args.first().ok_or_else(|| err("bpm <addr> w|rw|x [size]"))?)?;
    if cmd == "whatwrite" {
        return dbg.set_memory_bp(addr, "w", opt_u64(args, 1, 4)?);
    }
    let access = args.get(1).map(|s| s.as_str()).unwrap_or("w");
    let len = opt_u64(args, 2, if access == "x" { 1 } else { 4 })?;
    dbg.set_memory_bp(addr, access, len)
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
        out.push_str(&format!(
            "{mark}{:016x}  {:<22} {} {}{source}\n",
            row.addr, row.bytes, row.text, row.comment
        ));
    }
    Ok(out)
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
        return Err(err("find <text or hex bytes>"));
    }
    let needle = if text.split_whitespace().count() > 1
        && text.split_whitespace().all(|t| t.len() <= 2 && t.chars().all(|c| c.is_ascii_hexdigit()))
    {
        let pat = Pattern::parse(&text)?;
        if pat.bytes.iter().any(|b| b.is_none()) {
            return Err(err("find does not take wildcards"));
        }
        pat.bytes.into_iter().flatten().collect()
    } else {
        text.as_bytes().to_vec()
    };
    let hits = dbg.search_bytes(&needle, 32)?;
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
    for row in rows {
        let mark = if row.changed { "*" } else { " " };
        out.push_str(&format!("{mark}{:<8} {}\n", row.name, row.text));
    }
    Ok(out)
}

fn fmt_stack(dbg: &Debugger, n: usize) -> Result<String> {
    let rows = dbg.stack(n)?;
    let mut out = String::new();
    for row in rows {
        out.push_str(&format!("{:016x}  {:016x}  {}\n", row.addr, row.value, row.symbol));
    }
    Ok(out)
}

fn fmt_callstack(dbg: &Debugger) -> Result<String> {
    let rows = dbg.callstack()?;
    let mut out = String::new();
    for row in rows {
        out.push_str(&format!("{:016x}  {}  {}\n", row.addr, row.via, row.symbol));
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
        out.push_str(&format!(
            "{on} {:#x} {} hits {} {}{source}\n",
            bp.addr, bp.kind, bp.hits, bp.condition
        ));
    }
    out
}

fn fmt_modules(dbg: &Debugger) -> String {
    let mut out = String::new();
    for m in dbg.modules() {
        out.push_str(&format!("{:016x}-{:016x}  {}\n", m.base, m.end, m.short()));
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
        out.push_str(&format!("{:016x}-{:016x} {} {}\n", r.start, r.end, r.perms, r.path));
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

fn fmt_threads(dbg: &Debugger) -> String {
    let mut out = String::new();
    for t in dbg.threads() {
        let mark = if t.current { "*" } else { " " };
        let state = if t.running { "running" } else { "stopped" };
        out.push_str(&format!("{mark}{} {state}\n", t.tid));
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
            let now = p.current.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
            format!("{:#x}  {now}", p.addr)
        })
        .collect::<Vec<_>>()
        .join("\n")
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
launch <path> [args...]    start a program and stop at the loader
attach <pid>               attach. Needs the target to be a child, or ptrace_scope=0
detach | kill | restart    restart runs the last launch again. breakpoints stay
g | run                    continue
pause                      interrupt a running target
t | si                     step into
ss | srcstep               step until the source line changes
sn | srcnext               step over calls until the source line changes
p | so                     step over
rtr                        step out
rt <expr>                  run until address
bp <expr> [if <expr>]      software breakpoint. file:line is decimal. hits is the count
bpo <expr>                 one-shot breakpoint. it fires once and is removed
bph <expr>                 hardware execute breakpoint
bpm <expr> w|rw|x [size]   memory breakpoint. size 1/2/4/8 aligned uses DR
whatwrite <expr> [size]    hardware write watch
bplog <expr> [text]        log and continue
bc | bd | be <expr>        clear, disable, enable
bl                         list breakpoints
regs | set <reg> <expr>    set zf 0 clears that flag. any other value sets it
flag <name>                toggle CF PF AF ZF SF TF IF DF OF
u [expr] [count]           disassemble. file:line when DWARF has it
back | fwd                 earlier or later disassembly address. the window keeps 64
bm [expr] | bm- <expr>     toggle, list, or remove a bookmark. 64 marks
explain                    what the instruction at the pointer does
db <expr> [len]            hex dump
eb <expr> <hex bytes>
stack [count] | k          stack and call stack
locals                     parameters and locals at the instruction pointer
lm | maps | threads | thread <tid>
threadbreak [on|off]       stop when a thread is created
sym <name> | label <expr> <name> | comment <expr> <text>
watch <expr> | watches | unwatch <expr>
trace <count>              single-step and record a hit trace
hittrace                   executed instructions and hit counts
graph [expr]               procedure graph from here or the current instruction
dec <symbol|addr>          decompile that function with Ghidra
findasm <mnemonic> [text]  every instruction with that mnemonic
findseq <insn> ; <insn>    consecutive instructions. at most 8
findconst <expr>           instructions whose immediate is that number
findinter [name]           calls from the program to an import
find <text>
xref <expr> | analyze
scan <type> <mode> [value] [hi]    scan numbers are decimal unless 0x
nextscan <mode> [value] [hi] | scanlist
freeze <expr> [len] | unfreeze <expr> | freezes
ptr <expr> [depth]
asm <expr> <instruction>
patches | restore
session save|load <path>
plugin load <path> | plugins | caps | log
eval <expr>                expression, hex by default, 0n for decimal
signal swallow|pass
help | quit
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_help() {
        let args = split_args(r#"launch "/tmp/my app" hello"#);
        assert_eq!(args, vec!["launch", "/tmp/my app", "hello"]);
        let dbg = Debugger::new();
        let help = execute(&dbg, "help").unwrap();
        assert!(help.contains("bpm"));
        let err = execute(&dbg, "nope").unwrap_err();
        assert!(err.to_string().contains("unknown command"));
    }

    #[test]
    fn comment_keeps_the_rest() {
        assert_eq!(after_words("comment rip hello there", 2), "hello there");
    }
}
