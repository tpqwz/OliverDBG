mod ui;

use oliverdbg::Debugger;
use std::io::{BufRead, Write};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--cli" || a == "--exec") {
        if let Err(e) = cli(&args) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    ui::run(args);
}

fn cli(args: &[String]) -> oliverdbg::Result<()> {
    let dbg = Debugger::new();
    dbg.set_blocking(true);
    if let Some(pos) = args.iter().position(|a| a == "--exec") {
        let script = args.get(pos + 1).map(String::as_str).unwrap_or("");
        for line in split_script(script) {
            run_line(&dbg, &line)?;
        }
        return Ok(());
    }
    let rest: Vec<String> = args.iter().filter(|a| a.as_str() != "--cli").cloned().collect();
    if let Some(path) = rest.first() {
        let stop = dbg.launch(Path::new(path), &rest[1..])?;
        println!("pid {} tid {} rip {:#x}", stop.pid, stop.tid, stop.rip);
    }
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| oliverdbg::Error(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        if run_line(&dbg, &line)? {
            break;
        }
        let _ = stdout.flush();
    }
    Ok(())
}

fn run_line(dbg: &Debugger, line: &str) -> oliverdbg::Result<bool> {
    match dbg.command(line) {
        Ok(text) if text == "quit" => Ok(true),
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            Ok(false)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(false)
        }
    }
}

fn split_script(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in text.chars() {
        match quote {
            Some(q) if c == q => {
                quote = None;
                cur.push(c);
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                cur.push(c);
            }
            None if c == ';' => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}
