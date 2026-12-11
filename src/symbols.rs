use crate::model::Region;
use object::{Object, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationTarget};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Sym {
    pub addr: u64,
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub end: u64,
    pub symbols: Vec<Sym>,
    /// Runtime address of a GOT slot to the imported function name.
    pub imports: HashMap<u64, String>,
    /// Added to a file virtual address to get the runtime address.
    pub bias: u64,
    lines: Vec<SourceLine>,
}

#[derive(Clone, Debug)]
struct SourceLine {
    addr: u64,
    end: u64,
    loc: String,
    path: String,
    line: u32,
}

impl Module {
    pub fn short(&self) -> String {
        Path::new(&self.name)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.name.clone())
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.end
    }

    pub fn offset_of(&self, addr: u64) -> Option<u64> {
        if self.contains(addr) {
            Some(addr - self.base)
        } else {
            None
        }
    }
}

pub fn modules_from_maps(regions: &[Region]) -> Vec<Module> {
    let mut order: Vec<String> = Vec::new();
    for r in regions {
        if r.path.is_empty() {
            continue;
        }
        if !order.iter().any(|p| p == &r.path) {
            order.push(r.path.clone());
        }
    }
    let mut modules = Vec::new();
    for path in order {
        let group: Vec<&Region> = regions.iter().filter(|r| r.path == path).collect();
        if group.is_empty() {
            continue;
        }
        let base = group.iter().map(|r| r.start).min().unwrap();
        let end = group.iter().map(|r| r.end).max().unwrap();
        let (symbols, imports, lines, bias) = if path.starts_with('[') {
            (Vec::new(), HashMap::new(), Vec::new(), 0)
        } else {
            load_syms(&path, &group)
        };
        modules.push(Module {
            name: path,
            base,
            end,
            symbols,
            imports,
            lines,
            bias,
        });
    }
    modules
}

fn load_syms(path: &str, group: &[&Region]) -> (Vec<Sym>, HashMap<u64, String>, Vec<SourceLine>, u64) {
    let data = match std::fs::read(path) {
        Ok(d) if d.len() <= 64 * 1024 * 1024 => d,
        _ => return (Vec::new(), HashMap::new(), Vec::new(), 0),
    };
    let obj = match object::File::parse(&*data) {
        Ok(o) => o,
        Err(_) => return (Vec::new(), HashMap::new(), Vec::new(), 0),
    };
    if obj.architecture() != object::Architecture::X86_64 {
        return (Vec::new(), HashMap::new(), Vec::new(), 0);
    }
    let bias = bias(&obj, group);
    let mut syms = Vec::new();
    for sym in obj.symbols() {
        if sym.is_undefined() {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let addr = sym.address().wrapping_add(bias);
        if sym.address() == 0 && addr == bias {
            continue;
        }
        let demangled = rustc_demangle::try_demangle(name)
            .map(|d| d.to_string())
            .unwrap_or_else(|_| name.to_string());
        syms.push(Sym {
            addr,
            name: demangled,
            size: sym.size(),
        });
    }
    syms.sort_by_key(|s| s.addr);
    syms.dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
    (syms, jump_slots(&obj, bias), load_lines(path, bias), bias)
}

fn load_lines(path: &str, bias: u64) -> Vec<SourceLine> {
    let Ok(loader) = addr2line::Loader::new(path) else {
        return Vec::new();
    };
    let Ok(rows) = loader.find_location_range(0, u64::MAX) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for (addr, size, loc) in rows {
        if lines.len() >= 250_000 {
            break;
        }
        if size == 0 || size > 0x10000 {
            continue;
        }
        let Some(file) = loc.file else { continue };
        let Some(line) = loc.line else { continue };
        if line == 0 || file.is_empty() {
            continue;
        }
        let name = Path::new(file)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(file);
        lines.push(SourceLine {
            addr: addr.wrapping_add(bias),
            end: addr.wrapping_add(bias).wrapping_add(size),
            loc: format!("{name}:{line}"),
            path: file.to_string(),
            line,
        });
    }
    lines.sort_by_key(|row| row.addr);
    let mut out: Vec<SourceLine> = Vec::with_capacity(lines.len());
    for row in lines {
        if let Some(prev) = out.last_mut() {
            if prev.addr == row.addr {
                *prev = row;
                continue;
            }
        }
        out.push(row);
    }
    out
}

/// First instruction of `file:line`. The line number is decimal. The file is the
/// file name, so `loop.c:11` and `fixtures/loop.c:11` name the same line.
pub fn source_addr(mods: &[Module], spec: &str) -> Option<u64> {
    let (file, line_text) = spec.rsplit_once(':')?;
    if file.is_empty() || line_text.is_empty() || line_text.len() > 8 || !line_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let line: u32 = line_text.parse().ok()?;
    if line == 0 {
        return None;
    }
    let want = Path::new(file).file_name()?.to_str()?;
    let mut best: Option<u64> = None;
    for module in mods {
        for row in &module.lines {
            if row.line != line {
                continue;
            }
            let loc_file = row.loc.split_once(':').map(|(name, _)| name).unwrap_or(row.loc.as_str());
            let path_file = Path::new(&row.path).file_name().and_then(|name| name.to_str()).unwrap_or("");
            if loc_file != want && path_file != want && row.path != file {
                continue;
            }
            best = Some(best.map_or(row.addr, |addr| addr.min(row.addr)));
        }
    }
    best
}

#[derive(Clone, Debug)]
pub struct SourcePaneLine {
    pub line: u32,
    pub text: String,
    pub current: bool,
}

#[derive(Clone, Debug)]
pub struct SourcePane {
    pub file: String,
    pub rows: Vec<SourcePaneLine>,
}

/// Lines of the function that contains `addr`, from the source file.
/// At most 120 lines, centered on the current one.
pub fn source_pane(mods: &[Module], addr: u64) -> Option<SourcePane> {
    let row = line_row(mods, addr)?;
    let module = mods.iter().find(|m| m.contains(addr))?;
    let (start, end) = function_span(module, addr);
    let mut covered: Vec<&SourceLine> = module
        .lines
        .iter()
        .filter(|line| line.path == row.path && line.addr >= start && line.addr < end)
        .collect();
    if covered.is_empty() {
        covered = module
            .lines
            .iter()
            .filter(|line| line.path == row.path && line.line.abs_diff(row.line) <= 40)
            .collect();
    }
    if covered.is_empty() {
        covered.push(row);
    }
    let mut min_line = covered.iter().map(|line| line.line).min().unwrap_or(row.line);
    let mut max_line = covered.iter().map(|line| line.line).max().unwrap_or(row.line);
    if max_line.saturating_sub(min_line) > 120 {
        min_line = row.line.saturating_sub(40).max(min_line);
        max_line = min_line.saturating_add(120).min(max_line);
        if max_line.saturating_sub(min_line) < 120 {
            min_line = max_line.saturating_sub(120).max(1);
        }
    }
    let file = row.loc.split_once(':').map(|(name, _)| name).unwrap_or("source");
    let mut rows = Vec::new();
    for line in min_line..=max_line {
        rows.push(SourcePaneLine {
            line,
            text: read_source_line(&row.path, line),
            current: line == row.line,
        });
    }
    Some(SourcePane {
        file: file.to_string(),
        rows,
    })
}

fn function_span(module: &Module, addr: u64) -> (u64, u64) {
    let mut best: Option<&Sym> = None;
    for sym in &module.symbols {
        if sym.addr <= addr && best.map(|prev| sym.addr >= prev.addr).unwrap_or(true) {
            best = Some(sym);
        }
    }
    let Some(sym) = best else {
        return (module.base, module.end);
    };
    let end = if sym.size > 0 {
        sym.addr.saturating_add(sym.size)
    } else {
        module
            .symbols
            .iter()
            .filter(|other| other.addr > sym.addr)
            .map(|other| other.addr)
            .min()
            .unwrap_or(module.end)
    };
    (sym.addr, end.max(sym.addr.saturating_add(1)))
}

pub fn module_has_lines(mods: &[Module], addr: u64) -> bool {
    mods.iter().any(|module| module.contains(addr) && !module.lines.is_empty())
}

pub fn source_line(mods: &[Module], addr: u64) -> Option<String> {
    let row = line_row(mods, addr)?;
    let code = read_source_line(&row.path, row.line);
    if code.is_empty() {
        Some(row.loc.clone())
    } else {
        Some(format!("{}  {code}", row.loc))
    }
}

fn line_row(mods: &[Module], addr: u64) -> Option<&SourceLine> {
    let module = mods.iter().find(|m| m.contains(addr))?;
    let i = module.lines.partition_point(|row| row.addr <= addr);
    if i == 0 {
        return None;
    }
    let row = &module.lines[i - 1];
    if addr < row.end { Some(row) } else { None }
}

fn read_source_line(path: &str, line: u32) -> String {
    if line == 0 || line > 100_000 || path.is_empty() {
        return String::new();
    }
    let mut cache = SOURCE_CACHE.lock().unwrap_or_else(|err| err.into_inner());
    if !cache.contains_key(path) {
        if cache.len() >= 8 {
            cache.clear();
        }
        cache.insert(path.to_string(), read_source_file(path));
    }
    let Some(lines) = cache.get(path) else {
        return String::new();
    };
    let Some(text) = lines.get(line as usize - 1) else {
        return String::new();
    };
    let trimmed = text.trim();
    trimmed.chars().take(160).collect()
}

fn read_source_file(path: &str) -> Vec<String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return Vec::new(),
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return Vec::new();
    }
    let reader = std::io::BufReader::new(file);
    std::io::BufRead::lines(reader).take(100_000).map(|row| row.unwrap_or_default()).collect()
}

static SOURCE_CACHE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Vec<String>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn jump_slots(obj: &object::File<'_>, bias: u64) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    let Some(dynsyms) = obj.dynamic_symbol_table() else {
        return out;
    };
    let Some(rels) = obj.dynamic_relocations() else {
        return out;
    };
    for (offset, rel) in rels {
        let object::RelocationFlags::Elf { r_type } = rel.flags() else {
            continue;
        };
        if r_type != object::elf::R_X86_64_JUMP_SLOT {
            continue;
        }
        let RelocationTarget::Symbol(index) = rel.target() else {
            continue;
        };
        let Ok(sym) = dynsyms.symbol_by_index(index) else {
            continue;
        };
        let Ok(name) = sym.name() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let base = name.split('@').next().unwrap_or(name);
        if base.is_empty() {
            continue;
        }
        out.insert(offset.wrapping_add(bias), base.to_string());
    }
    out
}

fn bias(obj: &object::File<'_>, group: &[&Region]) -> u64 {
    let Some(region) = group.first() else {
        return 0;
    };
    for seg in obj.segments() {
        let (off, size) = seg.file_range();
        if size > 0 && region.offset >= off && region.offset < off.saturating_add(size) {
            let vaddr = seg.address() + (region.offset - off);
            return region.start.wrapping_sub(vaddr);
        }
    }
    region.start
}

pub fn find_name(mods: &[Module], name: &str) -> Option<u64> {
    for m in mods {
        if let Some(s) = m.symbols.iter().find(|s| s.name == name) {
            return Some(s.addr);
        }
    }
    None
}

pub fn symbolize(mods: &[Module], addr: u64) -> Option<String> {
    let m = mods.iter().find(|m| m.contains(addr))?;
    let sym = match m.symbols.binary_search_by_key(&addr, |s| s.addr) {
        Ok(i) => &m.symbols[i],
        Err(0) => return Some(m.short()),
        Err(i) => &m.symbols[i - 1],
    };
    let off = addr.saturating_sub(sym.addr);
    let in_size = sym.size > 0 && off < sym.size;
    let close = off <= 0x1000;
    if off != 0 && !in_size && !close {
        return Some(m.short());
    }
    if off == 0 {
        Some(sym.name.clone())
    } else {
        Some(format!("{}+{off:#x}", sym.name))
    }
}

pub fn module_offset(mods: &[Module], addr: u64) -> Option<(String, u64)> {
    let m = mods.iter().find(|m| m.contains(addr) && !m.name.starts_with('['))?;
    Some((m.short(), addr - m.base))
}

pub fn resolve_loc(mods: &[Module], loc: &str) -> Option<u64> {
    if let Some((name, off)) = loc.split_once('+') {
        let off = off.trim().trim_start_matches("0x");
        let off = u64::from_str_radix(off, 16).ok()?;
        let m = mods.iter().find(|m| m.short() == name || m.name == name)?;
        return Some(m.base + off);
    }
    let text = loc.trim().trim_start_matches("0x");
    u64::from_str_radix(text, 16).ok()
}

pub fn check_elf(path: &Path) -> crate::error::Result<()> {
    let data = std::fs::read(path).map_err(|e| crate::error::err(format!("{}: {e}", path.display())))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err(crate::error::err(
            "only ELF executables can be launched",
        ));
    }
    let obj = object::File::parse(&*data).map_err(|e| crate::error::err(e.to_string()))?;
    if obj.architecture() != object::Architecture::X86_64 {
        return Err(crate::error::err(
            "this build debugs x86_64 processes only",
        ));
    }
    Ok(())
}
