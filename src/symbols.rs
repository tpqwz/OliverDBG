use crate::error::{err, Result};
use crate::model::Region;
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationTarget, SymbolKind};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Sym {
    pub addr: u64,
    pub name: String,
    /// ELF symbol name before demangling. Empty when it is the same as `name`.
    pub raw: String,
    pub size: u64,
    /// ELF `STT_FUNC`. Next and previous procedure walk these starts.
    pub func: bool,
}

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub end: u64,
    pub symbols: Vec<Sym>,
    /// Runtime address of a GOT slot to the name from its `JUMP_SLOT` or `GLOB_DAT` relocation.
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

pub struct ModuleFacts {
    /// File virtual address of the executable entry.
    pub entry: u64,
    /// `dwarf`, `debuglink`, or `none`.
    pub format: &'static str,
    /// Text from `.comment`, or `none` when that section has no string.
    pub version: String,
}

pub fn module_facts(path: &str) -> Option<ModuleFacts> {
    let data = std::fs::read(path).ok()?;
    let obj = object::File::parse(&*data).ok()?;
    let format = if obj.section_by_name(".debug_info").is_some() || obj.section_by_name(".debug_line").is_some() {
        "dwarf"
    } else if obj.section_by_name(".gnu_debuglink").is_some() {
        "debuglink"
    } else {
        "none"
    };
    Some(ModuleFacts {
        entry: obj.entry(),
        format,
        version: comment_version(&obj),
    })
}

fn comment_version(obj: &object::File<'_>) -> String {
    let Some(section) = obj.section_by_name(".comment") else {
        return "none".into();
    };
    let Ok(data) = section.data() else {
        return "none".into();
    };
    let text = String::from_utf8_lossy(data);
    text.split('\0')
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.to_string())
        .unwrap_or_else(|| "none".into())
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
        Ok(d) => d,
        Err(_) => return (Vec::new(), HashMap::new(), Vec::new(), 0),
    };
    let obj = match object::File::parse(&*data) {
        Ok(o) => o,
        Err(_) => return (Vec::new(), HashMap::new(), Vec::new(), 0),
    };
    if obj.architecture() != object::Architecture::X86_64 {
        return (Vec::new(), HashMap::new(), Vec::new(), 0);
    }
    let bias = bias(&obj, group);
    let mut syms = syms_of(&obj, bias);
    let mut lines = load_lines(path, bias);
    let separate = debuglink_file(path, &obj)
        .or_else(|| build_id_file(path, &obj))
        .or_else(|| debuginfod_file(&obj));
    if let Some(debug_path) = separate {
        apply_separate_debug(&debug_path, bias, &mut syms, &mut lines);
    }
    syms.sort_by_key(|s| s.addr);
    syms.dedup_by(|a, b| a.addr == b.addr && a.raw == b.raw && a.name == b.name);
    (syms, got_slots(&obj, bias), lines, bias)
}

fn syms_of(obj: &object::File<'_>, bias: u64) -> Vec<Sym> {
    let mut syms = Vec::new();
    // A stripped libc has exports only in the dynamic table. A debug file has the static names.
    push_syms(&mut syms, obj.symbols(), bias);
    push_syms(&mut syms, obj.dynamic_symbols(), bias);
    syms
}

fn push_syms<'a>(syms: &mut Vec<Sym>, table: impl Iterator<Item = object::Symbol<'a, 'a>>, bias: u64) {
    for sym in table {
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
        let demangled = demangle_name(name);
        let raw = if demangled == name { String::new() } else { name.to_string() };
        syms.push(Sym {
            addr,
            name: demangled,
            raw,
            size: sym.size(),
            func: sym.kind() == SymbolKind::Text,
        });
    }
}

/// Rust names first, then Itanium C++ names that start with `_Z`.
/// A name that neither demangler accepts stays as it is.
pub fn demangle_name(name: &str) -> String {
    if let Ok(demangled) = rustc_demangle::try_demangle(name) {
        return demangled.to_string();
    }
    let mangled = name.split('@').next().unwrap_or(name);
    if mangled.starts_with("_Z") {
        if let Ok(parsed) = cpp_demangle::Symbol::new(mangled) {
            if let Ok(demangled) = parsed.demangle() {
                if !demangled.is_empty() {
                    return demangled;
                }
            }
        }
    }
    name.to_string()
}

pub fn name_matches(sym: &Sym, query: &str) -> bool {
    if sym.name == query || (!sym.raw.is_empty() && sym.raw == query) {
        return true;
    }
    if let Some((ident, _)) = sym.name.split_once('(') {
        if ident == query {
            return true;
        }
    }
    false
}

fn debuglink_file(path: &str, obj: &object::File<'_>) -> Option<std::path::PathBuf> {
    let (name, crc) = obj.gnu_debuglink().ok().flatten()?;
    let name = std::str::from_utf8(name).ok()?;
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    let parent = Path::new(path).parent()?;
    let candidates = [
        parent.join(name),
        parent.join(".debug").join(name),
        Path::new("/usr/lib/debug")
            .join(path.trim_start_matches('/'))
            .with_file_name(name),
    ];
    for candidate in candidates {
        let Ok(data) = std::fs::read(&candidate) else {
            continue;
        };
        if gnu_crc32(&data) == crc {
            return Some(candidate);
        }
    }
    None
}

fn apply_separate_debug(
    debug_path: &Path,
    bias: u64,
    syms: &mut Vec<Sym>,
    lines: &mut Vec<SourceLine>,
) {
    let Ok(extra) = std::fs::read(debug_path) else {
        return;
    };
    let Ok(debug) = object::File::parse(&*extra) else {
        return;
    };
    let from_debug = syms_of(&debug, bias);
    if !from_debug.is_empty() {
        *syms = from_debug;
    }
    let debug_lines = load_lines(&debug_path.to_string_lossy(), bias);
    if !debug_lines.is_empty() {
        *lines = debug_lines;
    }
}

/// Separate debug file named by `NT_GNU_BUILD_ID`.
///
/// The file is `<rest>.debug` under `.build-id/<first two hex>/`. Search order:
/// beside the module, a test-only debug root in `OLIVERDBG_DEBUG_DIR`, then
/// `/usr/lib/debug`. The candidate is used only when its own build-id matches.
fn build_id_file(path: &str, obj: &object::File<'_>) -> Option<std::path::PathBuf> {
    let id = obj.build_id().ok().flatten()?;
    if id.len() < 2 {
        return None;
    }
    let hex = hex_bytes(id);
    let (dir, rest) = hex.split_at(2);
    let name = format!("{rest}.debug");
    let mut roots = Vec::new();
    if let Some(parent) = Path::new(path).parent() {
        roots.push(parent.to_path_buf());
    }
    if let Ok(root) = std::env::var("OLIVERDBG_DEBUG_DIR") {
        if !root.is_empty() {
            roots.push(std::path::PathBuf::from(root));
        }
    }
    roots.push(std::path::PathBuf::from("/usr/lib/debug"));
    for root in roots {
        let candidate = root.join(".build-id").join(dir).join(&name);
        let Ok(data) = std::fs::read(&candidate) else {
            continue;
        };
        let Ok(debug) = object::File::parse(&*data) else {
            continue;
        };
        let Some(got) = debug.build_id().ok().flatten() else {
            continue;
        };
        if got == id {
            return Some(candidate);
        }
    }
    None
}

/// Separate debug file fetched from `DEBUGINFOD_URLS` by GNU build-id.
///
/// Tried only after the local debuglink and `.build-id` searches miss.
/// The request path is `buildid/<hex>/debuginfo`. A matching cached file is
/// reused. The file is used only when its own build-id matches. A missing
/// URL list, a failed fetch, or a mismatched file leaves the caller without
/// a path.
fn debuginfod_file(obj: &object::File<'_>) -> Option<std::path::PathBuf> {
    let id = obj.build_id().ok().flatten()?;
    if id.len() < 2 {
        return None;
    }
    let hex = hex_bytes(id);
    let urls = debuginfod_urls();
    if urls.is_empty() {
        return None;
    }
    if let Some(cached) = cached_debuginfod_file(&hex, id) {
        return Some(cached);
    }
    for base in urls {
        let url = debuginfod_debuginfo_url(&base, &hex);
        let Some(bytes) = fetch_debuginfod(&url) else {
            continue;
        };
        if !debug_bytes_match_id(&bytes, id) {
            continue;
        }
        if let Some(path) = store_debuginfod_bytes(&hex, &bytes) {
            return Some(path);
        }
    }
    None
}

fn debuginfod_urls() -> Vec<String> {
    let Ok(raw) = std::env::var("DEBUGINFOD_URLS") else {
        return Vec::new();
    };
    raw.split_whitespace()
        .filter(|token| token.starts_with("http://") || token.starts_with("https://"))
        .map(|token| token.to_string())
        .collect()
}

fn debuginfod_debuginfo_url(base: &str, hex: &str) -> String {
    format!("{}/buildid/{hex}/debuginfo", base.trim_end_matches('/'))
}

fn debuginfod_timeout() -> std::time::Duration {
    let secs = std::env::var("DEBUGINFOD_TIMEOUT")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

fn debuginfod_cache_root() -> Option<std::path::PathBuf> {
    if let Ok(path) = std::env::var("DEBUGINFOD_CACHE_PATH") {
        if !path.is_empty() {
            return Some(std::path::PathBuf::from(path));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Some(std::path::PathBuf::from(xdg).join("debuginfod_client"));
        }
    }
    let home = std::env::var("HOME").ok()?;
    if home.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(home).join(".cache").join("debuginfod_client"))
}

fn cached_debuginfod_file(hex: &str, id: &[u8]) -> Option<std::path::PathBuf> {
    let path = debuginfod_cache_root()?.join(hex).join("debuginfo");
    let data = std::fs::read(&path).ok()?;
    debug_bytes_match_id(&data, id).then_some(path)
}

fn store_debuginfod_bytes(hex: &str, bytes: &[u8]) -> Option<std::path::PathBuf> {
    if let Some(root) = debuginfod_cache_root() {
        let dir = root.join(hex);
        if std::fs::create_dir_all(&dir).is_ok() {
            let dest = dir.join("debuginfo");
            let tmp = dir.join(format!("debuginfo.{}.tmp", std::process::id()));
            if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, &dest).is_ok() {
                return Some(dest);
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }
    let fallback = std::env::temp_dir().join(format!(
        "oliverdbg-debuginfod-{}-{}",
        std::process::id(),
        hex
    ));
    std::fs::write(&fallback, bytes).ok()?;
    Some(fallback)
}

fn debug_bytes_match_id(data: &[u8], id: &[u8]) -> bool {
    let Ok(debug) = object::File::parse(data) else {
        return false;
    };
    debug.build_id().ok().flatten() == Some(id)
}

fn fetch_debuginfod(url: &str) -> Option<Vec<u8>> {
    let timeout = debuginfod_timeout();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .build()
        .into();
    let mut response = agent
        .get(url)
        .header("User-Agent", "oliverdbg")
        .call()
        .ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    // ureq's default body cap is 10 MiB. Raise it so a large debug file can land.
    let bytes = response
        .body_mut()
        .with_config()
        .limit(u64::MAX)
        .read_to_vec()
        .ok()?;
    Some(bytes)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn gnu_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = CRC32_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

const CRC32_TABLE: [u32; 256] = crc32_table();

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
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
pub struct SourceFile {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug)]
pub struct SourcePane {
    pub file: String,
    pub path: String,
    pub rows: Vec<SourcePaneLine>,
    pub files: Vec<SourceFile>,
}

/// A file the user opened. Ignored by the pane once the instruction pointer moves.
#[derive(Clone, Debug)]
pub struct SourceFocus {
    pub path: String,
    pub line: u32,
    pub rip: u64,
}

/// Whole files up to this many lines are listed. A longer file uses a window.
const SOURCE_WHOLE: u32 = 400;
/// Lines shown around the focus when the file is longer than `SOURCE_WHOLE`.
const SOURCE_WINDOW: u32 = 200;

/// Source file that contains `addr`, listed around the current line.
pub fn source_pane(mods: &[Module], addr: u64) -> Option<SourcePane> {
    let row = line_row(mods, addr)?;
    source_file_pane(mods, &row.path, row.line)
}

/// One source file, listed around `line`.
pub fn source_file_pane(mods: &[Module], path: &str, line: u32) -> Option<SourcePane> {
    if line == 0 || !mods.iter().any(|module| module.lines.iter().any(|row| row.path == path)) {
        return None;
    }
    let last = source_last_line(mods, path)?;
    if line > last {
        return None;
    }
    let (min_line, max_line) = source_window(line, last);
    let file = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path);
    let mut rows = Vec::new();
    for n in min_line..=max_line {
        rows.push(SourcePaneLine {
            line: n,
            text: read_source_line(path, n),
            current: n == line,
        });
    }
    Some(SourcePane {
        file: file.to_string(),
        path: path.to_string(),
        rows,
        files: source_files(mods),
    })
}

/// Distinct source paths named by the DWARF lines of the loaded modules.
pub fn source_files(mods: &[Module]) -> Vec<SourceFile> {
    let mut paths: Vec<String> = mods
        .iter()
        .flat_map(|module| module.lines.iter().map(|row| row.path.clone()))
        .collect();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| {
            let name = Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(path.as_str())
                .to_string();
            SourceFile { name, path }
        })
        .collect()
}

/// Resolve `file` or `file:line` to a DWARF path and a line.
/// `prefer` is the current instruction pointer, used to pick a file and a line.
pub fn resolve_source(mods: &[Module], spec: &str, prefer: Option<u64>) -> Result<(String, u32)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(err("source needs a file"));
    }
    let (file, want_line) = split_source_spec(spec);
    let path = match_source_path(mods, file, prefer).ok_or_else(|| err(format!("no source file {file}")))?;
    let line = if let Some(line) = want_line {
        line
    } else if let Some(addr) = prefer {
        line_row(mods, addr)
            .filter(|row| row.path == path)
            .map(|row| row.line)
            .or_else(|| first_mapped_line(mods, &path))
            .ok_or_else(|| err(format!("no source file {file}")))?
    } else {
        first_mapped_line(mods, &path).ok_or_else(|| err(format!("no source file {file}")))?
    };
    let last = source_last_line(mods, &path).unwrap_or(line);
    if line == 0 || line > last {
        return Err(err(format!("no source line {line}")));
    }
    Ok((path, line))
}

fn split_source_spec(spec: &str) -> (&str, Option<u32>) {
    let Some((file, line_text)) = spec.rsplit_once(':') else {
        return (spec, None);
    };
    if file.is_empty() || line_text.is_empty() || line_text.len() > 8 || !line_text.bytes().all(|b| b.is_ascii_digit()) {
        return (spec, None);
    }
    match line_text.parse::<u32>() {
        Ok(line) if line > 0 => (file, Some(line)),
        _ => (spec, None),
    }
}

fn match_source_path(mods: &[Module], spec: &str, prefer: Option<u64>) -> Option<String> {
    let mut hits: Vec<&str> = mods
        .iter()
        .flat_map(|module| module.lines.iter().map(|row| row.path.as_str()))
        .filter(|path| source_path_matches(path, spec))
        .collect();
    hits.sort();
    hits.dedup();
    if hits.is_empty() {
        return None;
    }
    if let Some(addr) = prefer {
        if let Some(module) = mods.iter().find(|module| module.contains(addr)) {
            if let Some(path) = hits.iter().find(|path| module.lines.iter().any(|row| row.path == **path)) {
                return Some((*path).to_string());
            }
        }
    }
    Some(hits[0].to_string())
}

fn source_path_matches(path: &str, spec: &str) -> bool {
    if path == spec {
        return true;
    }
    let path_name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or(path);
    let spec_name = Path::new(spec).file_name().and_then(|name| name.to_str()).unwrap_or(spec);
    if path_name == spec || path_name == spec_name {
        return spec_name == spec || path.ends_with(spec);
    }
    false
}

fn first_mapped_line(mods: &[Module], path: &str) -> Option<u32> {
    mods.iter()
        .flat_map(|module| module.lines.iter())
        .filter(|row| row.path == path)
        .map(|row| row.line)
        .min()
}

fn source_last_line(mods: &[Module], path: &str) -> Option<u32> {
    let file_lines = source_line_count(path);
    let mapped = mods
        .iter()
        .flat_map(|module| module.lines.iter())
        .filter(|row| row.path == path)
        .map(|row| row.line)
        .max();
    match (file_lines, mapped) {
        (Some(file), Some(mapped)) => Some(file.max(mapped)),
        (Some(file), None) => Some(file),
        (None, mapped) => mapped,
    }
}

fn source_window(focus: u32, last: u32) -> (u32, u32) {
    if last <= SOURCE_WHOLE {
        return (1, last.max(1));
    }
    let half = SOURCE_WINDOW / 2;
    let mut start = focus.saturating_sub(half).max(1);
    let end = start.saturating_add(SOURCE_WINDOW - 1).min(last);
    if end.saturating_sub(start) + 1 < SOURCE_WINDOW {
        start = end.saturating_sub(SOURCE_WINDOW - 1).max(1);
    }
    (start, end)
}

/// Command text for one source pane. The focus line is marked with `>`.
pub fn source_pane_text(pane: &SourcePane) -> String {
    let mut out = pane.file.clone();
    for row in &pane.rows {
        let mark = if row.current { '>' } else { ' ' };
        out.push_str(&format!("\n{mark}{:>4} {}", row.line, row.text));
    }
    out
}

pub fn source_files_text(files: &[SourceFile]) -> String {
    if files.is_empty() {
        return "no source files".into();
    }
    files
        .iter()
        .map(|file| {
            if file.path == file.name {
                file.name.clone()
            } else {
                format!("{}  {}", file.name, file.path)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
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

fn source_line_count(path: &str) -> Option<u32> {
    let mut cache = SOURCE_CACHE.lock().unwrap_or_else(|err| err.into_inner());
    if !cache.contains_key(path) {
        if cache.len() >= 8 {
            cache.clear();
        }
        cache.insert(path.to_string(), read_source_file(path));
    }
    let lines = cache.get(path)?;
    if lines.is_empty() {
        None
    } else {
        Some(lines.len() as u32)
    }
}

static SOURCE_CACHE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Vec<String>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn got_slots(obj: &object::File<'_>, bias: u64) -> HashMap<u64, String> {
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
        // JUMP_SLOT is the PLT GOT. GLOB_DAT is the slot a -fno-plt call or a data load uses.
        if r_type != object::elf::R_X86_64_JUMP_SLOT && r_type != object::elf::R_X86_64_GLOB_DAT {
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

/// Path from a maps line, without the kernel's ` (deleted)` suffix.
pub fn mapped_path(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

/// True when a maps path names the same file as `wanted`.
///
/// Relative launch paths and canonical maps paths compare by inode when both
/// files are still on disk. A maps line is never a bracket name such as `[heap]`.
pub fn path_matches_map(mapped: &str, wanted: &Path) -> bool {
    let mapped = mapped_path(mapped);
    if mapped.is_empty() || mapped.starts_with('[') {
        return false;
    }
    let mapped = Path::new(mapped);
    if mapped == wanted {
        return true;
    }
    if let (Ok(left), Ok(right)) = (std::fs::canonicalize(mapped), std::fs::canonicalize(wanted)) {
        if left == right {
            return true;
        }
    }
    same_inode(mapped, wanted)
}

fn same_inode(left: &Path, right: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

pub fn find_name(mods: &[Module], name: &str) -> Option<u64> {
    for m in mods {
        if let Some(s) = m.symbols.iter().find(|s| name_matches(s, name)) {
            return Some(s.addr);
        }
    }
    None
}

fn named_module<'a>(mods: &'a [Module], name: &str) -> Option<&'a Module> {
    mods.iter()
        .find(|m| !m.name.starts_with('[') && (m.short() == name || m.name == name))
}

fn find_in_module(module: &Module, name: &str) -> Option<u64> {
    module
        .symbols
        .iter()
        .find(|s| name_matches(s, name))
        .map(|s| s.addr)
        .or_else(|| source_addr(std::slice::from_ref(module), name))
}

/// `module!symbol` or `module!file:line`. The module is the short name or the maps path.
/// A missing module or symbol does not search another module.
pub fn find_bang(mods: &[Module], spec: &str) -> Option<u64> {
    let (module, symbol) = spec.split_once('!')?;
    if module.is_empty() || symbol.is_empty() || symbol.contains('!') {
        return None;
    }
    find_in_module(named_module(mods, module)?, symbol)
}

/// `module.symbol` when a loaded module name is a prefix of `spec`.
/// The longest matching module name wins, so `libc.so.6.usleep` uses `libc.so.6`.
/// Call this only after the whole name has already failed as a symbol, a source
/// location, or a module base. A miss does not search another module.
pub fn find_dotted(mods: &[Module], spec: &str) -> Option<u64> {
    let mut best: Option<(usize, &Module)> = None;
    for module in mods {
        if module.name.starts_with('[') {
            continue;
        }
        let short = module.short();
        for prefix in [short.as_str(), module.name.as_str()] {
            if prefix.is_empty() || spec.len() <= prefix.len() + 1 {
                continue;
            }
            if spec.as_bytes().get(prefix.len()) != Some(&b'.') || !spec.starts_with(prefix) {
                continue;
            }
            let longer = best.map(|(len, _)| prefix.len() > len).unwrap_or(true);
            if longer {
                best = Some((prefix.len(), module));
            }
        }
    }
    let (len, module) = best?;
    let symbol = &spec[len + 1..];
    if symbol.is_empty() {
        return None;
    }
    find_in_module(module, symbol)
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

pub struct FileDiff {
    pub addr: u64,
    pub file_off: u64,
    pub file_byte: u8,
    pub live_byte: u8,
}

/// Bytes in executable segments whose file image differs from live memory.
pub fn diff_file(
    path: &Path,
    bias: u64,
    start: u64,
    end: u64,
    mut live: impl FnMut(u64) -> Option<u8>,
) -> Result<Vec<FileDiff>> {
    let data = std::fs::read(path).map_err(|e| err(format!("read {}: {e}", path.display())))?;
    let obj = object::File::parse(&*data).map_err(|e| err(e.to_string()))?;
    let mut out = Vec::new();
    for seg in obj.segments() {
        let (off, size) = seg.file_range();
        if size == 0 {
            continue;
        }
        let vaddr = seg.address();
        let seg_lo = vaddr.wrapping_add(bias);
        let seg_hi = seg_lo.saturating_add(size.min(256 * 1024));
        let lo = start.max(seg_lo);
        let hi = end.min(seg_hi);
        if lo >= hi {
            continue;
        }
        for addr in lo..hi {
            if out.len() >= 40 {
                return Ok(out);
            }
            let i = addr.wrapping_sub(seg_lo);
            let file_off = off + i;
            let Some(&file_byte) = data.get(file_off as usize) else {
                break;
            };
            let Some(live_byte) = live(addr) else {
                continue;
            };
            if live_byte != file_byte {
                out.push(FileDiff { addr, file_off, file_byte, live_byte });
            }
        }
    }
    Ok(out)
}

pub fn write_patched_elf(src: &Path, dest: &Path, edits: &[(u64, u8)]) -> Result<()> {
    let mut data = std::fs::read(src).map_err(|e| err(format!("read {}: {e}", src.display())))?;
    for (off, byte) in edits {
        let Some(slot) = data.get_mut(*off as usize) else {
            return Err(err(format!("file offset {off:#x} is past the end")));
        };
        *slot = *byte;
    }
    std::fs::write(dest, data).map_err(|e| err(format!("write {}: {e}", dest.display())))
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

pub fn elf_dump(path: &Path) -> Result<String> {
    let data = std::fs::read(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return Err(err("only ELF64 files can be shown"));
    }
    let obj = object::File::parse(&*data).map_err(|e| err(e.to_string()))?;
    let mut out = format!("ELF64 entry {:#x}\n", obj.entry());
    out.push_str(&elf_header_line(&data)?);
    out.push_str(&elf_segment_lines(&data)?);
    for section in obj.sections() {
        let Ok(name) = section.name() else { continue };
        if name.is_empty() {
            continue;
        }
        out.push_str(&format!("section {name} {:#x} {:#x}\n", section.address(), section.size()));
    }
    let mut relocs = 0usize;
    if let Some(rels) = obj.dynamic_relocations() {
        for (addr, rel) in rels {
            out.push_str(&reloc_line(addr, &rel, &obj));
            relocs += 1;
        }
    }
    if relocs == 0 {
        out.push_str("no relocations\n");
    }
    Ok(out)
}

fn elf_u16(data: &[u8], off: usize) -> Result<u16> {
    data.get(off..off + 2)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| err("truncated ELF header"))
}

fn elf_u32(data: &[u8], off: usize) -> Result<u32> {
    data.get(off..off + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| err("truncated ELF header"))
}

fn elf_u64(data: &[u8], off: usize) -> Result<u64> {
    data.get(off..off + 8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| err("truncated ELF header"))
}

fn elf_header_line(data: &[u8]) -> Result<String> {
    let kind = match elf_u16(data, 16)? {
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        other => return Ok(format!(
            "header type {other} machine {} entry {:#x} phoff {:#x} shoff {:#x} flags {:#x} ehsize {} phentsize {} phnum {} shentsize {} shnum {} shstrndx {}\n",
            elf_u16(data, 18)?,
            elf_u64(data, 24)?,
            elf_u64(data, 32)?,
            elf_u64(data, 40)?,
            elf_u32(data, 48)?,
            elf_u16(data, 52)?,
            elf_u16(data, 54)?,
            elf_u16(data, 56)?,
            elf_u16(data, 58)?,
            elf_u16(data, 60)?,
            elf_u16(data, 62)?
        )),
    };
    let machine = match elf_u16(data, 18)? {
        62 => "X86_64".to_string(),
        other => other.to_string(),
    };
    Ok(format!(
        "header type {kind} machine {machine} entry {:#x} phoff {:#x} shoff {:#x} flags {:#x} ehsize {} phentsize {} phnum {} shentsize {} shnum {} shstrndx {}\n",
        elf_u64(data, 24)?,
        elf_u64(data, 32)?,
        elf_u64(data, 40)?,
        elf_u32(data, 48)?,
        elf_u16(data, 52)?,
        elf_u16(data, 54)?,
        elf_u16(data, 56)?,
        elf_u16(data, 58)?,
        elf_u16(data, 60)?,
        elf_u16(data, 62)?
    ))
}

fn segment_type_name(kind: u32) -> String {
    match kind {
        0 => "NULL".into(),
        1 => "LOAD".into(),
        2 => "DYNAMIC".into(),
        3 => "INTERP".into(),
        4 => "NOTE".into(),
        5 => "SHLIB".into(),
        6 => "PHDR".into(),
        7 => "TLS".into(),
        0x6474_e550 => "GNU_EH_FRAME".into(),
        0x6474_e551 => "GNU_STACK".into(),
        0x6474_e552 => "GNU_RELRO".into(),
        0x6474_e553 => "GNU_PROPERTY".into(),
        other => format!("{other:#x}"),
    }
}

fn segment_flags(flags: u32) -> String {
    let mut text = String::new();
    if flags & 4 != 0 {
        text.push('R');
    }
    if flags & 2 != 0 {
        text.push('W');
    }
    if flags & 1 != 0 {
        text.push('E');
    }
    if text.is_empty() {
        "-".into()
    } else {
        text
    }
}

fn elf_segment_lines(data: &[u8]) -> Result<String> {
    let phoff = elf_u64(data, 32)? as usize;
    let phentsize = elf_u16(data, 54)? as usize;
    let phnum = elf_u16(data, 56)? as usize;
    if phnum == 0 {
        return Ok(String::new());
    }
    if phentsize < 56 {
        return Err(err("ELF program header is too small"));
    }
    let mut out = String::new();
    for index in 0..phnum {
        let off = phoff
            .checked_add(index.saturating_mul(phentsize))
            .ok_or_else(|| err("truncated ELF program headers"))?;
        let kind = elf_u32(data, off)?;
        let flags = elf_u32(data, off + 4)?;
        let file_off = elf_u64(data, off + 8)?;
        let vaddr = elf_u64(data, off + 16)?;
        let filesz = elf_u64(data, off + 32)?;
        let memsz = elf_u64(data, off + 40)?;
        let align = elf_u64(data, off + 48)?;
        out.push_str(&format!(
            "segment {} offset {file_off:#x} vaddr {vaddr:#x} filesz {filesz:#x} memsz {memsz:#x} flags {} align {align:#x}\n",
            segment_type_name(kind),
            segment_flags(flags)
        ));
    }
    Ok(out)
}

fn reloc_type_name(r_type: object::elf::RelocationType) -> String {
    match r_type {
        object::elf::R_X86_64_NONE => "R_X86_64_NONE".into(),
        object::elf::R_X86_64_64 => "R_X86_64_64".into(),
        object::elf::R_X86_64_PC32 => "R_X86_64_PC32".into(),
        object::elf::R_X86_64_GOT32 => "R_X86_64_GOT32".into(),
        object::elf::R_X86_64_PLT32 => "R_X86_64_PLT32".into(),
        object::elf::R_X86_64_COPY => "R_X86_64_COPY".into(),
        object::elf::R_X86_64_GLOB_DAT => "R_X86_64_GLOB_DAT".into(),
        object::elf::R_X86_64_JUMP_SLOT => "R_X86_64_JUMP_SLOT".into(),
        object::elf::R_X86_64_RELATIVE => "R_X86_64_RELATIVE".into(),
        object::elf::R_X86_64_GOTPCREL => "R_X86_64_GOTPCREL".into(),
        object::elf::R_X86_64_32 => "R_X86_64_32".into(),
        object::elf::R_X86_64_32S => "R_X86_64_32S".into(),
        object::elf::R_X86_64_DTPMOD64 => "R_X86_64_DTPMOD64".into(),
        object::elf::R_X86_64_DTPOFF64 => "R_X86_64_DTPOFF64".into(),
        object::elf::R_X86_64_TPOFF64 => "R_X86_64_TPOFF64".into(),
        object::elf::R_X86_64_IRELATIVE => "R_X86_64_IRELATIVE".into(),
        other => format!("R_X86_64_{}", other.0),
    }
}

fn reloc_symbol_name(obj: &object::File<'_>, rel: &object::Relocation) -> Option<String> {
    let RelocationTarget::Symbol(index) = rel.target() else {
        return None;
    };
    let table = obj.dynamic_symbol_table()?;
    let sym = table.symbol_by_index(index).ok()?;
    let name = sym.name().ok()?;
    let base = name.split('@').next().unwrap_or(name);
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn reloc_line(addr: u64, rel: &object::Relocation, obj: &object::File<'_>) -> String {
    let kind = match rel.flags() {
        object::RelocationFlags::Elf { r_type } => reloc_type_name(r_type),
        _ => "reloc".into(),
    };
    match reloc_symbol_name(obj, rel) {
        Some(name) => format!("reloc {addr:#x} {kind} {name}\n"),
        None => format!("reloc {addr:#x} {kind}\n"),
    }
}

/// Runtime addresses of one ELF's `.init_array` slots.
///
/// A slot is either a dynamic relocation (`R_X86_64_64` or `R_X86_64_RELATIVE`)
/// or a file virtual address that a RELR reloc adds `bias` to. `bias` is the
/// same load bias `Module` stores.
pub fn init_array_addrs(path: &Path, bias: u64) -> Vec<u64> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let Ok(obj) = object::File::parse(&*data) else {
        return Vec::new();
    };
    let Some(section) = obj.section_by_name(".init_array") else {
        return Vec::new();
    };
    let Ok(bytes) = section.data() else {
        return Vec::new();
    };
    let start = section.address();
    let mut slots = Vec::new();
    let mut off = 0usize;
    while off + 8 <= bytes.len() {
        let raw = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        slots.push((start + off as u64, raw, None));
        off += 8;
    }
    if let Some(rels) = obj.dynamic_relocations() {
        for (addr, rel) in rels {
            let Some(slot) = slots.iter_mut().find(|(at, _, _)| *at == addr) else {
                continue;
            };
            let object::RelocationFlags::Elf { r_type } = rel.flags() else {
                continue;
            };
            let addend = rel.addend() as u64;
            if r_type == object::elf::R_X86_64_RELATIVE || r_type == object::elf::R_X86_64_RELATIVE64 {
                slot.2 = Some(bias.wrapping_add(addend));
            } else if r_type == object::elf::R_X86_64_64 {
                if let Some(value) = reloc_symbol(&obj, &rel) {
                    slot.2 = Some(bias.wrapping_add(value).wrapping_add(addend));
                }
            }
        }
    }
    slots
        .into_iter()
        .filter_map(|(_, raw, explicit)| match explicit {
            Some(value) if value != 0 => Some(value),
            Some(_) => None,
            None if raw == 0 => None,
            // RELR leaves the file virtual address in the slot and adds the load bias.
            None if raw < 0x1_0000_0000 => Some(bias.wrapping_add(raw)),
            None => Some(raw),
        })
        .collect()
}

fn reloc_symbol(obj: &object::File<'_>, rel: &object::Relocation) -> Option<u64> {
    let RelocationTarget::Symbol(index) = rel.target() else {
        return None;
    };
    if let Some(table) = obj.dynamic_symbol_table() {
        if let Ok(sym) = table.symbol_by_index(index) {
            return Some(sym.address());
        }
    }
    obj.symbol_by_index(index).ok().map(|sym| sym.address())
}

#[cfg(test)]
mod tests {
    #[test]
    fn loop_got_slots_include_a_jump_slot_and_a_glob_dat() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let data = std::fs::read(&path).expect("loop");
        let obj = object::File::parse(&*data).expect("parse");
        let slots = super::got_slots(&obj, 0);
        let names: Vec<&str> = slots.values().map(String::as_str).collect();
        assert!(names.iter().any(|name| *name == "usleep"), "{names:?}");
        assert!(
            names.iter().any(|name| *name == "__libc_start_main"),
            "{names:?}"
        );
        let glob = slots
            .iter()
            .find(|(_, name)| name.as_str() == "__libc_start_main")
            .map(|(addr, _)| *addr)
            .expect("glob slot");
        assert_ne!(glob, 0);
    }

    #[test]
    fn noplt_fixture_names_getpid_from_glob_dat() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("gotcall");
        let data = std::fs::read(&path).expect("gotcall");
        let obj = object::File::parse(&*data).expect("parse");
        let slots = super::got_slots(&obj, 0x1000);
        assert!(
            slots.values().any(|name| name == "getpid"),
            "{slots:?}"
        );
        assert!(
            slots.keys().all(|addr| *addr >= 0x1000),
            "{slots:?}"
        );
    }

    #[test]
    fn loop_symbols_mark_main_and_hit_as_functions() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let data = std::fs::read(&path).expect("loop");
        let obj = object::File::parse(&*data).expect("parse");
        let syms = super::syms_of(&obj, 0);
        let main = syms.iter().find(|sym| sym.name == "main").expect("main");
        let hit = syms.iter().find(|sym| sym.name == "hit").expect("hit");
        let tag = syms.iter().find(|sym| sym.name == "tag").expect("tag");
        assert!(main.func, "main is not a function symbol");
        assert!(hit.func, "hit is not a function symbol");
        assert!(!tag.func, "tag was treated as a function");
        assert!(hit.addr < main.addr, "hit {:#x} main {:#x}", hit.addr, main.addr);
    }

    #[test]
    fn fixture_elf_dump_lists_text_and_a_relocation() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let text = super::elf_dump(&path).expect("elf");
        assert!(text.contains("ELF64"), "{text}");
        assert!(text.contains("header type DYN machine X86_64"), "{text}");
        assert!(text.contains("segment LOAD"), "{text}");
        assert!(text.contains("segment INTERP"), "{text}");
        assert!(text.contains("section .text"), "{text}");
        assert!(text.contains("section .rela.dyn"), "{text}");
        assert!(text.contains("reloc "), "{text}");
        assert!(text.contains("R_X86_64_JUMP_SLOT usleep"), "{text}");
        assert!(text.contains("R_X86_64_GLOB_DAT __libc_start_main"), "{text}");
        assert!(!text.contains("r_type"), "{text}");
        let relocs = text.lines().filter(|line| line.starts_with("reloc ")).count();
        assert!(relocs > 12, "{relocs} relocations:\n{text}");
    }

    #[test]
    fn static_elf_dump_lists_sections_without_relocations() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("sigcopy");
        let text = super::elf_dump(&path).expect("elf");
        assert!(text.contains("section .text"), "{text}");
        assert!(text.contains("header type"), "{text}");
        assert!(text.contains("segment LOAD"), "{text}");
        assert!(text.lines().any(|line| line == "no relocations"), "{text}");
        assert!(!text.lines().any(|line| line.starts_with("reloc ")), "{text}");
    }

    #[test]
    fn gnu_crc32_matches_the_iso_check_value() {
        assert_eq!(super::gnu_crc32(b""), 0);
        assert_eq!(super::gnu_crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn maps_path_matches_the_launch_file() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let shown = path.to_string_lossy();
        assert!(super::path_matches_map(&shown, &path));
        assert!(super::path_matches_map(&format!("{shown} (deleted)"), &path));
        assert!(!super::path_matches_map("[heap]", &path));
        let relative = std::path::Path::new("fixtures/loop.c");
        assert!(super::path_matches_map("fixtures/loop.c", relative));
    }

    #[test]
    fn ctor_so_init_array_is_oliver_ctor() {
        use object::{Object, ObjectSymbol};
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("ctor.so");
        let data = std::fs::read(&path).expect("ctor.so");
        let obj = object::File::parse(&*data).expect("parse");
        let vaddr = obj
            .symbols()
            .find(|sym| sym.name().ok() == Some("oliver_ctor"))
            .map(|sym| sym.address())
            .expect("oliver_ctor");
        let at_zero = super::init_array_addrs(&path, 0);
        assert_eq!(at_zero, vec![vaddr], "bias 0 {at_zero:#x?} vaddr {vaddr:#x}");
        let bias = 0x7f00_0000u64;
        let moved = super::init_array_addrs(&path, bias);
        assert_eq!(moved, vec![bias + vaddr], "{moved:#x?}");
    }

    #[test]
    fn padded_ctor_so_keeps_init_array_slots() {
        use object::{Object, ObjectSymbol};
        let src = std::path::PathBuf::from(env!("OUT_DIR")).join("ctor.so");
        let dir = std::env::temp_dir().join(format!("oliverdbg-pad-ctor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let padded = dir.join("ctor.so");
        std::fs::copy(&src, &padded).expect("copy");
        pad_past_64_mib(&padded);
        let data = std::fs::read(&padded).expect("read padded");
        let obj = object::File::parse(&*data).expect("parse padded");
        let vaddr = obj
            .symbols()
            .find(|sym| sym.name().ok() == Some("oliver_ctor"))
            .map(|sym| sym.address())
            .expect("oliver_ctor");
        let at_zero = super::init_array_addrs(&padded, 0);
        assert_eq!(at_zero, vec![vaddr], "bias 0 {at_zero:#x?} vaddr {vaddr:#x}");
        let bias = 0x7f00_0000u64;
        let moved = super::init_array_addrs(&padded, bias);
        assert_eq!(moved, vec![bias + vaddr], "{moved:#x?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rust_and_cxx_names_demangle_and_unknown_names_stay() {
        assert_eq!(super::demangle_name("main"), "main");
        assert_eq!(super::demangle_name("_Znotreal"), "_Znotreal");
        assert_eq!(super::demangle_name("_Z10oliver_addii"), "oliver_add(int, int)");
        let rust = super::demangle_name("_ZN4core3ptr13drop_in_place17h0123456789abcdefE");
        assert!(rust.contains("drop_in_place"), "{rust}");
        assert!(!rust.starts_with("_Z"), "{rust}");
    }

    #[test]
    fn cxx_fixture_stores_the_demangled_oliver_add() {
        use object::{Object, ObjectSymbol};
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("cxx");
        let data = std::fs::read(&path).expect("cxx");
        let obj = object::File::parse(&*data).expect("parse");
        let mangled = obj
            .symbols()
            .find_map(|sym| {
                let name = sym.name().ok()?;
                (name == "_Z10oliver_addii").then_some(name.to_string())
            })
            .expect("mangled oliver_add");
        assert_eq!(super::demangle_name(&mangled), "oliver_add(int, int)");
        let mut syms = super::syms_of(&obj, 0);
        let add = syms
            .iter()
            .find(|sym| super::name_matches(sym, "oliver_add") || super::name_matches(sym, &mangled))
            .expect("loaded oliver_add");
        assert_eq!(add.name, "oliver_add(int, int)");
        assert_eq!(add.raw, mangled);
        assert!(super::name_matches(add, "oliver_add(int, int)"));
        syms.retain(|sym| super::name_matches(sym, "main"));
        assert!(syms.iter().any(|sym| sym.name == "main"), "{syms:?}");
    }

    #[test]
    fn buildid_fixture_keeps_the_note_and_omits_the_static_symbol() {
        use object::Object;
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("buildid");
        let data = std::fs::read(&path).expect("buildid");
        let obj = object::File::parse(&*data).expect("parse");
        let id = obj.build_id().expect("build-id").expect("present");
        assert!(id.len() >= 2, "{id:?}");
        assert!(obj.gnu_debuglink().ok().flatten().is_none());
        let names: Vec<String> = super::syms_of(&obj, 0).into_iter().map(|sym| sym.name).collect();
        assert!(
            !names.iter().any(|name| name == "buildid_note"),
            "{names:?}"
        );
        let hex = super::hex_bytes(id);
        let planted = std::path::PathBuf::from(env!("OUT_DIR"))
            .join(".build-id")
            .join(&hex[..2])
            .join(format!("{}.debug", &hex[2..]));
        assert!(planted.is_file(), "{}", planted.display());
        let debug = std::fs::read(&planted).expect("debug");
        let debug_obj = object::File::parse(&*debug).expect("debug parse");
        assert_eq!(debug_obj.build_id().expect("debug id"), Some(id));
        let found = super::build_id_file(&path.to_string_lossy(), &obj).expect("build-id path");
        assert_eq!(found, planted);
    }

    fn pad_past_64_mib(path: &std::path::Path) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap_or_else(|err| panic!("open {}: {err}", path.display()));
        let want = 64 * 1024 * 1024 + 1;
        if file.metadata().expect("metadata").len() < want {
            file.set_len(want).expect("pad");
        }
        assert!(std::fs::metadata(path).expect("padded").len() > 64 * 1024 * 1024);
    }

    #[test]
    fn padded_elf_keeps_module_facts_and_names() {
        let src = std::path::PathBuf::from(env!("OUT_DIR")).join("largesym");
        let dir = std::env::temp_dir().join(format!("oliverdbg-pad-mod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let padded = dir.join("largesym");
        std::fs::copy(&src, &padded).expect("copy");
        pad_past_64_mib(&padded);
        let facts = super::module_facts(&padded.to_string_lossy()).expect("facts");
        assert_ne!(facts.entry, 0);
        assert_eq!(facts.format, "dwarf");
        let data = std::fs::read(&padded).expect("read padded");
        let obj = object::File::parse(&*data).expect("parse padded");
        let names: Vec<String> = super::syms_of(&obj, 0).into_iter().map(|sym| sym.name).collect();
        assert!(names.iter().any(|name| name == "large_export"), "{names:?}");
        assert!(names.iter().any(|name| name == "large_note"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn padded_debuglink_file_still_matches_crc() {
        let note = std::path::PathBuf::from(env!("OUT_DIR")).join("note");
        let debug = std::path::PathBuf::from(env!("OUT_DIR")).join("note.debug");
        let dir = std::env::temp_dir().join(format!("oliverdbg-pad-debuglink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let bin = dir.join("note");
        let padded = dir.join("note.debug");
        std::fs::copy(&note, &bin).expect("copy note");
        std::fs::copy(&debug, &padded).expect("copy debug");
        pad_past_64_mib(&padded);
        let drop_link = std::process::Command::new("objcopy")
            .args(["--remove-section=.gnu_debuglink"])
            .arg(&bin)
            .status()
            .expect("objcopy remove");
        assert!(drop_link.success());
        let relink = std::process::Command::new("objcopy")
            .arg(format!("--add-gnu-debuglink={}", padded.display()))
            .arg(&bin)
            .status()
            .expect("objcopy debuglink");
        assert!(relink.success());
        let data = std::fs::read(&bin).expect("read note");
        let obj = object::File::parse(&*data).expect("parse note");
        let found = super::debuglink_file(&bin.to_string_lossy(), &obj).expect("debuglink");
        assert_eq!(found, padded);
        let debug_data = std::fs::read(&found).expect("read debug");
        let debug_obj = object::File::parse(&*debug_data).expect("parse debug");
        let names: Vec<String> = super::syms_of(&debug_obj, 0).into_iter().map(|sym| sym.name).collect();
        assert!(names.iter().any(|name| name == "debug_note"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn padded_build_id_file_still_matches() {
        use object::Object;
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("buildid");
        let data = std::fs::read(&path).expect("buildid");
        let obj = object::File::parse(&*data).expect("parse");
        let id = obj.build_id().expect("build-id").expect("present");
        let hex = super::hex_bytes(id);
        let planted = std::path::PathBuf::from(env!("OUT_DIR"))
            .join(".build-id")
            .join(&hex[..2])
            .join(format!("{}.debug", &hex[2..]));
        let dir = std::env::temp_dir().join(format!("oliverdbg-pad-buildid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let copy = dir.join("buildid");
        std::fs::copy(&path, &copy).expect("copy buildid");
        let padded = dir
            .join(".build-id")
            .join(&hex[..2])
            .join(format!("{}.debug", &hex[2..]));
        std::fs::create_dir_all(padded.parent().unwrap()).expect("build-id dir");
        std::fs::copy(&planted, &padded).expect("copy debug");
        pad_past_64_mib(&padded);
        let found = super::build_id_file(&copy.to_string_lossy(), &obj).expect("padded build-id");
        assert_eq!(found, padded);
        let debug = std::fs::read(&found).expect("read debug");
        let debug_obj = object::File::parse(&*debug).expect("parse debug");
        let names: Vec<String> = super::syms_of(&debug_obj, 0).into_iter().map(|sym| sym.name).collect();
        assert!(names.iter().any(|name| name == "buildid_note"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn loop_module() -> super::Module {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let shown = path.to_string_lossy().into_owned();
        super::Module {
            name: shown.clone(),
            base: 0,
            end: u64::MAX,
            symbols: Vec::new(),
            imports: std::collections::HashMap::new(),
            bias: 0,
            lines: super::load_lines(&shown, 0),
        }
    }

    #[test]
    fn source_files_list_loop_c_and_open_a_named_line() {
        let module = loop_module();
        assert!(!module.lines.is_empty(), "loop fixture has no DWARF lines");
        let files = super::source_files(std::slice::from_ref(&module));
        assert!(
            files.iter().any(|file| file.name == "loop.c"),
            "{files:?}"
        );
        let listed = super::source_files_text(&files);
        assert!(listed.contains("loop.c"), "{listed}");
        let (path, line) = super::resolve_source(std::slice::from_ref(&module), "loop.c:1", None).expect("line 1");
        assert_eq!(line, 1);
        let pane = super::source_file_pane(std::slice::from_ref(&module), &path, line).expect("pane");
        assert_eq!(pane.file, "loop.c");
        let text = super::source_pane_text(&pane);
        assert!(text.contains("#include <pthread.h>"), "{text}");
        assert!(text.contains("trick"), "{text}");
        assert!(pane.rows.iter().any(|row| row.line == 1 && row.current), "{text}");
        assert!(pane.rows.len() > 120, "pane stopped at {} lines", pane.rows.len());
        let missing = super::resolve_source(std::slice::from_ref(&module), "no-such-file.c", None).unwrap_err();
        assert!(missing.to_string().contains("no source file"), "{missing}");
        let past = super::resolve_source(std::slice::from_ref(&module), "loop.c:9999", None).unwrap_err();
        assert!(past.to_string().contains("no source line"), "{past}");
    }

    #[test]
    fn source_window_keeps_a_short_file_and_slides_a_long_one() {
        assert_eq!(super::source_window(56, 320), (1, 320));
        let (start, end) = super::source_window(250, 800);
        assert_eq!(end - start + 1, 200);
        assert!(start <= 250 && 250 <= end, "{start}..{end}");
        let (start, end) = super::source_window(2, 800);
        assert_eq!((start, end), (1, 200));
        let (start, end) = super::source_window(799, 800);
        assert_eq!(end, 800);
        assert_eq!(end - start + 1, 200);
    }

    fn test_mod(name: &str, base: u64, symbols: &[(&str, u64)]) -> super::Module {
        super::Module {
            name: name.to_string(),
            base,
            end: base + 0x1000,
            symbols: symbols
                .iter()
                .map(|(sym, addr)| super::Sym {
                    addr: *addr,
                    name: (*sym).to_string(),
                    raw: String::new(),
                    size: 0,
                    func: true,
                })
                .collect(),
            imports: std::collections::HashMap::new(),
            bias: 0,
            lines: Vec::new(),
        }
    }

    #[test]
    fn bang_name_stays_in_the_named_module() {
        let mods = vec![
            test_mod("/tmp/loop", 0x400000, &[("main", 0x401000), ("usleep", 0x401100)]),
            test_mod("/lib/libc.so.6", 0x7f0000, &[("usleep", 0x7f0100), ("main", 0x7f0200)]),
        ];
        assert_eq!(super::find_bang(&mods, "loop!main"), Some(0x401000));
        assert_eq!(super::find_bang(&mods, "libc.so.6!usleep"), Some(0x7f0100));
        assert_eq!(super::find_bang(&mods, "loop!usleep"), Some(0x401100));
        assert_eq!(super::find_name(&mods, "usleep"), Some(0x401100));
        assert_eq!(super::find_bang(&mods, "nosuch!main"), None);
        assert_eq!(super::find_bang(&mods, "loop!nosuch"), None);
        assert_eq!(super::find_bang(&mods, "libc.so.6!nosuch"), None);
        assert_eq!(super::resolve_loc(&mods, "loop+0x10"), Some(0x400010));
        assert_eq!(super::resolve_loc(&mods, "libc.so.6+0x20"), Some(0x7f0020));
    }

    #[test]
    fn dotted_name_uses_the_longest_module_prefix() {
        let mods = vec![
            test_mod("/tmp/loop", 0x400000, &[("main", 0x401000)]),
            test_mod("/lib/libc.so.6", 0x7f0000, &[("usleep", 0x7f0100)]),
        ];
        assert_eq!(super::find_dotted(&mods, "loop.main"), Some(0x401000));
        assert_eq!(super::find_dotted(&mods, "libc.so.6.usleep"), Some(0x7f0100));
        assert_eq!(super::find_dotted(&mods, "libc.so.6"), None);
        assert_eq!(super::find_dotted(&mods, "loop.nosuch"), None);
        assert_eq!(super::find_name(&mods, "main"), Some(0x401000));
        assert_eq!(super::find_name(&mods, "usleep"), Some(0x7f0100));
    }
}
