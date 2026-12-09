use crate::model::Region;
use object::{Object, ObjectSegment, ObjectSymbol};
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
        let symbols = if path.starts_with('[') {
            Vec::new()
        } else {
            load_syms(&path, &group)
        };
        modules.push(Module {
            name: path,
            base,
            end,
            symbols,
        });
    }
    modules
}

fn load_syms(path: &str, group: &[&Region]) -> Vec<Sym> {
    let data = match std::fs::read(path) {
        Ok(d) if d.len() <= 64 * 1024 * 1024 => d,
        _ => return Vec::new(),
    };
    let obj = match object::File::parse(&*data) {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    if obj.architecture() != object::Architecture::X86_64 {
        return Vec::new();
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
    syms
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
