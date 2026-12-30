//! Read-only view of a Linux x86_64 ELF core dump.

use crate::error::{err, Result};
use crate::model::{RegSet, Region};
use std::path::{Path, PathBuf};

const ET_CORE: u16 = 4;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const NT_PRSTATUS: u32 = 1;
const NT_FPREGSET: u32 = 2;
const NT_PRPSINFO: u32 = 3;
const NT_FILE: u32 = 0x4649_4c45;
const NT_SIGINFO: u32 = 0x5349_4749;
const MAX_CORE: u64 = 512 * 1024 * 1024;
const MAX_THREADS: usize = 4096;
const MAX_MAPS: usize = 8192;

#[derive(Clone, Debug)]
struct Load {
    vaddr: u64,
    memsz: u64,
    filesz: u64,
    offset: u64,
    flags: u32,
}

#[derive(Clone, Debug)]
struct FileMap {
    start: u64,
    end: u64,
    /// Byte offset in the mapped file.
    offset: u64,
    path: String,
}

#[derive(Clone, Debug)]
pub struct ThreadCore {
    pub tid: i32,
    pub regs: RegSet,
}

/// Parsed core. Memory reads use dumped pages, then the mapped file when the
/// kernel left a file-backed page out of the dump.
#[derive(Clone, Debug)]
pub struct Image {
    pub pid: i32,
    pub signal: i32,
    pub fault: u64,
    pub name: String,
    pub program: Option<PathBuf>,
    pub threads: Vec<ThreadCore>,
    maps: Vec<Region>,
    loads: Vec<Load>,
    files: Vec<FileMap>,
    bytes: Vec<u8>,
}

impl Image {
    pub fn open(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|e| err(format!("core: {e}")))?;
        if !meta.is_file() {
            return Err(err("core path is not a file"));
        }
        if meta.len() > MAX_CORE {
            return Err(err(format!(
                "core is too large ({} bytes, cap is {MAX_CORE})",
                meta.len()
            )));
        }
        let bytes = std::fs::read(path).map_err(|e| err(format!("core: {e}")))?;
        Self::parse(bytes)
    }

    pub fn maps(&self) -> Vec<Region> {
        self.maps.clone()
    }

    pub fn thread(&self, tid: i32) -> Option<&ThreadCore> {
        self.threads.iter().find(|thread| thread.tid == tid)
    }

    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr
                .checked_add(done as u64)
                .ok_or_else(|| err("address overflow"))?;
            let n = self.read_chunk(at, &mut buf[done..])?;
            if n == 0 {
                return Err(err(format!("unmapped address {at:#x}")));
            }
            done += n;
        }
        Ok(())
    }

    fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
            return Err(err("not an ELF core"));
        }
        if bytes[4] != 2 || bytes[5] != 1 {
            return Err(err("core is not a little-endian 64-bit ELF"));
        }
        if u16_at(&bytes, 16)? != ET_CORE {
            return Err(err("ELF file is not a core dump"));
        }
        if u16_at(&bytes, 18)? != EM_X86_64 {
            return Err(err("core is not x86_64"));
        }
        let phoff = u64_at(&bytes, 32)? as usize;
        let phentsize = u16_at(&bytes, 54)? as usize;
        let phnum = u16_at(&bytes, 56)? as usize;
        if phentsize < 56 || phnum == 0 || phnum > 65535 {
            return Err(err("core program headers are unusable"));
        }
        let table = phoff
            .checked_add(phentsize.saturating_mul(phnum))
            .ok_or_else(|| err("core program headers overflow"))?;
        if table > bytes.len() {
            return Err(err("core program headers are truncated"));
        }

        let mut loads = Vec::new();
        let mut notes = Vec::new();
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let p_type = u32_at(&bytes, o)?;
            let p_flags = u32_at(&bytes, o + 4)?;
            let p_offset = u64_at(&bytes, o + 8)?;
            let p_vaddr = u64_at(&bytes, o + 16)?;
            let p_filesz = u64_at(&bytes, o + 32)?;
            let p_memsz = u64_at(&bytes, o + 40)?;
            if p_type == PT_LOAD {
                if p_memsz == 0 {
                    continue;
                }
                let end = p_offset
                    .checked_add(p_filesz)
                    .ok_or_else(|| err("core load segment overflow"))?;
                if p_filesz > 0 && end > bytes.len() as u64 {
                    return Err(err("core load segment is truncated"));
                }
                loads.push(Load {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    filesz: p_filesz,
                    offset: p_offset,
                    flags: p_flags,
                });
            } else if p_type == PT_NOTE {
                let end = p_offset
                    .checked_add(p_filesz)
                    .ok_or_else(|| err("core note overflow"))?;
                if end > bytes.len() as u64 {
                    return Err(err("core notes are truncated"));
                }
                notes.push((p_offset as usize, p_filesz as usize));
            }
        }
        if loads.is_empty() {
            return Err(err("core has no memory"));
        }

        let mut threads = Vec::new();
        let mut fpregs: Option<Vec<u8>> = None;
        let mut files = Vec::new();
        let mut signal = 0i32;
        let mut fault = 0u64;
        let mut name = String::new();
        let mut program = None;
        let mut pid = 0i32;

        for (off, len) in notes {
            parse_notes(
                &bytes[off..off + len],
                &mut threads,
                &mut fpregs,
                &mut files,
                &mut signal,
                &mut fault,
                &mut name,
                &mut program,
                &mut pid,
            )?;
        }
        if threads.is_empty() {
            return Err(err("core has no thread registers"));
        }
        if let Some(fp) = fpregs.as_deref() {
            apply_fpregs(&mut threads[0].regs, fp);
        }
        if pid == 0 {
            pid = threads[0].tid;
        }
        if program.is_none() {
            program = files.iter().find(|file| !file.path.is_empty()).map(|file| PathBuf::from(&file.path));
        }

        let rsp = threads[0].regs.rsp;
        let maps = build_maps(&loads, &files, rsp);
        Ok(Self {
            pid,
            signal,
            fault,
            name,
            program,
            threads,
            maps,
            loads,
            files,
            bytes,
        })
    }

    fn read_chunk(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let Some(load) = self.loads.iter().find(|load| covers(load.vaddr, load.memsz, addr)) else {
            return Ok(0);
        };
        let into = addr - load.vaddr;
        let room = (load.memsz - into) as usize;
        let want = buf.len().min(room);
        if into < load.filesz {
            let dumped = ((load.filesz - into) as usize).min(want);
            let src = (load.offset + into) as usize;
            let end = src + dumped;
            if end > self.bytes.len() {
                return Err(err("core memory is truncated"));
            }
            buf[..dumped].copy_from_slice(&self.bytes[src..end]);
            if dumped == want {
                return Ok(dumped);
            }
            let rest = self.read_missing(addr + dumped as u64, &mut buf[dumped..want])?;
            return Ok(dumped + rest);
        }
        self.read_missing(addr, &mut buf[..want])
    }

    fn read_missing(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        if let Some(file) = self.files.iter().find(|file| addr >= file.start && addr < file.end) {
            let room = (file.end - addr) as usize;
            let want = buf.len().min(room);
            let off = file.offset.saturating_add(addr - file.start);
            return read_file_bytes(&file.path, off, &mut buf[..want]);
        }
        // An anonymous page the dump left out reads as zero.
        buf.fill(0);
        Ok(buf.len())
    }
}

fn parse_notes(
    notes: &[u8],
    threads: &mut Vec<ThreadCore>,
    fpregs: &mut Option<Vec<u8>>,
    files: &mut Vec<FileMap>,
    signal: &mut i32,
    fault: &mut u64,
    name: &mut String,
    program: &mut Option<PathBuf>,
    pid: &mut i32,
) -> Result<()> {
    let mut off = 0usize;
    while off + 12 <= notes.len() {
        let namesz = u32_at(notes, off)? as usize;
        let descsz = u32_at(notes, off + 4)? as usize;
        let ntype = u32_at(notes, off + 8)?;
        let name_pad = namesz.checked_add(3).ok_or_else(|| err("core note overflow"))? & !3;
        let desc_off = off
            .checked_add(12)
            .and_then(|v| v.checked_add(name_pad))
            .ok_or_else(|| err("core note overflow"))?;
        let desc_end = desc_off
            .checked_add(descsz)
            .ok_or_else(|| err("core note overflow"))?;
        if desc_end > notes.len() {
            return Err(err("core note is truncated"));
        }
        let owner = notes.get(off + 12..off + 12 + namesz).unwrap_or(&[]);
        let owner = owner.split(|b| *b == 0).next().unwrap_or(&[]);
        let desc = &notes[desc_off..desc_end];
        if owner == b"CORE" || owner == b"LINUX" {
            match ntype {
                NT_PRSTATUS => {
                    if threads.len() >= MAX_THREADS {
                        return Err(err("core has too many threads"));
                    }
                    let (tid, regs, cursig) = parse_prstatus(desc)?;
                    if *signal == 0 && cursig > 0 {
                        *signal = cursig;
                    }
                    if *pid == 0 {
                        *pid = tid;
                    }
                    threads.push(ThreadCore { tid, regs });
                }
                NT_FPREGSET if fpregs.is_none() => *fpregs = Some(desc.to_vec()),
                NT_PRPSINFO => {
                    if let Some((comm, args)) = parse_prpsinfo(desc) {
                        if name.is_empty() {
                            *name = comm;
                        }
                        if program.is_none() {
                            *program = args;
                        }
                    }
                }
                NT_SIGINFO => {
                    if desc.len() >= 16 {
                        let signo = i32_at(desc, 0)?;
                        if signo > 0 {
                            *signal = signo;
                        }
                        if desc.len() >= 24 {
                            *fault = u64_at(desc, 16)?;
                        }
                    }
                }
                NT_FILE => parse_nt_file(desc, files)?,
                _ => {}
            }
        }
        let desc_pad = descsz.checked_add(3).ok_or_else(|| err("core note overflow"))? & !3;
        off = desc_off
            .checked_add(desc_pad)
            .ok_or_else(|| err("core note overflow"))?;
    }
    Ok(())
}

fn parse_prstatus(desc: &[u8]) -> Result<(i32, RegSet, i32)> {
    // x86_64 elf_prstatus: siginfo (12) , pad, cursig at 12, pid at 32, gregset at 112.
    if desc.len() < 112 + 27 * 8 {
        return Err(err("core thread registers are truncated"));
    }
    let cursig = i16_at(desc, 12)? as i32;
    let tid = i32_at(desc, 32)?;
    if tid <= 0 {
        return Err(err("core thread id is missing"));
    }
    let g = 112;
    let mut regs = RegSet::default();
    regs.r15 = u64_at(desc, g)?;
    regs.r14 = u64_at(desc, g + 8)?;
    regs.r13 = u64_at(desc, g + 16)?;
    regs.r12 = u64_at(desc, g + 24)?;
    regs.rbp = u64_at(desc, g + 32)?;
    regs.rbx = u64_at(desc, g + 40)?;
    regs.r11 = u64_at(desc, g + 48)?;
    regs.r10 = u64_at(desc, g + 56)?;
    regs.r9 = u64_at(desc, g + 64)?;
    regs.r8 = u64_at(desc, g + 72)?;
    regs.rax = u64_at(desc, g + 80)?;
    regs.rcx = u64_at(desc, g + 88)?;
    regs.rdx = u64_at(desc, g + 96)?;
    regs.rsi = u64_at(desc, g + 104)?;
    regs.rdi = u64_at(desc, g + 112)?;
    regs.rip = u64_at(desc, g + 128)?;
    regs.cs = u64_at(desc, g + 136)?;
    regs.eflags = u64_at(desc, g + 144)?;
    regs.rsp = u64_at(desc, g + 152)?;
    regs.ss = u64_at(desc, g + 160)?;
    regs.fs_base = u64_at(desc, g + 168)?;
    regs.gs_base = u64_at(desc, g + 176)?;
    regs.ds = u64_at(desc, g + 184)?;
    regs.es = u64_at(desc, g + 192)?;
    regs.fs = u64_at(desc, g + 200)?;
    regs.gs = u64_at(desc, g + 208)?;
    Ok((tid, regs, cursig))
}

fn parse_prpsinfo(desc: &[u8]) -> Option<(String, Option<PathBuf>)> {
    // pr_fname at 40 (16 bytes), pr_psargs at 56.
    if desc.len() < 56 {
        return None;
    }
    let comm = cstr(&desc[40..desc.len().min(56)]);
    let args = if desc.len() > 56 {
        cstr(&desc[56..])
    } else {
        String::new()
    };
    let program = args.split_whitespace().next().filter(|word| word.starts_with('/')).map(PathBuf::from);
    Some((comm, program))
}

fn parse_nt_file(desc: &[u8], files: &mut Vec<FileMap>) -> Result<()> {
    if desc.len() < 16 {
        return Err(err("core file list is truncated"));
    }
    let count = u64_at(desc, 0)? as usize;
    let page = u64_at(desc, 8)?;
    if page == 0 || count > MAX_MAPS {
        return Err(err("core file list is unusable"));
    }
    let table = 16usize
        .checked_add(count.saturating_mul(24))
        .ok_or_else(|| err("core file list overflow"))?;
    if table > desc.len() {
        return Err(err("core file list is truncated"));
    }
    let mut names = desc[table..].split(|b| *b == 0);
    for i in 0..count {
        let o = 16 + i * 24;
        let start = u64_at(desc, o)?;
        let end = u64_at(desc, o + 8)?;
        let page_off = u64_at(desc, o + 16)?;
        let path = names
            .next()
            .map(|raw| String::from_utf8_lossy(raw).into_owned())
            .unwrap_or_default();
        if end <= start {
            continue;
        }
        files.push(FileMap {
            start,
            end,
            offset: page_off.saturating_mul(page),
            path,
        });
    }
    Ok(())
}

fn apply_fpregs(regs: &mut RegSet, desc: &[u8]) {
    // NT_FPREGSET is user_fpregs_struct: 512 bytes, FXSAVE layout.
    if desc.len() < 32 + 128 + 256 {
        return;
    }
    regs.fcw = u16::from_le_bytes([desc[0], desc[1]]);
    regs.fsw = u16::from_le_bytes([desc[2], desc[3]]);
    regs.ftw = u16::from_le_bytes([desc[4], desc[5]]);
    for i in 0..8 {
        let at = 32 + i * 16;
        regs.st[i].copy_from_slice(&desc[at..at + 16]);
    }
    for i in 0..16 {
        let at = 160 + i * 16;
        regs.xmm[i].copy_from_slice(&desc[at..at + 16]);
    }
    regs.fpu_ok = true;
}

fn build_maps(loads: &[Load], files: &[FileMap], rsp: u64) -> Vec<Region> {
    let mut maps = Vec::new();
    for file in files {
        let flags = loads
            .iter()
            .find(|load| covers(load.vaddr, load.memsz, file.start))
            .map(|load| load.flags)
            .unwrap_or(4);
        maps.push(region(file.start, file.end, flags, file.offset, file.path.clone()));
    }
    for load in loads {
        let mut cursor = load.vaddr;
        let end = load.vaddr.saturating_add(load.memsz);
        while cursor < end {
            if files.iter().any(|file| cursor >= file.start && cursor < file.end) {
                let next = files
                    .iter()
                    .filter(|file| cursor >= file.start && cursor < file.end)
                    .map(|file| file.end)
                    .min()
                    .unwrap_or(end);
                cursor = next.min(end);
                continue;
            }
            let next = files
                .iter()
                .filter(|file| file.start > cursor)
                .map(|file| file.start)
                .min()
                .unwrap_or(end)
                .min(end);
            let path = if rsp >= cursor && rsp < next {
                "[stack]".to_string()
            } else {
                String::new()
            };
            maps.push(region(cursor, next, load.flags, 0, path));
            cursor = next;
        }
    }
    maps.sort_by_key(|region| region.start);
    maps
}

fn region(start: u64, end: u64, flags: u32, offset: u64, path: String) -> Region {
    let readable = flags & 4 != 0;
    let writable = flags & 2 != 0;
    let executable = flags & 1 != 0;
    let perms = format!(
        "{}{}{}p",
        if readable { 'r' } else { '-' },
        if writable { 'w' } else { '-' },
        if executable { 'x' } else { '-' },
    );
    Region {
        start,
        end,
        perms,
        offset,
        path,
        readable,
        writable,
        executable,
    }
}

fn read_file_bytes(path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(|_| err(format!("mapped file {path} is not readable")))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| err(format!("mapped file {path}: {e}")))?;
    let mut done = 0usize;
    while done < buf.len() {
        match file.read(&mut buf[done..]) {
            Ok(0) => {
                buf[done..].fill(0);
                break;
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(err(format!("mapped file {path}: {e}"))),
        }
    }
    Ok(buf.len())
}

fn covers(start: u64, len: u64, addr: u64) -> bool {
    addr >= start && addr < start.saturating_add(len)
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn u16_at(bytes: &[u8], off: usize) -> Result<u16> {
    let slice = bytes.get(off..off + 2).ok_or_else(|| err("core is truncated"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn i16_at(bytes: &[u8], off: usize) -> Result<i16> {
    let slice = bytes.get(off..off + 2).ok_or_else(|| err("core is truncated"))?;
    Ok(i16::from_le_bytes(slice.try_into().unwrap()))
}

fn u32_at(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes.get(off..off + 4).ok_or_else(|| err("core is truncated"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn i32_at(bytes: &[u8], off: usize) -> Result<i32> {
    let slice = bytes.get(off..off + 4).ok_or_else(|| err("core is truncated"))?;
    Ok(i32::from_le_bytes(slice.try_into().unwrap()))
}

fn u64_at(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes.get(off..off + 8).ok_or_else(|| err("core is truncated"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_non_core() {
        let err = Image::parse(b"not elf".to_vec()).unwrap_err();
        assert!(err.to_string().contains("ELF") || err.to_string().contains("core"), "{err}");
    }
}
