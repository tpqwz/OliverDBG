/// One open OS handle of the target. On Linux this is a file descriptor.
/// The backend fills in the text, so the shared code names no OS constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handle {
    pub id: u64,
    /// What the handle refers to, such as `file`, `pipe`, or `socket`.
    pub kind: String,
    /// `r`, `w`, `rw`, or `-` when neither applies. `?` when unknown.
    pub access: String,
    /// Raw flags as the OS prints them. `?` when unknown.
    pub flags: String,
    /// Comma-separated names of the notable flags. Empty when there are none.
    pub flag_names: String,
    /// File offset in bytes, when the OS reports one.
    pub offset: Option<u64>,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub offset: u64,
    pub path: String,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Region {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    pub fn kind(&self) -> &'static str {
        map_kind(&self.path)
    }

    pub fn prot(&self) -> i32 {
        let mut p = 0;
        if self.readable {
            p |= libc_prot_read();
        }
        if self.writable {
            p |= libc_prot_write();
        }
        if self.executable {
            p |= libc_prot_exec();
        }
        p
    }
}

pub fn map_kind(path: &str) -> &'static str {
    if path == "[stack]" || path.starts_with("[stack:") {
        "stack"
    } else if path == "[heap]" {
        "heap"
    } else if path.is_empty() {
        "anonymous"
    } else if path.starts_with('[') {
        "other"
    } else {
        "image"
    }
}

fn xmm_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("xmm")?;
    let index: usize = rest.parse().ok()?;
    if index < 16 { Some(index) } else { None }
}

fn low_xmm(bytes: &[u8; 16]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(buf)
}

fn libc_prot_read() -> i32 {
    1
}
fn libc_prot_write() -> i32 {
    2
}
fn libc_prot_exec() -> i32 {
    4
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegSet {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub eflags: u64,
    pub cs: u64,
    pub ss: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    /// XMM0–XMM15, each 16 bytes, little-endian as stored by the CPU.
    pub xmm: [[u8; 16]; 16],
    /// ST0–ST7 as stored by FXSAVE, 16 bytes each. The low 10 bytes are the 80-bit value.
    pub st: [[u8; 16]; 8],
    /// FXSAVE control, status, and tag words. `fpu_ok` is set once they were read.
    pub fpu_ok: bool,
    pub fcw: u16,
    pub fsw: u16,
    pub ftw: u16,
}

fn st_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("st")?;
    let index: usize = rest.parse().ok()?;
    if index < 8 { Some(index) } else { None }
}

fn mm_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("mm")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let index: usize = rest.parse().ok()?;
    if index < 8 { Some(index) } else { None }
}

fn low8(bytes: &[u8; 16]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(buf)
}

fn flag_bit(name: &str) -> Option<u64> {
    Some(match name {
        "cf" => 0x001,
        "pf" => 0x004,
        "af" => 0x010,
        "zf" => 0x040,
        "sf" => 0x080,
        "tf" => 0x100,
        "if" => 0x200,
        "df" => 0x400,
        "of" => 0x800,
        _ => return None,
    })
}

impl RegSet {
    pub fn get(&self, name: &str) -> Option<u64> {
        let n = name.to_ascii_lowercase();
        if let Some(bit) = flag_bit(&n) {
            return Some(u64::from(self.eflags & bit != 0));
        }
        if let Some(index) = st_index(&n).or_else(|| mm_index(&n)) {
            return Some(low8(&self.st[index]));
        }
        Some(match n.as_str() {
            "rax" => self.rax,
            "rbx" => self.rbx,
            "rcx" => self.rcx,
            "rdx" => self.rdx,
            "rsi" => self.rsi,
            "rdi" => self.rdi,
            "rbp" => self.rbp,
            "rsp" => self.rsp,
            "r8" => self.r8,
            "r9" => self.r9,
            "r10" => self.r10,
            "r11" => self.r11,
            "r12" => self.r12,
            "r13" => self.r13,
            "r14" => self.r14,
            "r15" => self.r15,
            "rip" | "pc" | "eip" => self.rip,
            "eflags" | "rflags" | "flags" => self.eflags,
            "cs" => self.cs,
            "ss" => self.ss,
            "ds" => self.ds,
            "es" => self.es,
            "fs" => self.fs,
            "gs" => self.gs,
            "fs_base" => self.fs_base,
            "gs_base" => self.gs_base,
            "fcw" => self.fcw as u64,
            "fsw" => self.fsw as u64,
            "ftw" => self.ftw as u64,
            "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" | "xmm8"
            | "xmm9" | "xmm10" | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15" => {
                return xmm_index(&n).map(|i| low_xmm(&self.xmm[i]));
            }
            "eax" => self.rax & 0xffff_ffff,
            "ebx" => self.rbx & 0xffff_ffff,
            "ecx" => self.rcx & 0xffff_ffff,
            "edx" => self.rdx & 0xffff_ffff,
            "esi" => self.rsi & 0xffff_ffff,
            "edi" => self.rdi & 0xffff_ffff,
            "ebp" => self.rbp & 0xffff_ffff,
            "esp" => self.rsp & 0xffff_ffff,
            "ax" => self.rax & 0xffff,
            "bx" => self.rbx & 0xffff,
            "cx" => self.rcx & 0xffff,
            "dx" => self.rdx & 0xffff,
            "al" => self.rax & 0xff,
            "bl" => self.rbx & 0xff,
            "cl" => self.rcx & 0xff,
            "dl" => self.rdx & 0xff,
            "ah" => (self.rax >> 8) & 0xff,
            _ => return None,
        })
    }

    /// Flip one status flag. The new state is true when the bit is set.
    pub fn toggle_flag(&mut self, name: &str) -> Option<bool> {
        let bit = flag_bit(&name.to_ascii_lowercase())?;
        self.eflags ^= bit;
        Some(self.eflags & bit != 0)
    }

    pub fn set(&mut self, name: &str, value: u64) -> bool {
        let n = name.to_ascii_lowercase();
        if let Some(bit) = flag_bit(&n) {
            if value == 0 {
                self.eflags &= !bit;
            } else {
                self.eflags |= bit;
            }
            return true;
        }
        if let Some(index) = st_index(&n).or_else(|| mm_index(&n)) {
            self.st[index] = [0; 16];
            self.st[index][..8].copy_from_slice(&value.to_le_bytes());
            return true;
        }
        match n.as_str() {
            "rax" => self.rax = value,
            "rbx" => self.rbx = value,
            "rcx" => self.rcx = value,
            "rdx" => self.rdx = value,
            "rsi" => self.rsi = value,
            "rdi" => self.rdi = value,
            "rbp" => self.rbp = value,
            "rsp" => self.rsp = value,
            "r8" => self.r8 = value,
            "r9" => self.r9 = value,
            "r10" => self.r10 = value,
            "r11" => self.r11 = value,
            "r12" => self.r12 = value,
            "r13" => self.r13 = value,
            "r14" => self.r14 = value,
            "r15" => self.r15 = value,
            "rip" | "pc" | "eip" => self.rip = value,
            "eflags" | "rflags" | "flags" => self.eflags = value,
            "fcw" => self.fcw = value as u16,
            "fsw" => self.fsw = value as u16,
            "ftw" => self.ftw = value as u16,
            "eax" => self.rax = value & 0xffff_ffff,
            "ebx" => self.rbx = value & 0xffff_ffff,
            "ecx" => self.rcx = value & 0xffff_ffff,
            "edx" => self.rdx = value & 0xffff_ffff,
            "esi" => self.rsi = value & 0xffff_ffff,
            "edi" => self.rdi = value & 0xffff_ffff,
            "ebp" => self.rbp = value & 0xffff_ffff,
            "esp" => self.rsp = value & 0xffff_ffff,
            "ax" => self.rax = (self.rax & !0xffff) | (value & 0xffff),
            "bx" => self.rbx = (self.rbx & !0xffff) | (value & 0xffff),
            "cx" => self.rcx = (self.rcx & !0xffff) | (value & 0xffff),
            "dx" => self.rdx = (self.rdx & !0xffff) | (value & 0xffff),
            "al" => self.rax = (self.rax & !0xff) | (value & 0xff),
            "bl" => self.rbx = (self.rbx & !0xff) | (value & 0xff),
            "cl" => self.rcx = (self.rcx & !0xff) | (value & 0xff),
            "dl" => self.rdx = (self.rdx & !0xff) | (value & 0xff),
            "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" | "xmm8"
            | "xmm9" | "xmm10" | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15" => {
                let Some(i) = xmm_index(&n) else { return false };
                self.xmm[i][..8].copy_from_slice(&value.to_le_bytes());
            }
            _ => return false,
        }
        true
    }

    /// Sixteen bytes, most significant byte first, so the number reads left to right.
    pub fn xmm_text(&self, index: usize) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.xmm[index].iter().rev() {
            out.push_str(&format!("{byte:02X}"));
        }
        out
    }

    pub fn flag_text(&self) -> String {
        let f = self.eflags;
        let bit = |mask: u64, on: &'static str, off: &'static str| -> &'static str {
            if f & mask != 0 { on } else { off }
        };
        format!(
            "{} {} {} {} {} {} {} {} {}",
            bit(0x800, "OF", "of"),
            bit(0x400, "DF", "df"),
            bit(0x200, "IF", "if"),
            bit(0x080, "SF", "sf"),
            bit(0x040, "ZF", "zf"),
            bit(0x010, "AF", "af"),
            bit(0x004, "PF", "pf"),
            bit(0x001, "CF", "cf"),
            bit(0x100, "TF", "tf"),
        )
    }
}

pub fn parse_map_line(line: &str) -> Option<Region> {
    let line = line.trim_end();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let range = parts.next()?;
    let perms = parts.next()?;
    let offset = parts.next()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let path = parts.collect::<Vec<_>>().join(" ");
    let (start_s, end_s) = range.split_once('-')?;
    let start = u64::from_str_radix(start_s, 16).ok()?;
    let end = u64::from_str_radix(end_s, 16).ok()?;
    let offset = u64::from_str_radix(offset, 16).ok()?;
    if perms.len() < 3 {
        return None;
    }
    let bytes = perms.as_bytes();
    Some(Region {
        start,
        end,
        readable: bytes[0] == b'r',
        writable: bytes[1] == b'w',
        executable: bytes[2] == b'x',
        perms: perms.to_string(),
        offset,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zf_reads_and_toggles() {
        let mut r = RegSet::default();
        r.eflags = 0x202;
        assert_eq!(r.get("zf"), Some(0));
        assert_eq!(r.get("IF"), Some(1));
        assert!(r.set("zf", 1));
        assert_eq!(r.eflags & 0x242, 0x242);
        assert_eq!(r.toggle_flag("ZF"), Some(false));
        assert_eq!(r.get("zf"), Some(0));
        assert_eq!(r.eflags & 0x202, 0x202);
        assert!(r.toggle_flag("nope").is_none());
    }

    fn eax_zero_extends() {
        let mut r = RegSet::default();
        r.rax = 0xffff_ffff_ffff_ffff;
        assert!(r.set("eax", 0x11));
        assert_eq!(r.rax, 0x11);
        assert!(r.set("ax", 0xabcd));
        assert_eq!(r.rax, 0xabcd);
    }

    #[test]
    fn map_line_keeps_path_spaces() {
        let r = parse_map_line(
            "00400000-00401000 r-xp 00000000 08:01 1 /tmp/my file\n",
        )
        .unwrap();
        assert_eq!(r.start, 0x400000);
        assert!(r.executable);
        assert_eq!(r.path, "/tmp/my file");
    }
}
