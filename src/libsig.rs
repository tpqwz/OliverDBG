//! Library function recognition from byte signatures.
//!
//! Patterns are written here from the public Linux x86_64 syscall ABI and from
//! instruction shapes of short wrappers. They are not copied from another debugger.

use crate::pattern::Pattern;

/// Hits one scan keeps.
pub const MAX_HITS: usize = 256;

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];

/// Linux x86_64 syscall numbers and the C library names that wrap them.
/// A few syscalls use the libc name when it differs from the kernel name.
const SYSCALLS: &[(u32, &str)] = &[
    (0, "read"),
    (1, "write"),
    (2, "open"),
    (3, "close"),
    (9, "mmap"),
    (10, "mprotect"),
    (11, "munmap"),
    (12, "brk"),
    (16, "ioctl"),
    (17, "pread"),
    (18, "pwrite"),
    (20, "writev"),
    (21, "access"),
    (22, "pipe"),
    (24, "sched_yield"),
    (32, "dup"),
    (33, "dup2"),
    (34, "pause"),
    (35, "nanosleep"),
    (39, "getpid"),
    (41, "socket"),
    (42, "connect"),
    (43, "accept"),
    (49, "bind"),
    (50, "listen"),
    (56, "clone"),
    (57, "fork"),
    (58, "vfork"),
    (59, "execve"),
    (60, "_exit"),
    (61, "wait4"),
    (62, "kill"),
    (72, "fcntl"),
    (79, "getcwd"),
    (80, "chdir"),
    (82, "rename"),
    (83, "mkdir"),
    (84, "rmdir"),
    (87, "unlink"),
    (89, "readlink"),
    (90, "chmod"),
    (96, "gettimeofday"),
    (102, "getuid"),
    (104, "getgid"),
    (107, "geteuid"),
    (108, "getegid"),
    (110, "getppid"),
    (111, "getpgrp"),
    (112, "setsid"),
    (157, "prctl"),
    (186, "gettid"),
    (201, "time"),
    (202, "futex"),
    (228, "clock_gettime"),
    (231, "exit_group"),
];

/// Masked prologues for wrappers whose first instructions are not `mov eax, nr`.
/// `?` is any byte. Displacements and short jumps change between builds.
const MASKED: &[(&str, &str)] = &[
    (
        "pause",
        "80 3d ? ? ? ? 00 74 ? b8 22 00 00 00 0f 05",
    ),
    (
        "close",
        "80 3d ? ? ? ? 00 74 ? b8 03 00 00 00 0f 05",
    ),
    ("vfork", "5f b8 3a 00 00 00 0f 05"),
];

struct Masked {
    name: &'static str,
    pattern: Pattern,
}

fn masked() -> Vec<Masked> {
    MASKED
        .iter()
        .map(|(name, text)| Masked {
            name,
            pattern: Pattern::parse(text).expect("library signature"),
        })
        .collect()
}

fn syscall_name(nr: u32) -> Option<&'static str> {
    SYSCALLS.binary_search_by_key(&nr, |row| row.0).ok().map(|i| SYSCALLS[i].1)
}

/// `mov eax, imm32` then `syscall`. The immediate is the syscall number.
fn syscall_wrapper_at(buf: &[u8], i: usize) -> Option<&'static str> {
    let bytes = buf.get(i..i + 7)?;
    if bytes[0] != 0xb8 || bytes[5] != 0x0f || bytes[6] != 0x05 {
        return None;
    }
    let nr = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    syscall_name(nr)
}

fn masked_at(buf: &[u8], i: usize, table: &[Masked]) -> Option<&'static str> {
    table.iter().find(|sig| sig.pattern.hits_at(buf, i)).map(|sig| sig.name)
}

fn starts_with_endbr(buf: &[u8], i: usize) -> bool {
    buf.get(i..i + 4) == Some(&ENDBR64)
}

/// Function start for a body match. An `endbr64` just before the body belongs to it.
fn function_start(buf: &[u8], body: usize) -> usize {
    if body >= 4 && starts_with_endbr(buf, body - 4) {
        body - 4
    } else {
        body
    }
}

fn padding_before(buf: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = buf[start - 1];
    if matches!(prev, 0x00 | 0x90 | 0xcc | 0xc3 | 0xcb) {
        return true;
    }
    // Compilers put `ud2` after a naked function that does not fall through.
    if start >= 2 && buf[start - 2] == 0x0f && prev == 0x0b {
        return true;
    }
    // A multi-byte NOP often sits between functions.
    if start >= 4 && buf[start - 4] == 0x0f && buf[start - 3] == 0x1f {
        return true;
    }
    if start >= 3 && buf[start - 3] == 0x0f && buf[start - 2] == 0x1f {
        return true;
    }
    false
}

fn name_at(buf: &[u8], body: usize, table: &[Masked]) -> Option<&'static str> {
    syscall_wrapper_at(buf, body).or_else(|| masked_at(buf, body, table))
}

/// Library names whose signatures match a function start in `buf`.
/// Each item is the byte offset of that start and the recognized name.
pub fn scan(buf: &[u8]) -> Vec<(usize, &'static str)> {
    let table = masked();
    let mut hits = Vec::new();
    let mut i = 0usize;
    while i < buf.len() && hits.len() < MAX_HITS {
        let body = if starts_with_endbr(buf, i) { i + 4 } else { i };
        if let Some(name) = name_at(buf, body, &table) {
            let start = function_start(buf, body);
            if padding_before(buf, start) {
                hits.push((start, name));
                i = body + 1;
                continue;
            }
        }
        i += 1;
    }
    hits
}

/// True when `name` is an automatic `sub_<hex>` label from analysis.
pub fn is_auto_label(name: &str) -> bool {
    let Some(hex) = name.strip_prefix("sub_") else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn getpid_wrapper(endbr: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        if endbr {
            buf.extend_from_slice(&ENDBR64);
        }
        buf.extend_from_slice(&[0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3]);
        buf
    }

    #[test]
    fn syscall_wrapper_is_named_from_its_number() {
        let buf = getpid_wrapper(false);
        assert_eq!(scan(&buf), vec![(0, "getpid")]);
        let cet = getpid_wrapper(true);
        assert_eq!(scan(&cet), vec![(0, "getpid")]);
        let mut tid = Vec::from(ENDBR64);
        tid.extend_from_slice(&[0xb8, 0xba, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3]);
        assert_eq!(scan(&tid), vec![(0, "gettid")]);
    }

    #[test]
    fn masked_pause_accepts_any_displacement() {
        let mut buf = Vec::from(ENDBR64);
        buf.extend_from_slice(&[
            0x80, 0x3d, 0x11, 0x22, 0x33, 0x44, 0x00, 0x74, 0x13, 0xb8, 0x22, 0x00, 0x00, 0x00, 0x0f,
            0x05, 0xc3,
        ]);
        assert_eq!(scan(&buf), vec![(0, "pause")]);
        buf[6] = 0xaa;
        buf[12] = 0x7f;
        assert_eq!(scan(&buf), vec![(0, "pause")]);
    }

    #[test]
    fn a_wrapper_in_the_middle_of_other_bytes_is_not_a_function() {
        let mut buf = vec![0x51, 0x52, 0x53];
        buf.extend(getpid_wrapper(false));
        assert!(scan(&buf).is_empty(), "{:?}", scan(&buf));
        let mut padded = vec![0xc3, 0x90];
        padded.extend(getpid_wrapper(true));
        assert_eq!(scan(&padded), vec![(2, "getpid")]);
        let mut after_ud2 = getpid_wrapper(true);
        after_ud2.extend_from_slice(&[0x90, 0x0f, 0x0b]);
        after_ud2.extend_from_slice(&ENDBR64);
        after_ud2.extend_from_slice(&[0xb8, 0xba, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3]);
        assert_eq!(scan(&after_ud2), vec![(0, "getpid"), (15, "gettid")]);
    }

    #[test]
    fn two_byte_dec_ecx_is_not_a_library_signature() {
        assert!(scan(&[0xff, 0xc9, 0x75, 0xfc]).is_empty());
        assert!(is_auto_label("sub_401000"));
        assert!(!is_auto_label("getpid"));
        assert!(!is_auto_label("sub_"));
    }

    #[test]
    fn syscall_table_is_sorted_for_lookup() {
        assert!(SYSCALLS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(syscall_name(39), Some("getpid"));
        assert_eq!(syscall_name(186), Some("gettid"));
        assert_eq!(syscall_name(1), Some("write"));
    }
}
