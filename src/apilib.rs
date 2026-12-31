//! Prototypes for calls into well-known C library functions.
//! The table is names only. A stopped call fills in live argument values elsewhere.
//! Linux constants those prototypes take are named here for the listing and for eval.

const APIS: &[(&str, &str)] = &[
    ("_exit", "_exit(status)"),
    ("abort", "abort()"),
    ("abs", "abs(n)"),
    ("accept", "accept(fd, addr, len)"),
    ("alarm", "alarm(seconds)"),
    ("atoi", "atoi(s)"),
    ("bind", "bind(fd, addr, len)"),
    ("bsearch", "bsearch(key, base, nmemb, size, compar)"),
    ("calloc", "calloc(nmemb, size)"),
    ("clock_gettime", "clock_gettime(clk, ts)"),
    ("close", "close(fd)"),
    ("connect", "connect(fd, addr, len)"),
    ("dlclose", "dlclose(handle)"),
    ("dlopen", "dlopen(file, flags)"),
    ("dlsym", "dlsym(handle, name)"),
    ("dup", "dup(fd)"),
    ("dup2", "dup2(old, new)"),
    ("execve", "execve(path, argv, envp)"),
    ("exit", "exit(status)"),
    ("fclose", "fclose(stream)"),
    ("fopen", "fopen(path, mode)"),
    ("fork", "fork()"),
    ("fprintf", "fprintf(stream, fmt, ...)"),
    ("fputs", "fputs(s, stream)"),
    ("fread", "fread(ptr, size, nmemb, stream)"),
    ("free", "free(ptr)"),
    ("fseek", "fseek(stream, off, whence)"),
    ("fstat", "fstat(fd, buf)"),
    ("ftell", "ftell(stream)"),
    ("fwrite", "fwrite(ptr, size, nmemb, stream)"),
    ("getenv", "getenv(name)"),
    ("getpid", "getpid()"),
    ("gettid", "gettid()"),
    ("kill", "kill(pid, sig)"),
    ("labs", "labs(n)"),
    ("listen", "listen(fd, backlog)"),
    ("lseek", "lseek(fd, off, whence)"),
    ("malloc", "malloc(size)"),
    ("memcmp", "memcmp(s1, s2, n)"),
    ("memcpy", "memcpy(dest, src, n)"),
    ("memmove", "memmove(dest, src, n)"),
    ("memset", "memset(s, c, n)"),
    ("mmap", "mmap(addr, len, prot, flags, fd, off)"),
    ("mprotect", "mprotect(addr, len, prot)"),
    ("munmap", "munmap(addr, len)"),
    ("nanosleep", "nanosleep(req, rem)"),
    ("open", "open(path, flags, ...)"),
    ("pipe", "pipe(pipefd)"),
    ("poll", "poll(fds, nfds, timeout)"),
    ("printf", "printf(fmt, ...)"),
    ("pthread_create", "pthread_create(thread, attr, start, arg)"),
    ("pthread_detach", "pthread_detach(thread)"),
    ("pthread_join", "pthread_join(thread, retval)"),
    ("pthread_mutex_lock", "pthread_mutex_lock(mutex)"),
    ("pthread_mutex_unlock", "pthread_mutex_unlock(mutex)"),
    ("puts", "puts(s)"),
    ("qsort", "qsort(base, nmemb, size, compar)"),
    ("raise", "raise(sig)"),
    ("rand", "rand()"),
    ("read", "read(fd, buf, count)"),
    ("realloc", "realloc(ptr, size)"),
    ("recv", "recv(fd, buf, len, flags)"),
    (
        "select",
        "select(nfds, readfds, writefds, exceptfds, timeout)",
    ),
    ("send", "send(fd, buf, len, flags)"),
    ("setenv", "setenv(name, value, overwrite)"),
    ("sigaction", "sigaction(sig, act, old)"),
    ("signal", "signal(sig, handler)"),
    ("sleep", "sleep(seconds)"),
    ("snprintf", "snprintf(s, n, fmt, ...)"),
    ("socket", "socket(domain, type, protocol)"),
    ("sprintf", "sprintf(s, fmt, ...)"),
    ("srand", "srand(seed)"),
    ("stat", "stat(path, buf)"),
    ("strcmp", "strcmp(s1, s2)"),
    ("strcpy", "strcpy(dest, src)"),
    ("strlen", "strlen(s)"),
    ("strncmp", "strncmp(s1, s2, n)"),
    ("strncpy", "strncpy(dest, src, n)"),
    ("strtol", "strtol(s, end, base)"),
    ("strtoul", "strtoul(s, end, base)"),
    ("syscall", "syscall(num, ...)"),
    ("time", "time(tloc)"),
    ("usleep", "usleep(usec)"),
    ("waitpid", "waitpid(pid, status, options)"),
    ("write", "write(fd, buf, count)"),
];

/// Kind of Linux constant a known prototype argument takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstKind {
    Clock,
    Dlopen,
    Prot,
    Map,
    Open,
    Signal,
}

const CLOCKS: &[(&str, u64)] = &[
    ("CLOCK_REALTIME", 0),
    ("CLOCK_MONOTONIC", 1),
    ("CLOCK_PROCESS_CPUTIME_ID", 2),
    ("CLOCK_THREAD_CPUTIME_ID", 3),
    ("CLOCK_MONOTONIC_RAW", 4),
    ("CLOCK_REALTIME_COARSE", 5),
    ("CLOCK_MONOTONIC_COARSE", 6),
    ("CLOCK_BOOTTIME", 7),
    ("CLOCK_REALTIME_ALARM", 8),
    ("CLOCK_BOOTTIME_ALARM", 9),
    ("CLOCK_SGI_CYCLE", 10),
    ("CLOCK_TAI", 11),
];

const DLOPEN: &[(&str, u64)] = &[
    ("RTLD_LAZY", 0x00001),
    ("RTLD_NOW", 0x00002),
    ("RTLD_BINDING_MASK", 0x00003),
    ("RTLD_NOLOAD", 0x00004),
    ("RTLD_DEEPBIND", 0x00008),
    ("RTLD_GLOBAL", 0x00100),
    ("RTLD_LOCAL", 0),
    ("RTLD_NODELETE", 0x01000),
];

const PROT: &[(&str, u64)] = &[
    ("PROT_NONE", 0),
    ("PROT_READ", 0x1),
    ("PROT_WRITE", 0x2),
    ("PROT_EXEC", 0x4),
    ("PROT_GROWSDOWN", 0x0100_0000),
    ("PROT_GROWSUP", 0x0200_0000),
];

const MAP: &[(&str, u64)] = &[
    ("MAP_SHARED", 0x01),
    ("MAP_PRIVATE", 0x02),
    ("MAP_SHARED_VALIDATE", 0x03),
    ("MAP_TYPE", 0x0f),
    ("MAP_FIXED", 0x10),
    ("MAP_ANONYMOUS", 0x20),
    ("MAP_ANON", 0x20),
    ("MAP_GROWSDOWN", 0x00100),
    ("MAP_DENYWRITE", 0x00800),
    ("MAP_EXECUTABLE", 0x01000),
    ("MAP_LOCKED", 0x02000),
    ("MAP_NORESERVE", 0x04000),
    ("MAP_POPULATE", 0x08000),
    ("MAP_NONBLOCK", 0x10000),
    ("MAP_STACK", 0x20000),
    ("MAP_HUGETLB", 0x40000),
    ("MAP_SYNC", 0x80000),
    ("MAP_FIXED_NOREPLACE", 0x10_0000),
];

const OPEN: &[(&str, u64)] = &[
    ("O_RDONLY", 0),
    ("O_WRONLY", 0x1),
    ("O_RDWR", 0x2),
    ("O_ACCMODE", 0x3),
    ("O_CREAT", 0x40),
    ("O_EXCL", 0x80),
    ("O_NOCTTY", 0x100),
    ("O_TRUNC", 0x200),
    ("O_APPEND", 0x400),
    ("O_NONBLOCK", 0x800),
    ("O_NDELAY", 0x800),
    ("O_DSYNC", 0x1000),
    ("O_ASYNC", 0x2000),
    ("O_DIRECT", 0x4000),
    ("O_LARGEFILE", 0x8000),
    ("O_DIRECTORY", 0x1_0000),
    ("O_NOFOLLOW", 0x2_0000),
    ("O_NOATIME", 0x4_0000),
    ("O_CLOEXEC", 0x8_0000),
    ("O_SYNC", 0x10_1000),
    ("O_PATH", 0x20_0000),
    ("O_TMPFILE", 0x41_0000),
];

const SIGNALS: &[(&str, u64)] = &[
    ("SIGHUP", 1),
    ("SIGINT", 2),
    ("SIGQUIT", 3),
    ("SIGILL", 4),
    ("SIGTRAP", 5),
    ("SIGABRT", 6),
    ("SIGIOT", 6),
    ("SIGBUS", 7),
    ("SIGFPE", 8),
    ("SIGKILL", 9),
    ("SIGUSR1", 10),
    ("SIGSEGV", 11),
    ("SIGUSR2", 12),
    ("SIGPIPE", 13),
    ("SIGALRM", 14),
    ("SIGTERM", 15),
    ("SIGSTKFLT", 16),
    ("SIGCHLD", 17),
    ("SIGCONT", 18),
    ("SIGSTOP", 19),
    ("SIGTSTP", 20),
    ("SIGTTIN", 21),
    ("SIGTTOU", 22),
    ("SIGURG", 23),
    ("SIGXCPU", 24),
    ("SIGXFSZ", 25),
    ("SIGVTALRM", 26),
    ("SIGPROF", 27),
    ("SIGWINCH", 28),
    ("SIGIO", 29),
    ("SIGPOLL", 29),
    ("SIGPWR", 30),
    ("SIGSYS", 31),
];

/// Call name used for a prototype lookup. A name with `+offset` has none.
pub fn key(name: &str) -> Option<&str> {
    if name.contains('+') {
        return None;
    }
    let base = api_base(name);
    if base.is_empty() {
        None
    } else {
        Some(base)
    }
}

pub fn prototype(name: &str) -> Option<&'static str> {
    let base = key(name)?;
    APIS.binary_search_by_key(&base, |row| row.0)
        .ok()
        .map(|i| APIS[i].1)
}

/// Named arguments of a prototype string, and whether the list ends in `...`.
pub fn named_args(proto: &str) -> Option<(Vec<String>, bool)> {
    let open = proto.find('(')?;
    let close = proto.rfind(')')?;
    if close < open {
        return None;
    }
    let inside = proto[open + 1..close].trim();
    if inside.is_empty() {
        return Some((Vec::new(), false));
    }
    let mut names = Vec::new();
    let mut variadic = false;
    for part in inside.split(',') {
        let part = part.trim();
        if part == "..." {
            variadic = true;
        } else if !part.is_empty() {
            names.push(part.to_string());
        }
    }
    Some((names, variadic))
}

/// Named arguments of a known prototype, and whether the list ends in `...`.
pub fn arguments(name: &str) -> Option<(Vec<&'static str>, bool)> {
    let proto = prototype(name)?;
    let open = proto.find('(')?;
    let close = proto.rfind(')')?;
    let inside = proto[open + 1..close].trim();
    if inside.is_empty() {
        return Some((Vec::new(), false));
    }
    let mut names = Vec::new();
    let mut variadic = false;
    for part in inside.split(',') {
        let part = part.trim();
        if part == "..." {
            variadic = true;
        } else if !part.is_empty() {
            names.push(part);
        }
    }
    Some((names, variadic))
}

/// `usleep(usec=0x4e20)`. `values` is one integer per named argument, in order.
pub fn decoded(name: &str, values: &[u64]) -> Option<String> {
    let proto = prototype(name)?;
    let (args, variadic) = arguments(name)?;
    if args.is_empty() && !variadic {
        return Some(proto.to_string());
    }
    if values.len() < args.len() {
        return None;
    }
    let base = proto.split('(').next()?;
    let mut parts = Vec::new();
    for (arg, value) in args.iter().zip(values.iter()) {
        parts.push(format!("{arg}={value:#x}"));
    }
    if variadic {
        parts.push("...".into());
    }
    Some(format!("{base}({})", parts.join(", ")))
}

/// `name(arg=part, ...)` from already formatted argument texts.
pub fn decoded_parts(name: &str, parts: &[String], variadic: bool) -> Option<String> {
    format_call(prototype(name)?, parts, variadic)
}

/// `name(arg=part, ...)` for a prototype string that is not in the built-in table.
pub fn format_call(proto: &str, parts: &[String], variadic: bool) -> Option<String> {
    let base = proto.split('(').next()?.trim();
    if base.is_empty() {
        return None;
    }
    let mut shown = parts.to_vec();
    if variadic {
        shown.push("...".into());
    }
    if shown.is_empty() {
        return Some(format!("{base}()"));
    }
    Some(format!("{base}({})", shown.join(", ")))
}

fn ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// `show_text(s)` recorded by the user. The stored form matches a known prototype.
pub fn parse_user(text: &str) -> std::result::Result<(String, String), &'static str> {
    let text = text.trim();
    let open = text
        .find('(')
        .ok_or("prototype name(arg, ...)")?;
    let close = text.rfind(')').ok_or("prototype name(arg, ...)")?;
    if close + 1 != text.len() || close < open {
        return Err("prototype name(arg, ...)");
    }
    let name = text[..open].trim();
    if name.contains('+') || !ident(name) {
        return Err("prototype name is not a function name");
    }
    let (args, variadic) = named_args(text).ok_or("prototype name(arg, ...)")?;
    if args.len() > 16 {
        return Err("prototype has too many arguments");
    }
    for arg in &args {
        if !ident(arg) {
            return Err("prototype argument is not a name");
        }
    }
    let mut shown = args;
    if variadic {
        shown.push("...".into());
    }
    let proto = if shown.is_empty() {
        format!("{name}()")
    } else {
        format!("{name}({})", shown.join(", "))
    };
    Ok((name.to_string(), proto))
}

/// Argument names that are pointers to a C string in the known prototypes.
pub fn string_argument(name: &str) -> bool {
    matches!(
        name,
        "s" | "s1" | "s2" | "path" | "name" | "fmt" | "file" | "dest" | "src" | "mode"
    )
}

/// Which SysV integer argument of a known printf-family call is the format.
pub fn printf_format_slot(name: &str) -> Option<usize> {
    match api_base(name) {
        "printf" => Some(0),
        "sprintf" | "fprintf" => Some(1),
        "snprintf" => Some(2),
        _ => None,
    }
}

/// One printf conversion that consumes a later argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Convert {
    Signed,
    Unsigned,
    Octal,
    Hex,
    Char,
    Str,
    Ptr,
    Float,
    Store,
}

/// Integer conversions in `fmt`, in order. A float conversion is left out:
/// SysV AMD64 passes those in XMM registers, not in the integer argument list.
/// `*` width or precision consumes a signed integer before that conversion.
pub fn integer_conversions(fmt: &str) -> Vec<Convert> {
    format_conversions(fmt)
        .into_iter()
        .filter(|conv| *conv != Convert::Float)
        .collect()
}

fn format_conversions(fmt: &str) -> Vec<Convert> {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'%' {
            i += 1;
            continue;
        }
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'*' {
            out.push(Convert::Signed);
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                out.push(Convert::Signed);
                i += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        while i < bytes.len() && matches!(bytes[i], b'h' | b'l' | b'j' | b'z' | b't' | b'L') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        match spec {
            b'd' | b'i' => out.push(Convert::Signed),
            b'u' => out.push(Convert::Unsigned),
            b'o' => out.push(Convert::Octal),
            b'x' | b'X' => out.push(Convert::Hex),
            b'c' => out.push(Convert::Char),
            b's' => out.push(Convert::Str),
            b'p' => out.push(Convert::Ptr),
            b'n' => out.push(Convert::Store),
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => out.push(Convert::Float),
            _ => {}
        }
    }
    out
}

/// Constant type of one named argument of a known prototype.
pub fn arg_kind(api: &str, arg: &str) -> Option<ConstKind> {
    let base = api_base(api);
    match (base, arg) {
        ("clock_gettime", "clk") => Some(ConstKind::Clock),
        ("dlopen", "flags") => Some(ConstKind::Dlopen),
        ("mmap" | "mprotect", "prot") => Some(ConstKind::Prot),
        ("mmap", "flags") => Some(ConstKind::Map),
        ("open", "flags") => Some(ConstKind::Open),
        ("kill" | "raise" | "signal" | "sigaction", "sig") => Some(ConstKind::Signal),
        _ => None,
    }
}

/// Linux constant by name. Used by eval, breakpoint conditions, and watches.
pub fn constant_value(name: &str) -> Option<u64> {
    lookup_name(CLOCKS, name)
        .or_else(|| lookup_name(DLOPEN, name))
        .or_else(|| lookup_name(PROT, name))
        .or_else(|| lookup_name(MAP, name))
        .or_else(|| lookup_name(OPEN, name))
        .or_else(|| lookup_name(SIGNALS, name))
}

/// Name of a matching constant, or a flag word written as a sum of names.
pub fn named_const(kind: ConstKind, value: u64) -> Option<String> {
    match kind {
        ConstKind::Clock => exact_name(CLOCKS, value).map(str::to_string),
        ConstKind::Signal => exact_name(SIGNALS, value).map(str::to_string),
        ConstKind::Dlopen => decode_dlopen(value),
        ConstKind::Prot => decode_prot(value),
        ConstKind::Map => decode_map(value),
        ConstKind::Open => decode_open(value),
    }
}

fn lookup_name(table: &[(&str, u64)], name: &str) -> Option<u64> {
    table
        .iter()
        .find(|(have, _)| have.eq_ignore_ascii_case(name))
        .map(|(_, value)| *value)
}

fn exact_name(table: &'static [(&'static str, u64)], value: u64) -> Option<&'static str> {
    table
        .iter()
        .find(|(_, have)| *have == value)
        .map(|(name, _)| *name)
}

fn decode_dlopen(value: u64) -> Option<String> {
    if value == 0 {
        return Some("RTLD_LOCAL".into());
    }
    if let Some(name) = exact_name(DLOPEN, value) {
        if name != "RTLD_BINDING_MASK" {
            return Some(name.to_string());
        }
    }
    let mut parts = Vec::new();
    let mut rest = value;
    match rest & 0x3 {
        1 => {
            parts.push("RTLD_LAZY");
            rest &= !0x3;
        }
        2 => {
            parts.push("RTLD_NOW");
            rest &= !0x3;
        }
        _ => {}
    }
    take_bits(
        &mut rest,
        &mut parts,
        &[
            ("RTLD_NOLOAD", 0x00004),
            ("RTLD_DEEPBIND", 0x00008),
            ("RTLD_GLOBAL", 0x00100),
            ("RTLD_NODELETE", 0x01000),
        ],
    );
    finish_flags(parts, rest)
}

fn decode_prot(value: u64) -> Option<String> {
    if value == 0 {
        return Some("PROT_NONE".into());
    }
    if let Some(name) = exact_name(PROT, value) {
        return Some(name.to_string());
    }
    let mut parts = Vec::new();
    let mut rest = value;
    take_bits(
        &mut rest,
        &mut parts,
        &[
            ("PROT_READ", 0x1),
            ("PROT_WRITE", 0x2),
            ("PROT_EXEC", 0x4),
            ("PROT_GROWSDOWN", 0x0100_0000),
            ("PROT_GROWSUP", 0x0200_0000),
        ],
    );
    finish_flags(parts, rest)
}

fn decode_map(value: u64) -> Option<String> {
    if let Some(name) = exact_name(MAP, value) {
        if name != "MAP_TYPE" && name != "MAP_ANON" {
            return Some(name.to_string());
        }
    }
    let mut parts = Vec::new();
    let mut rest = value;
    match rest & 0x0f {
        0x01 => {
            parts.push("MAP_SHARED");
            rest &= !0x0f;
        }
        0x02 => {
            parts.push("MAP_PRIVATE");
            rest &= !0x0f;
        }
        0x03 => {
            parts.push("MAP_SHARED_VALIDATE");
            rest &= !0x0f;
        }
        _ => {}
    }
    take_bits(
        &mut rest,
        &mut parts,
        &[
            ("MAP_FIXED", 0x10),
            ("MAP_ANONYMOUS", 0x20),
            ("MAP_GROWSDOWN", 0x00100),
            ("MAP_DENYWRITE", 0x00800),
            ("MAP_EXECUTABLE", 0x01000),
            ("MAP_LOCKED", 0x02000),
            ("MAP_NORESERVE", 0x04000),
            ("MAP_POPULATE", 0x08000),
            ("MAP_NONBLOCK", 0x10000),
            ("MAP_STACK", 0x20000),
            ("MAP_HUGETLB", 0x40000),
            ("MAP_SYNC", 0x80000),
            ("MAP_FIXED_NOREPLACE", 0x10_0000),
        ],
    );
    finish_flags(parts, rest)
}

fn decode_open(value: u64) -> Option<String> {
    if value == 0 {
        return Some("O_RDONLY".into());
    }
    if let Some(name) = exact_name(OPEN, value) {
        if name != "O_ACCMODE" && name != "O_NDELAY" {
            return Some(name.to_string());
        }
    }
    let mut parts = Vec::new();
    let mut rest = value;
    if rest & 0x41_0000 == 0x41_0000 {
        parts.push("O_TMPFILE");
        rest &= !0x41_0000;
    } else if rest & 0x10_1000 == 0x10_1000 {
        parts.push("O_SYNC");
        rest &= !0x10_1000;
    }
    match rest & 0x3 {
        1 => {
            parts.push("O_WRONLY");
            rest &= !0x3;
        }
        2 => {
            parts.push("O_RDWR");
            rest &= !0x3;
        }
        _ => {}
    }
    take_bits(
        &mut rest,
        &mut parts,
        &[
            ("O_CREAT", 0x40),
            ("O_EXCL", 0x80),
            ("O_NOCTTY", 0x100),
            ("O_TRUNC", 0x200),
            ("O_APPEND", 0x400),
            ("O_NONBLOCK", 0x800),
            ("O_DSYNC", 0x1000),
            ("O_ASYNC", 0x2000),
            ("O_DIRECT", 0x4000),
            ("O_LARGEFILE", 0x8000),
            ("O_DIRECTORY", 0x1_0000),
            ("O_NOFOLLOW", 0x2_0000),
            ("O_NOATIME", 0x4_0000),
            ("O_CLOEXEC", 0x8_0000),
            ("O_PATH", 0x20_0000),
        ],
    );
    finish_flags(parts, rest)
}

fn take_bits(rest: &mut u64, parts: &mut Vec<&'static str>, flags: &[(&'static str, u64)]) {
    for (name, bit) in flags {
        if *bit != 0 && *rest & *bit == *bit {
            parts.push(*name);
            *rest &= !*bit;
        }
    }
}

fn finish_flags(parts: Vec<&str>, rest: u64) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut text = parts.join("|");
    if rest != 0 {
        text.push_str(&format!("|{rest:#x}"));
    }
    Some(text)
}

fn api_base(name: &str) -> &str {
    let name = name.rsplit('/').next().unwrap_or(name);
    let name = name.strip_suffix("@plt").unwrap_or(name);
    name.split('@').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plt_and_versioned_names_use_the_same_prototype() {
        assert_eq!(prototype("usleep@plt"), Some("usleep(usec)"));
        assert_eq!(
            prototype("pthread_create@GLIBC_2.34"),
            Some("pthread_create(thread, attr, start, arg)")
        );
        assert_eq!(prototype("usleep+0x4"), None);
        assert!(prototype("not_a_libc_function").is_none());
        assert_eq!(key("show_text@plt"), Some("show_text"));
        assert_eq!(key("show_text+0x4"), None);
    }

    #[test]
    fn a_user_prototype_keeps_the_known_form() {
        assert_eq!(
            parse_user("show_text(s)").unwrap(),
            ("show_text".into(), "show_text(s)".into())
        );
        assert_eq!(
            parse_user(" log_like( fmt, n ) ").unwrap(),
            ("log_like".into(), "log_like(fmt, n)".into())
        );
        assert_eq!(
            parse_user("bare()").unwrap(),
            ("bare".into(), "bare()".into())
        );
        assert_eq!(
            named_args("show_text(s)").unwrap(),
            (vec!["s".into()], false)
        );
        assert_eq!(
            format_call("show_text(s)", &["s=0x1000".into()], false).as_deref(),
            Some("show_text(s=0x1000)")
        );
        assert!(parse_user("show_text").is_err());
        assert!(parse_user("show_text+0x4(s)").is_err());
        assert!(parse_user("show_text(1s)").is_err());
    }

    #[test]
    fn decoded_call_names_each_live_value() {
        assert_eq!(
            decoded("usleep@plt", &[0x4e20]).as_deref(),
            Some("usleep(usec=0x4e20)")
        );
        assert_eq!(
            decoded("write", &[1, 0x1000, 4]).as_deref(),
            Some("write(fd=0x1, buf=0x1000, count=0x4)")
        );
        assert_eq!(decoded("fork", &[]).as_deref(), Some("fork()"));
        assert_eq!(
            decoded("printf", &[0x2000]).as_deref(),
            Some("printf(fmt=0x2000, ...)")
        );
        assert!(decoded("usleep", &[]).is_none());
        assert!(decoded("not_a_libc_function", &[1]).is_none());
    }

    #[test]
    fn string_arguments_are_the_pointer_names() {
        assert!(string_argument("fmt"));
        assert!(string_argument("path"));
        assert!(!string_argument("usec"));
        assert!(!string_argument("fd"));
    }

    #[test]
    fn printf_family_names_the_format_slot() {
        assert_eq!(printf_format_slot("printf@plt"), Some(0));
        assert_eq!(printf_format_slot("sprintf"), Some(1));
        assert_eq!(printf_format_slot("fprintf"), Some(1));
        assert_eq!(printf_format_slot("snprintf"), Some(2));
        assert_eq!(printf_format_slot("puts"), None);
    }

    #[test]
    fn format_conversions_skip_floats_and_keep_integer_args() {
        assert_eq!(integer_conversions("count %d"), vec![Convert::Signed]);
        assert_eq!(
            integer_conversions("%s %d"),
            vec![Convert::Str, Convert::Signed]
        );
        assert_eq!(integer_conversions("%f %d"), vec![Convert::Signed]);
        assert_eq!(
            integer_conversions("%*d %% %s"),
            vec![Convert::Signed, Convert::Signed, Convert::Str]
        );
    }

    #[test]
    fn the_table_is_sorted() {
        for pair in APIS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} then {}", pair[0].0, pair[1].0);
        }
    }

    #[test]
    fn linux_constants_have_the_header_values() {
        assert_eq!(constant_value("CLOCK_MONOTONIC"), Some(1));
        assert_eq!(constant_value("RTLD_NOW"), Some(2));
        assert_eq!(constant_value("SIGTERM"), Some(15));
        assert_eq!(constant_value("PROT_READ"), Some(1));
        assert_eq!(constant_value("MAP_PRIVATE"), Some(2));
        assert_eq!(constant_value("O_RDWR"), Some(2));
        assert_eq!(constant_value("WM_PAINT"), None);
        assert_eq!(arg_kind("clock_gettime@plt", "clk"), Some(ConstKind::Clock));
        assert_eq!(arg_kind("dlopen", "flags"), Some(ConstKind::Dlopen));
        assert_eq!(arg_kind("usleep", "usec"), None);
    }

    #[test]
    fn flag_words_decode_as_a_sum_of_names() {
        assert_eq!(
            named_const(ConstKind::Clock, 1).as_deref(),
            Some("CLOCK_MONOTONIC")
        );
        assert_eq!(
            named_const(ConstKind::Dlopen, 2).as_deref(),
            Some("RTLD_NOW")
        );
        assert_eq!(
            named_const(ConstKind::Dlopen, 0x102).as_deref(),
            Some("RTLD_NOW|RTLD_GLOBAL")
        );
        assert_eq!(
            named_const(ConstKind::Prot, 3).as_deref(),
            Some("PROT_READ|PROT_WRITE")
        );
        assert_eq!(
            named_const(ConstKind::Map, 0x22).as_deref(),
            Some("MAP_PRIVATE|MAP_ANONYMOUS")
        );
        assert_eq!(
            named_const(ConstKind::Open, 0x42).as_deref(),
            Some("O_RDWR|O_CREAT")
        );
        assert_eq!(
            named_const(ConstKind::Signal, 15).as_deref(),
            Some("SIGTERM")
        );
        assert_eq!(named_const(ConstKind::Clock, 99), None);
    }
}
