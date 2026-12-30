//! Prototypes for calls into well-known C library functions.
//! The table is names only. A stopped call fills in live argument values elsewhere.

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
    ("select", "select(nfds, readfds, writefds, exceptfds, timeout)"),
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

pub fn prototype(name: &str) -> Option<&'static str> {
    if name.contains('+') {
        return None;
    }
    let base = api_base(name);
    APIS.binary_search_by_key(&base, |row| row.0).ok().map(|i| APIS[i].1)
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

/// Argument names that are pointers to a C string in the known prototypes.
pub fn string_argument(name: &str) -> bool {
    matches!(
        name,
        "s" | "s1" | "s2" | "path" | "name" | "fmt" | "file" | "dest" | "src" | "mode"
    )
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
    fn the_table_is_sorted() {
        for pair in APIS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} then {}", pair[0].0, pair[1].0);
        }
    }
}
