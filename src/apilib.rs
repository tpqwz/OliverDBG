//! Argument names for calls into well-known C library functions.
//! The comment is the prototype, not a decoded argument value.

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
    fn the_table_is_sorted() {
        for pair in APIS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} then {}", pair[0].0, pair[1].0);
        }
    }
}
