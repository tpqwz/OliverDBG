/* LD_PRELOAD guard for tests. A thread reported by a clone event answers
   every ptrace request with ESRCH until the tracer has collected its first
   stop. The kernel does the same when that thread has not stopped yet. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>

static __thread pid_t unwaited;

long ptrace(enum __ptrace_request request, ...) {
    static long (*real)(enum __ptrace_request, ...);
    va_list args;
    va_start(args, request);
    pid_t pid = va_arg(args, pid_t);
    void *addr = va_arg(args, void *);
    void *data = va_arg(args, void *);
    va_end(args);
    if (!real)
        real = dlsym(RTLD_NEXT, "ptrace");
    if (unwaited && pid == unwaited) {
        errno = ESRCH;
        return -1;
    }
    long result = real(request, pid, addr, data);
    if (request == PTRACE_GETEVENTMSG && result == 0)
        unwaited = (pid_t)*(unsigned long *)data;
    return result;
}

pid_t waitpid(pid_t pid, int *status, int options) {
    static pid_t (*real)(pid_t, int *, int);
    if (!real)
        real = dlsym(RTLD_NEXT, "waitpid");
    pid_t result = real(pid, status, options);
    if (result > 0 && result == unwaited)
        unwaited = 0;
    return result;
}
