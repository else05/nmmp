#ifndef NMMP_PROCESS_MEMORY_H
#define NMMP_PROCESS_MEMORY_H

#include <errno.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static inline long nmmpGetSelfPid(void) {
#if defined(__aarch64__)
    register long r0 __asm__("x0");
    register long pidNr __asm__("x8") = __NR_getpid;
    __asm__ volatile("svc #0" : "=r"(r0) : "r"(pidNr) : "memory", "cc");
    return r0;
#else
    return (long)getpid();
#endif
}

static inline ssize_t nmmpReadSelfMemoryPid(long pid, struct iovec *local, struct iovec *remote) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = pid;
    register long x1 __asm__("x1") = (long)local;
    register long x2 __asm__("x2") = 1;
    register long x3 __asm__("x3") = (long)remote;
    register long x4 __asm__("x4") = 1;
    register long x5 __asm__("x5") = 0;
    register long x8 __asm__("x8") = __NR_process_vm_readv;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
            : "memory", "cc");
    if (x0 < 0) {
        errno = (int)(-x0);
        return -1;
    }
    return (ssize_t)x0;
#else
    return (ssize_t)syscall(SYS_process_vm_readv, (pid_t)pid, local, 1, remote, 1, 0);
#endif
}

static inline ssize_t nmmpReadSelfMemory(struct iovec *local, struct iovec *remote) {
    return nmmpReadSelfMemoryPid(nmmpGetSelfPid(), local, remote);
}

#endif
