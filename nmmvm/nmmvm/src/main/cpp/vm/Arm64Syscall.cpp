#include "Arm64Syscall.h"

#include <asm/unistd.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace {

#if defined(__aarch64__)

static long rawSyscall0(long number) {
    register long x0 __asm__("x0");
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "=r"(x0)
            : "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall1(long number, long argument0) {
    register long x0 __asm__("x0") = argument0;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall2(long number, long argument0, long argument1) {
    register long x0 __asm__("x0") = argument0;
    register long x1 __asm__("x1") = argument1;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall3(long number, long argument0, long argument1, long argument2) {
    register long x0 __asm__("x0") = argument0;
    register long x1 __asm__("x1") = argument1;
    register long x2 __asm__("x2") = argument2;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x2), "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall4(long number,
                        long argument0,
                        long argument1,
                        long argument2,
                        long argument3) {
    register long x0 __asm__("x0") = argument0;
    register long x1 __asm__("x1") = argument1;
    register long x2 __asm__("x2") = argument2;
    register long x3 __asm__("x3") = argument3;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall5(long number,
                        long argument0,
                        long argument1,
                        long argument2,
                        long argument3,
                        long argument4) {
    register long x0 __asm__("x0") = argument0;
    register long x1 __asm__("x1") = argument1;
    register long x2 __asm__("x2") = argument2;
    register long x3 __asm__("x3") = argument3;
    register long x4 __asm__("x4") = argument4;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
            : "memory", "cc");
    return x0;
}

static long rawSyscall6(long number,
                        long argument0,
                        long argument1,
                        long argument2,
                        long argument3,
                        long argument4,
                        long argument5) {
    register long x0 __asm__("x0") = argument0;
    register long x1 __asm__("x1") = argument1;
    register long x2 __asm__("x2") = argument2;
    register long x3 __asm__("x3") = argument3;
    register long x4 __asm__("x4") = argument4;
    register long x5 __asm__("x5") = argument5;
    register long x8 __asm__("x8") = number;
    __asm__ volatile(
            "svc #0"
            : "+r"(x0)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
            : "memory", "cc");
    return x0;
}

#endif

static int inspectMapsLine(const char *line,
                           size_t length,
                           const char *prefix,
                           size_t prefixSize,
                           const char *suffix,
                           size_t suffixSize,
                           const char *packageName,
                           size_t packageSize,
                           char *path,
                           size_t pathSize,
                           bool *found) {
    if (length < prefixSize + packageSize + 2u + suffixSize) return 0;
    const char *const lineEnd = line + length;
    const char *scan = line;
    const char *candidate = nullptr;
    while (static_cast<size_t>(lineEnd - scan) >= prefixSize) {
        const char *hit = static_cast<const char *>(std::memchr(scan, prefix[0], static_cast<size_t>(lineEnd - scan)));
        if (!hit || static_cast<size_t>(lineEnd - hit) < prefixSize) break;
        if (std::memcmp(hit, prefix, prefixSize) == 0) {
            candidate = hit;
            break;
        }
        scan = hit + 1;
    }
    if (candidate == nullptr) return 0;
    if (candidate != line && candidate[-1] != ' ' && candidate[-1] != '\t') return 0;

    const char *directory = candidate + prefixSize;
    if (static_cast<size_t>(lineEnd - directory) <= packageSize
            || std::memcmp(directory, packageName, packageSize) != 0
            || directory[packageSize] != '-') {
        return 0;
    }
    const char *afterDash = directory + packageSize + 1;
    const char *pathSuffix = static_cast<const char *>(
            std::memchr(afterDash, '/', static_cast<size_t>(lineEnd - afterDash)));
    if (pathSuffix == nullptr || pathSuffix == afterDash
            || static_cast<size_t>(lineEnd - pathSuffix) != suffixSize
            || std::memcmp(pathSuffix, suffix, suffixSize) != 0) {
        return 0;
    }

    const size_t candidateSize = static_cast<size_t>(lineEnd - candidate);
    if (candidateSize + 1 > pathSize) return -1;
    if (!*found) {
        std::memcpy(path, candidate, candidateSize);
        path[candidateSize] = '\0';
        *found = true;
        return 1;
    }
    return (std::strlen(path) == candidateSize && std::memcmp(path, candidate, candidateSize) == 0) ? 1 : -1;
}

}  // namespace

long nmmpRawOpenAt(int dirFd, const char *path, int flags, unsigned int mode) {
#if defined(__aarch64__)
    return rawSyscall4(__NR_openat,
                       dirFd,
                       reinterpret_cast<long>(path),
                       flags,
                       mode);
#else
    (void) dirFd;
    (void) path;
    (void) flags;
    (void) mode;
    return -ENOSYS;
#endif
}

long nmmpRawRead(int fd, void *buffer, size_t size) {
#if defined(__aarch64__)
    return rawSyscall3(__NR_read, fd, reinterpret_cast<long>(buffer), size);
#else
    (void) fd;
    (void) buffer;
    (void) size;
    return -ENOSYS;
#endif
}

long nmmpRawWrite(int fd, const void *buffer, size_t size) {
#if defined(__aarch64__)
    return rawSyscall3(__NR_write, fd, reinterpret_cast<long>(buffer), size);
#else
    (void) fd;
    (void) buffer;
    (void) size;
    return -ENOSYS;
#endif
}

long nmmpRawPread64(int fd, void *buffer, size_t size, uint64_t offset) {
#if defined(__aarch64__)
    return rawSyscall4(__NR_pread64,
                       fd,
                       reinterpret_cast<long>(buffer),
                       size,
                       static_cast<long>(offset));
#else
    (void) fd;
    (void) buffer;
    (void) size;
    (void) offset;
    return -ENOSYS;
#endif
}

long nmmpRawFstat(int fd, struct stat *status) {
#if defined(__aarch64__)
    return rawSyscall2(__NR_fstat, fd, reinterpret_cast<long>(status));
#else
    (void) fd;
    (void) status;
    return -ENOSYS;
#endif
}

long nmmpRawMkdirAt(int dirFd, const char *path, unsigned int mode) {
#if defined(__aarch64__)
    return rawSyscall3(__NR_mkdirat, dirFd, reinterpret_cast<long>(path), mode);
#else
    (void) dirFd;
    (void) path;
    (void) mode;
    return -ENOSYS;
#endif
}

long nmmpRawFsync(int fd) {
#if defined(__aarch64__)
    return rawSyscall1(__NR_fsync, fd);
#else
    (void) fd;
    return -ENOSYS;
#endif
}

long nmmpRawGetdents64(int fd, void *dirp, size_t count) {
#if defined(__aarch64__)
    return rawSyscall3(__NR_getdents64, fd, reinterpret_cast<long>(dirp), count);
#else
    (void) fd;
    (void) dirp;
    (void) count;
    return -ENOSYS;
#endif
}

long nmmpRawGetpid(void) {
#if defined(__aarch64__)
    return rawSyscall0(__NR_getpid);
#else
    return -ENOSYS;
#endif
}

long nmmpRawGettid(void) {
#if defined(__aarch64__)
    return rawSyscall0(__NR_gettid);
#else
    return -ENOSYS;
#endif
}

long nmmpRawGetuid(void) {
#if defined(__aarch64__)
    return rawSyscall0(__NR_getuid);
#else
    return -ENOSYS;
#endif
}

long nmmpRawInotifyInit1(int flags) {
#if defined(__aarch64__)
    return rawSyscall1(__NR_inotify_init1, flags);
#else
    (void) flags;
    return -ENOSYS;
#endif
}

long nmmpRawInotifyAddWatch(int fd, const char *path, uint32_t mask) {
#if defined(__aarch64__)
    return rawSyscall3(__NR_inotify_add_watch, fd, reinterpret_cast<long>(path), mask);
#else
    (void) fd;
    (void) path;
    (void) mask;
    return -ENOSYS;
#endif
}

long nmmpRawInotifyRmWatch(int fd, int wd) {
#if defined(__aarch64__)
    return rawSyscall2(__NR_inotify_rm_watch, fd, wd);
#else
    (void) fd;
    (void) wd;
    return -ENOSYS;
#endif
}

long nmmpRawPipe2(int fds[2], int flags) {
#if defined(__aarch64__)
    return rawSyscall2(__NR_pipe2, reinterpret_cast<long>(fds), flags);
#else
    (void) fds;
    (void) flags;
    return -ENOSYS;
#endif
}

long nmmpRawPpoll(struct pollfd *fds, unsigned long nfds,
                  const struct timespec *timeout, const void *sigmask, size_t sigsetsize) {
#if defined(__aarch64__)
    return rawSyscall5(__NR_ppoll,
                       reinterpret_cast<long>(fds),
                       static_cast<long>(nfds),
                       reinterpret_cast<long>(timeout),
                       reinterpret_cast<long>(sigmask),
                       static_cast<long>(sigsetsize));
#else
    (void) fds;
    (void) nfds;
    (void) timeout;
    (void) sigmask;
    (void) sigsetsize;
    return -ENOSYS;
#endif
}

long nmmpRawMmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset) {
#if defined(__aarch64__)
    return rawSyscall6(__NR_mmap,
                       reinterpret_cast<long>(addr),
                       static_cast<long>(length),
                       prot,
                       flags,
                       fd,
                       static_cast<long>(offset));
#else
    (void) addr;
    (void) length;
    (void) prot;
    (void) flags;
    (void) fd;
    (void) offset;
    return -ENOSYS;
#endif
}

long nmmpRawMunmap(void *addr, size_t length) {
#if defined(__aarch64__)
    return rawSyscall2(__NR_munmap,
                       reinterpret_cast<long>(addr),
                       static_cast<long>(length));
#else
    (void) addr;
    (void) length;
    return -ENOSYS;
#endif
}

long nmmpRawClose(int fd) {
#if defined(__aarch64__)
    return rawSyscall1(__NR_close, fd);
#else
    (void) fd;
    return -ENOSYS;
#endif
}

bool nmmpFindMappedBaseApk(const char *packageName, char *path, size_t pathSize) {
    if (packageName == nullptr || packageName[0] == '\0' || path == nullptr || pathSize == 0) {
        return false;
    }

    // Encoded procfs maps path (XOR 0x5a).
    static const volatile uint8_t kMapsPath[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x37,0x3b,0x2a,0x29
    };
    char mapsPath[sizeof(kMapsPath) + 1];
    for (size_t i = 0; i < sizeof(kMapsPath); ++i) {
        mapsPath[i] = static_cast<char>(kMapsPath[i] ^ 0x5a);
    }
    mapsPath[sizeof(kMapsPath)] = '\0';
    const long descriptor = nmmpRawOpenAt(
            AT_FDCWD, mapsPath, O_RDONLY | O_CLOEXEC, 0);
    std::memset(mapsPath, 0, sizeof(mapsPath));
    if (descriptor < 0) return false;

    static const volatile uint8_t kDataAppPrefix[] = {
            0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x3b,0x2a,0x2a,0x75
    };
    static const volatile uint8_t kBaseApkSuffix[] = {
            0x75,0x38,0x3b,0x29,0x3f,0x74,0x3b,0x2a,0x31
    };
    char prefix[sizeof(kDataAppPrefix) + 1];
    char suffix[sizeof(kBaseApkSuffix) + 1];
    for (size_t i = 0; i < sizeof(kDataAppPrefix); ++i) prefix[i] = static_cast<char>(kDataAppPrefix[i] ^ 0x5a);
    prefix[sizeof(kDataAppPrefix)] = '\0';
    for (size_t i = 0; i < sizeof(kBaseApkSuffix); ++i) suffix[i] = static_cast<char>(kBaseApkSuffix[i] ^ 0x5a);
    suffix[sizeof(kBaseApkSuffix)] = '\0';
    const size_t packageSize = std::strlen(packageName);

    char readBuffer[16384];
    char line[8192];
    size_t lineSize = 0;
    bool discardLine = false;
    bool found = false;
    bool valid = true;

    for (;;) {
        const long count = nmmpRawRead(
                static_cast<int>(descriptor), readBuffer, sizeof(readBuffer));
        if (count == -EINTR) continue;
        if (count < 0) {
            valid = false;
            break;
        }
        if (count == 0) break;

        const char *cur = readBuffer;
        const char *const end = readBuffer + count;
        while (cur < end) {
            const char *nl = static_cast<const char *>(std::memchr(cur, '\n', static_cast<size_t>(end - cur)));
            if (nl) {
                const size_t seg = static_cast<size_t>(nl - cur);
                if (!lineSize && !discardLine) {
                    if (seg < sizeof(line) && inspectMapsLine(cur, seg, prefix, sizeof(kDataAppPrefix),
                            suffix, sizeof(kBaseApkSuffix), packageName, packageSize, path, pathSize, &found) < 0) {
                        valid = false;
                        break;
                    }
                } else if (!discardLine && lineSize + seg < sizeof(line)) {
                    std::memcpy(line + lineSize, cur, seg);
                    if (inspectMapsLine(line, lineSize + seg, prefix, sizeof(kDataAppPrefix),
                            suffix, sizeof(kBaseApkSuffix), packageName, packageSize, path, pathSize, &found) < 0) {
                        valid = false;
                        break;
                    }
                }
                lineSize = 0;
                discardLine = false;
                cur = nl + 1;
            } else {
                const size_t seg = static_cast<size_t>(end - cur);
                if (!discardLine) {
                    if (lineSize + seg < sizeof(line)) {
                        std::memcpy(line + lineSize, cur, seg);
                        lineSize += seg;
                    } else {
                        discardLine = true;
                    }
                }
                break;
            }
        }
        if (!valid) break;
    }

    if (valid && lineSize != 0 && !discardLine
        && inspectMapsLine(line, lineSize, prefix, sizeof(kDataAppPrefix),
                           suffix, sizeof(kBaseApkSuffix), packageName, packageSize, path, pathSize, &found) < 0) {
        valid = false;
    }
    std::memset(prefix, 0, sizeof(prefix));
    std::memset(suffix, 0, sizeof(suffix));
    nmmpRawClose(static_cast<int>(descriptor));
    return valid && found;
}
