#include "EnvironmentChecks.h"
#include "Arm64Syscall.h"
#include "ProtectionEntryGuard.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#if defined(__ANDROID__)
#include <android/api-level.h>
#endif

namespace {
uint64_t milliseconds() {
    const uint64_t ns = nmmpMonotonicNanosHw();
    return ns ? (ns / UINT64_C(1000000) ? ns / UINT64_C(1000000) : UINT64_C(1)) : 0;
}
bool threadId(const char *name) {
    size_t length = 0;
    while (name[length] >= '0' && name[length] <= '9' && length < 20) ++length;
    return length && length < 20 && !name[length];
}
static void decodeText(const volatile uint8_t *encoded, size_t size, char *out) {
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<char>(encoded[i] ^ 0x5a);
    out[size] = '\0';
}
static bool matchesEncoded(const char *value, size_t length, const volatile uint8_t *encoded,
                           size_t encodedSize, bool prefixOnly) {
    if (prefixOnly ? length < encodedSize : length != encodedSize) return false;
    for (size_t i = 0; i < encodedSize; ++i) {
        if ((static_cast<uint8_t>(value[i]) ^ 0x5a) != encoded[i]) return false;
    }
    return true;
}
static bool isSuspiciousThreadName(char *name, size_t length) {
    if (length && name[length - 1] == '\n') --length;
    name[length] = '\0';
    for (size_t i = 0; i < length; ++i) {
        if (name[i] >= 'A' && name[i] <= 'Z') name[i] += 'a' - 'A';
    }
    // XOR 0x5a: "gum-js-loop", "pool-frida", "frida-"
    static const volatile uint8_t kGumJsLoop[] = {0x3d,0x2f,0x37,0x77,0x30,0x29,0x77,0x36,0x35,0x35,0x2a};
    static const volatile uint8_t kPoolFrida[] = {0x2a,0x35,0x35,0x36,0x77,0x3c,0x28,0x33,0x3e,0x3b};
    static const volatile uint8_t kFridaPrefix[] = {0x3c,0x28,0x33,0x3e,0x3b,0x77};
    return matchesEncoded(name, length, kGumJsLoop, sizeof(kGumJsLoop), false)
            || matchesEncoded(name, length, kPoolFrida, sizeof(kPoolFrida), false)
            || matchesEncoded(name, length, kFridaPrefix, sizeof(kFridaPrefix), true);
}
}

NmmpCheckStatus nmmpCheckThreadNames() {
    const uint64_t started = milliseconds();
    if (!started) return NMMP_CHECK_UNKNOWN;
    // XOR 0x5a: "/proc/self/task"
    static const volatile uint8_t kTaskDir[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x2e,0x3b,0x29,0x31
    };
    char taskDir[sizeof(kTaskDir) + 1];
    decodeText(kTaskDir, sizeof(kTaskDir), taskDir);
#if defined(__aarch64__)
    struct NmmpDirent64 {
        uint64_t d_ino;
        int64_t d_off;
        uint16_t d_reclen;
        uint8_t d_type;
        char d_name[1];
    };
    const long dirFdLong = nmmpRawOpenAt(AT_FDCWD, taskDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    std::memset(taskDir, 0, sizeof(taskDir));
    if (dirFdLong < 0) return NMMP_CHECK_UNKNOWN;
    const int dirFd = static_cast<int>(dirFdLong);
    NmmpCheckStatus result = NMMP_CHECK_PASS;
    unsigned count = 0;
    alignas(8) uint8_t direntBuf[4096];
    for (;;) {
        long nread;
        unsigned eintr = 0;
        do { nread = nmmpRawGetdents64(dirFd, direntBuf, sizeof(direntBuf)); }
        while (nread == -EINTR && ++eintr <= 64);
        if (nread < 0) { result = NMMP_CHECK_UNKNOWN; break; }
        if (nread == 0) break;
        size_t pos = 0;
        while (pos + offsetof(NmmpDirent64, d_name) < static_cast<size_t>(nread)) {
            const auto *entry = reinterpret_cast<const NmmpDirent64 *>(direntBuf + pos);
            if (entry->d_reclen < offsetof(NmmpDirent64, d_name) + 1
                    || entry->d_reclen > static_cast<size_t>(nread) - pos) {
                result = NMMP_CHECK_UNKNOWN;
                break;
            }
            pos += entry->d_reclen;
            if (!threadId(entry->d_name)) continue;
            if (++count > 1024) {
                result = NMMP_CHECK_UNKNOWN;
                break;
            }
            if ((count & 3u) == 1u) {
                const uint64_t now = milliseconds();
                if (!now || now < started || now - started >= 20) {
                    result = NMMP_CHECK_UNKNOWN;
                    break;
                }
            }
            char path[32];
            const size_t tidLen = std::strlen(entry->d_name);
            std::memcpy(path, entry->d_name, tidLen);
            std::memcpy(path + tidLen, "/comm", 6);
            const long fdLong = nmmpRawOpenAt(dirFd, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0);
            if (fdLong < 0) {
                const long err = -fdLong;
                if (err != ENOENT && err != ESRCH) result = NMMP_CHECK_UNKNOWN;
                continue;
            }
            char name[64];
            long size;
            unsigned readEintr = 0;
            do { size = nmmpRawRead(static_cast<int>(fdLong), name, sizeof(name)); }
            while (size == -EINTR && ++readEintr <= 64);
            nmmpRawClose(static_cast<int>(fdLong));
            if (size <= 0 || static_cast<size_t>(size) >= sizeof(name)) {
                if (size >= 0 || (-size != ENOENT && -size != ESRCH)) result = NMMP_CHECK_UNKNOWN;
                continue;
            }
            if (isSuspiciousThreadName(name, static_cast<size_t>(size))) {
                result = NMMP_CHECK_SIGNAL;
                break;
            }
        }
        if (result != NMMP_CHECK_PASS) break;
    }
    nmmpRawClose(dirFd);
    return count ? result : NMMP_CHECK_UNKNOWN;
#else
    DIR *directory = opendir(taskDir);
    std::memset(taskDir, 0, sizeof(taskDir));
    if (!directory) return NMMP_CHECK_UNKNOWN;
    NmmpCheckStatus result = NMMP_CHECK_PASS;
    unsigned count = 0;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(directory);
        if (!entry) { if (errno) result = NMMP_CHECK_UNKNOWN; break; }
        if (!threadId(entry->d_name)) continue;
        const uint64_t now = milliseconds();
        if (++count > 1024 || !now || now < started || now - started >= 20) {
            result = NMMP_CHECK_UNKNOWN;
            break;
        }
        char path[32];
        std::snprintf(path, sizeof(path), "%s/comm", entry->d_name);
        const int fd = openat(dirfd(directory), path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            if (errno != ENOENT && errno != ESRCH) result = NMMP_CHECK_UNKNOWN;
            continue;
        }
        char name[64];
        const ssize_t size = read(fd, name, sizeof(name));
        const int error = errno;
        close(fd);
        if (size <= 0 || static_cast<size_t>(size) >= sizeof(name)) {
            if (size >= 0 || (error != ENOENT && error != ESRCH)) result = NMMP_CHECK_UNKNOWN;
            continue;
        }
        if (isSuspiciousThreadName(name, static_cast<size_t>(size))) {
            result = NMMP_CHECK_SIGNAL;
            break;
        }
    }
    closedir(directory);
    return count ? result : NMMP_CHECK_UNKNOWN;
#endif
}

NmmpCheckStatus nmmpProbeLoopbackPort(uint16_t port) {
    if (!port) return NMMP_CHECK_NOT_APPLICABLE;
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return errno == EACCES || errno == EPERM ? NMMP_CHECK_NOT_APPLICABLE : NMMP_CHECK_UNKNOWN;
    struct sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    int error = 0;
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0) {
        error = errno;
        if (error == EINPROGRESS) {
            struct pollfd request = {fd, POLLOUT, 0};
            // An interruption or timeout is unknown, not evidence of absence.
            if (poll(&request, 1, 10) <= 0) { close(fd); return NMMP_CHECK_UNKNOWN; }
            socklen_t size = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || size != sizeof(error)) {
                close(fd);
                return NMMP_CHECK_UNKNOWN;
            }
        }
    }
    close(fd);
    if (!error) return NMMP_CHECK_SIGNAL;
    if (error == ECONNREFUSED) return NMMP_CHECK_PASS;
    if (error == EACCES || error == EPERM) return NMMP_CHECK_NOT_APPLICABLE;
    return NMMP_CHECK_UNKNOWN;
}

namespace {
static bool hexNibble(char c, unsigned *out) {
    if (c >= '0' && c <= '9') { *out = static_cast<unsigned>(c - '0'); return true; }
    if (c >= 'a' && c <= 'f') { *out = static_cast<unsigned>(c - 'a' + 10); return true; }
    if (c >= 'A' && c <= 'F') { *out = static_cast<unsigned>(c - 'A' + 10); return true; }
    return false;
}

static bool tcpLineMatchesListenPort(const char *line, size_t len, uint16_t targetPort) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i; // sl
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    const size_t localStart = i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i;
    const size_t localEnd = i;
    const char *colon = nullptr;
    for (size_t k = localStart; k < localEnd; ++k) {
        if (line[k] == ':') colon = line + k;
    }
    if (!colon || static_cast<size_t>((line + localEnd) - (colon + 1)) != 4u) return false;
    unsigned parsed = 0;
    for (size_t k = 0; k < 4u; ++k) {
        unsigned nib = 0;
        if (!hexNibble(colon[1 + k], &nib)) return false;
        parsed = (parsed << 4u) | nib;
    }
    if (parsed != targetPort) return false;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i; // rem_address
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    if (i + 2u > len) return false;
    unsigned s0 = 0, s1 = 0;
    if (!hexNibble(line[i], &s0) || !hexNibble(line[i + 1], &s1)) return false;
    return ((s0 << 4u) | s1) == 0x0Au; // TCP_LISTEN
}

static NmmpCheckStatus scanProcNetTcpFile(const char *path, uint16_t port) {
#if defined(__aarch64__)
    const long fdLong = nmmpRawOpenAt(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fdLong < 0) {
        const long err = -fdLong;
        return (err == EACCES || err == EPERM || err == ENOENT)
                ? NMMP_CHECK_NOT_APPLICABLE : NMMP_CHECK_UNKNOWN;
    }
    const int fd = static_cast<int>(fdLong);
#else
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == EACCES || errno == EPERM || errno == ENOENT)
                ? NMMP_CHECK_NOT_APPLICABLE : NMMP_CHECK_UNKNOWN;
    }
#endif
    char buf[16384];
    char line[512];
    size_t lineLen = 0;
    bool overflow = false;
    bool matched = false;
    bool readError = false;
    for (;;) {
        long n;
        unsigned eintr = 0;
        do {
#if defined(__aarch64__)
            n = nmmpRawRead(fd, buf, sizeof(buf));
#else
            n = read(fd, buf, sizeof(buf));
            if (n < 0) n = -errno;
#endif
        } while (n == -EINTR && ++eintr <= 64);
        if (n < 0) { readError = true; break; }
        if (n == 0) break;
        const char *cur = buf;
        const char *const end = buf + n;
        while (cur < end) {
            const char *nl = static_cast<const char *>(std::memchr(cur, '\n', static_cast<size_t>(end - cur)));
            if (nl) {
                const size_t seg = static_cast<size_t>(nl - cur);
                if (!lineLen && !overflow) {
                    if (seg < sizeof(line) && tcpLineMatchesListenPort(cur, seg, port)) {
                        matched = true;
                        break;
                    }
                } else if (!overflow && lineLen + seg < sizeof(line)) {
                    std::memcpy(line + lineLen, cur, seg);
                    if (tcpLineMatchesListenPort(line, lineLen + seg, port)) {
                        matched = true;
                        break;
                    }
                }
                lineLen = 0;
                overflow = false;
                cur = nl + 1;
            } else {
                const size_t seg = static_cast<size_t>(end - cur);
                if (!overflow) {
                    if (lineLen + seg < sizeof(line)) {
                        std::memcpy(line + lineLen, cur, seg);
                        lineLen += seg;
                    } else {
                        overflow = true;
                    }
                }
                break;
            }
        }
        if (matched) break;
    }
    if (!matched && !readError && lineLen && !overflow
            && tcpLineMatchesListenPort(line, lineLen, port)) {
        matched = true;
    }
#if defined(__aarch64__)
    nmmpRawClose(fd);
#else
    close(fd);
#endif
    if (matched) return NMMP_CHECK_SIGNAL;
    return readError ? NMMP_CHECK_UNKNOWN : NMMP_CHECK_PASS;
}

static pthread_mutex_t gMemWatchLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t gMemWatchThread;
static bool gMemWatchRunning = false;
static bool gMemWatchStopping = false;
static int gMemWatchInotifyFd = -1;
static int gMemWatchAuxvWd = -1;
static int gMemWatchStopPipe[2] = {-1, -1};
static void (*gMemWatchCallback)(void) = nullptr;
static volatile uint32_t *gMemWatchAuxvFlag = nullptr;

static void closeMemWatchFdsLocked(void) {
#if defined(__aarch64__)
    if (gMemWatchInotifyFd >= 0) nmmpRawClose(gMemWatchInotifyFd);
    if (gMemWatchStopPipe[0] >= 0) nmmpRawClose(gMemWatchStopPipe[0]);
    if (gMemWatchStopPipe[1] >= 0) nmmpRawClose(gMemWatchStopPipe[1]);
#else
    if (gMemWatchInotifyFd >= 0) close(gMemWatchInotifyFd);
    if (gMemWatchStopPipe[0] >= 0) close(gMemWatchStopPipe[0]);
    if (gMemWatchStopPipe[1] >= 0) close(gMemWatchStopPipe[1]);
#endif
    gMemWatchInotifyFd = -1;
    gMemWatchAuxvWd = -1;
    gMemWatchStopPipe[0] = -1;
    gMemWatchStopPipe[1] = -1;
    gMemWatchCallback = nullptr;
    gMemWatchAuxvFlag = nullptr;
}

static void *procMemWatchLoop(void *) {
    const int inotifyFd = gMemWatchInotifyFd;
    const int auxvWd = gMemWatchAuxvWd;
    const int stopFd = gMemWatchStopPipe[0];
    void (*const cb)(void) = gMemWatchCallback;
    volatile uint32_t *const auxvFlag = gMemWatchAuxvFlag;

    struct pollfd fds[2];
    fds[0].fd = inotifyFd;
    fds[0].events = POLLIN;
    fds[1].fd = stopFd;
    fds[1].events = POLLIN;

    bool triggered = false;
    bool auxvSeen = false;
    for (;;) {
        fds[0].revents = 0;
        fds[1].revents = 0;
#if defined(__aarch64__)
        const long ready = nmmpRawPpoll(fds, 2, nullptr, nullptr, 0);
        if (ready < 0) {
            if (ready == -EINTR) continue;
            break;
        }
#else
        const int ready = poll(fds, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
#endif
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            break;
        }
        if (fds[0].revents & POLLIN) {
            alignas(struct inotify_event) char eventBuf[1024];
#if defined(__aarch64__)
            const long n = nmmpRawRead(inotifyFd, eventBuf, sizeof(eventBuf));
            const bool retryable = (n == -EAGAIN || n == -EINTR);
#else
            const ssize_t n = read(inotifyFd, eventBuf, sizeof(eventBuf));
            const bool retryable = (n < 0 && (errno == EAGAIN || errno == EINTR));
#endif
            if (n > 0) {
                ssize_t offset = 0;
                while (offset + static_cast<ssize_t>(sizeof(struct inotify_event)) <= n) {
                    const auto *ev = reinterpret_cast<const struct inotify_event *>(eventBuf + offset);
                    if (ev->mask & (IN_OPEN | IN_ACCESS)) {
                        if (auxvWd >= 0 && ev->wd == auxvWd) {
                            if (!auxvSeen) {
                                auxvSeen = true;
                                if (auxvFlag) __atomic_store_n(auxvFlag, 1u, __ATOMIC_RELEASE);
#if defined(__aarch64__)
                                (void)nmmpRawInotifyRmWatch(inotifyFd, auxvWd);
#else
                                (void)inotify_rm_watch(inotifyFd, auxvWd);
#endif
                            }
                        } else {
                            triggered = true;
                            break;
                        }
                    }
                    offset += static_cast<ssize_t>(sizeof(struct inotify_event) + ev->len);
                }
                if (triggered) break;
            } else if (n < 0 && !retryable) {
                break;
            }
        }
        if (fds[0].revents & (POLLERR | POLLNVAL)) {
            break;
        }
    }
    if (triggered && cb) {
        cb();
    }
    pthread_mutex_lock(&gMemWatchLock);
    if (!gMemWatchStopping) {
        pthread_detach(pthread_self());
        closeMemWatchFdsLocked();
        gMemWatchRunning = false;
    }
    pthread_mutex_unlock(&gMemWatchLock);
    return nullptr;
}
} // namespace

NmmpCheckStatus nmmpCheckProcNetTcpPort(uint16_t port) {
    if (!port) return NMMP_CHECK_NOT_APPLICABLE;
    // XOR 0x5a: "/proc/net/tcp", "/proc/net/tcp6"
    static const volatile uint8_t kTcpPath[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x34,0x3f,0x2e,0x75,0x2e,0x39,0x2a
    };
    static const volatile uint8_t kTcp6Path[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x34,0x3f,0x2e,0x75,0x2e,0x39,0x2a,0x6c
    };
    char path[sizeof(kTcp6Path) + 1];
    decodeText(kTcpPath, sizeof(kTcpPath), path);
    const NmmpCheckStatus tcp4 = scanProcNetTcpFile(path, port);
    std::memset(path, 0, sizeof(path));
    if (tcp4 == NMMP_CHECK_SIGNAL) return NMMP_CHECK_SIGNAL;

    decodeText(kTcp6Path, sizeof(kTcp6Path), path);
    const NmmpCheckStatus tcp6 = scanProcNetTcpFile(path, port);
    std::memset(path, 0, sizeof(path));
    if (tcp6 == NMMP_CHECK_SIGNAL) return NMMP_CHECK_SIGNAL;

    if (tcp4 == NMMP_CHECK_PASS || tcp6 == NMMP_CHECK_PASS) return NMMP_CHECK_PASS;
    if (tcp4 == NMMP_CHECK_UNKNOWN || tcp6 == NMMP_CHECK_UNKNOWN) return NMMP_CHECK_UNKNOWN;
    return NMMP_CHECK_NOT_APPLICABLE;
}

void nmmpStartProcMemWatcher(void (*onTamper)(void), volatile uint32_t *auxvFlag) {
#if !defined(__ANDROID__) || !defined(__aarch64__)
    (void)onTamper;
    (void)auxvFlag;
    return;
#else
    if (!onTamper) return;
    if (android_get_device_api_level() > 28) return;
    pthread_mutex_lock(&gMemWatchLock);
    if (gMemWatchRunning || gMemWatchStopping) {
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    const long inotifyFdLong = nmmpRawInotifyInit1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotifyFdLong < 0) {
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    const int inotifyFd = static_cast<int>(inotifyFdLong);
    const long pid = nmmpRawGetpid();
    const long tid = nmmpRawGettid();
    if (pid <= 0) {
        nmmpRawClose(inotifyFd);
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    // XOR 0x5a: "/proc/%d/mem", "/proc/%d/pagemap", "/proc/%d/task/%d/mem", "/proc/%d/auxv"
    static const volatile uint8_t kMemFmt[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x7f,0x3e,0x75,0x37,0x3f,0x37
    };
    static const volatile uint8_t kPagemapFmt[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x7f,0x3e,0x75,0x2a,0x3b,0x3d,0x3f,0x37,0x3b,0x2a
    };
    static const volatile uint8_t kTaskMemFmt[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x7f,0x3e,0x75,0x2e,0x3b,0x29,0x31,0x75,0x7f,0x3e,
            0x75,0x37,0x3f,0x37
    };
    static const volatile uint8_t kAuxvFmt[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x7f,0x3e,0x75,0x3b,0x2f,0x22,0x2c
    };
    char fmt[32];
    char watchPath[80];
    unsigned watched = 0;
    int auxvWd = -1;

    decodeText(kMemFmt, sizeof(kMemFmt), fmt);
    std::snprintf(watchPath, sizeof(watchPath), fmt, static_cast<int>(pid));
    if (nmmpRawInotifyAddWatch(inotifyFd, watchPath, IN_OPEN | IN_ACCESS) >= 0) ++watched;
    std::memset(watchPath, 0, sizeof(watchPath));

    decodeText(kPagemapFmt, sizeof(kPagemapFmt), fmt);
    std::snprintf(watchPath, sizeof(watchPath), fmt, static_cast<int>(pid));
    if (nmmpRawInotifyAddWatch(inotifyFd, watchPath, IN_OPEN | IN_ACCESS) >= 0) ++watched;
    std::memset(watchPath, 0, sizeof(watchPath));

    decodeText(kTaskMemFmt, sizeof(kTaskMemFmt), fmt);
    std::snprintf(watchPath, sizeof(watchPath), fmt, static_cast<int>(pid), static_cast<int>(pid));
    if (nmmpRawInotifyAddWatch(inotifyFd, watchPath, IN_OPEN | IN_ACCESS) >= 0) ++watched;
    if (tid > 0 && tid != pid) {
        std::snprintf(watchPath, sizeof(watchPath), fmt, static_cast<int>(pid), static_cast<int>(tid));
        if (nmmpRawInotifyAddWatch(inotifyFd, watchPath, IN_OPEN | IN_ACCESS) >= 0) ++watched;
    }
    std::memset(watchPath, 0, sizeof(watchPath));

    if (auxvFlag) {
        decodeText(kAuxvFmt, sizeof(kAuxvFmt), fmt);
        std::snprintf(watchPath, sizeof(watchPath), fmt, static_cast<int>(pid));
        const long wd = nmmpRawInotifyAddWatch(inotifyFd, watchPath, IN_OPEN | IN_ACCESS);
        if (wd >= 0) {
            auxvWd = static_cast<int>(wd);
            ++watched;
        }
        std::memset(watchPath, 0, sizeof(watchPath));
    }
    std::memset(fmt, 0, sizeof(fmt));

    if (!watched) {
        nmmpRawClose(inotifyFd);
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    int stopPipe[2] = {-1, -1};
    if (nmmpRawPipe2(stopPipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        nmmpRawClose(inotifyFd);
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    gMemWatchInotifyFd = inotifyFd;
    gMemWatchAuxvWd = auxvWd;
    gMemWatchStopPipe[0] = stopPipe[0];
    gMemWatchStopPipe[1] = stopPipe[1];
    gMemWatchCallback = onTamper;
    gMemWatchAuxvFlag = auxvFlag;
    pthread_attr_t watchAttr;
    int watchErr = pthread_attr_init(&watchAttr);
    if (!watchErr) {
        (void)pthread_attr_setstacksize(&watchAttr, 64u * 1024u);
        watchErr = pthread_create(&gMemWatchThread, &watchAttr, procMemWatchLoop, nullptr);
        pthread_attr_destroy(&watchAttr);
    }
    if (watchErr == 0) {
        gMemWatchRunning = true;
    } else {
        closeMemWatchFdsLocked();
    }
    pthread_mutex_unlock(&gMemWatchLock);
#endif
}

void nmmpStopProcMemWatcher(void) {
    pthread_mutex_lock(&gMemWatchLock);
    if (!gMemWatchRunning || gMemWatchStopping
            || pthread_equal(pthread_self(), gMemWatchThread)) {
        pthread_mutex_unlock(&gMemWatchLock);
        return;
    }
    gMemWatchStopping = true;
    const int wakeFd = gMemWatchStopPipe[1];
    const pthread_t thread = gMemWatchThread;
    pthread_mutex_unlock(&gMemWatchLock);
    if (wakeFd >= 0) {
        const uint8_t b = 1;
#if defined(__aarch64__)
        (void)nmmpRawWrite(wakeFd, &b, 1);
#else
        (void)write(wakeFd, &b, 1);
#endif
    }
    pthread_join(thread, nullptr);
    pthread_mutex_lock(&gMemWatchLock);
    closeMemWatchFdsLocked();
    gMemWatchRunning = false;
    gMemWatchStopping = false;
    pthread_mutex_unlock(&gMemWatchLock);
}
