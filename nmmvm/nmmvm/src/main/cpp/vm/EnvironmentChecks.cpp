#include "EnvironmentChecks.h"
#include "Arm64Syscall.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace {
uint64_t milliseconds() {
    struct timespec value = {};
    return clock_gettime(CLOCK_MONOTONIC, &value) == 0
            ? static_cast<uint64_t>(value.tv_sec) * 1000 + value.tv_nsec / 1000000 : 0;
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
            const uint64_t now = milliseconds();
            if (++count > 1024 || !now || now < started || now - started >= 20) {
                result = NMMP_CHECK_UNKNOWN;
                break;
            }
            char path[32];
            std::snprintf(path, sizeof(path), "%s/comm", entry->d_name);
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
