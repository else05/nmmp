#ifndef NMMP_OUTER_GUARD_H
#define NMMP_OUTER_GUARD_H

#include "ProtectionManifestConfig.h"
#include <stddef.h>
#include <stdint.h>

#if defined(__ANDROID__) && defined(__aarch64__)
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>

static inline long nmmp_outer_raw_openat(int dirfd, const char *path, int flags) {
    register long x0 __asm__("x0") = dirfd;
    register long x1 __asm__("x1") = (long)path;
    register long x2 __asm__("x2") = flags;
    register long x3 __asm__("x3") = 0;
    register long x8 __asm__("x8") = __NR_openat;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long nmmp_outer_raw_read(int fd, void *buf, size_t size) {
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)size;
    register long x8 __asm__("x8") = __NR_read;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long nmmp_outer_raw_close(int fd) {
    register long x0 __asm__("x0") = fd;
    register long x8 __asm__("x8") = __NR_close;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static inline long nmmp_outer_raw_mmap(void *addr, size_t len, int prot, int flags, int fd, long off) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x2 __asm__("x2") = prot;
    register long x3 __asm__("x3") = flags;
    register long x4 __asm__("x4") = fd;
    register long x5 __asm__("x5") = off;
    register long x8 __asm__("x8") = __NR_mmap;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long nmmp_outer_raw_munmap(void *addr, size_t len) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x8 __asm__("x8") = __NR_munmap;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
    return x0;
}

static inline void nmmp_outer_decode(const volatile uint8_t *src, size_t n, char *dst) {
    for (size_t i = 0; i < n; ++i) dst[i] = (char)(src[i] ^ 0x5au);
    dst[n] = '\0';
}

static inline uint8_t nmmp_outer_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline int nmmp_outer_contains_xor(const char *line, size_t len,
                                          const uint8_t *pat, size_t pat_len,
                                          int forbid_preceding_e) {
    if (!pat_len || pat_len > len) return 0;
    for (size_t i = 0; i + pat_len <= len; ++i) {
        if (forbid_preceding_e && i > 0 && nmmp_outer_lower((uint8_t)line[i - 1]) == 'e') continue;
        size_t j = 0;
        while (j < pat_len && (nmmp_outer_lower((uint8_t)line[i + j]) ^ 0x5au) == pat[j]) ++j;
        if (j == pat_len) return 1;
    }
    return 0;
}

static inline int nmmp_outer_check_tracer(void) {
    /* XOR 0x5a: "/proc/self/status" and "TracerPid:" */
    static const volatile uint8_t kStatusPath[] = {
        0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x29,0x2e,0x3b,0x2e,0x2f,0x29
    };
    static const volatile uint8_t kTracerKey[] = {
        0x0e,0x28,0x3b,0x39,0x3f,0x28,0x0a,0x33,0x3e,0x60
    };
    char path[sizeof(kStatusPath) + 1];
    char key[sizeof(kTracerKey) + 1];
    nmmp_outer_decode(kStatusPath, sizeof(kStatusPath), path);
    long fd = nmmp_outer_raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
    memset(path, 0, sizeof(path));
    if (fd < 0) return 0; /* Do not false-positive if procfs is restricted. */

    /* Real procfs /proc/self/status cannot be mmap'd (-ENODEV). If mmap succeeds,
       the path was redirected to a fake regular file by an IO hook. */
    long mapped = nmmp_outer_raw_mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, (int)fd, 0);
    if ((unsigned long)mapped < (unsigned long)-4095L) {
        nmmp_outer_raw_munmap((void *)mapped, 4096);
        nmmp_outer_raw_close((int)fd);
        return -1;
    }

    char buf[4096];
    size_t used = 0;
    while (used + 1 < sizeof(buf)) {
        long n = nmmp_outer_raw_read((int)fd, buf + used, sizeof(buf) - 1 - used);
        if (n == -EINTR) continue;
        if (n <= 0) break;
        used += (size_t)n;
    }
    nmmp_outer_raw_close((int)fd);
    buf[used] = '\0';

    nmmp_outer_decode(kTracerKey, sizeof(kTracerKey), key);
    const char *p = strstr(buf, key);
    memset(key, 0, sizeof(key));
    if (!p) return 0;
    p += sizeof(kTracerKey);
    while (*p == ' ' || *p == '\t') ++p;
    unsigned pid = 0;
    while (*p >= '0' && *p <= '9') {
        if (pid < 1000000u) pid = pid * 10u + (unsigned)(*p - '0');
        ++p;
    }
    return pid != 0 ? -1 : 0;
}

static inline int nmmp_outer_inspect_map_line(const char *line, size_t len) {
    /* Format: "<start>-<end> <perms> ..." */
    size_t i = 0;
    while (i < len && line[i] != ' ') ++i;
    while (i < len && line[i] == ' ') ++i;
    if (i + 4 > len || line[i + 2] != 'x') return 0; /* Only executable mappings. */
    static const uint8_t patterns[][9] = {
        {0x3c,0x28,0x33,0x3e,0x3b},                         /* frida */
        {0x22,0x2a,0x35,0x29,0x3f,0x3e},                    /* xposed */
        {0x29,0x2f,0x38,0x29,0x2e,0x28,0x3b,0x2e,0x3f},     /* substrate */
        {0x20,0x23,0x3d,0x33,0x29,0x31},                    /* zygisk */
        {0x37,0x3b,0x3d,0x33,0x29,0x31},                    /* magisk */
        {0x29,0x3b,0x34,0x3e,0x32,0x35,0x35,0x31}           /* sandhook */
    };
    static const uint8_t lengths[] = {5, 6, 9, 6, 6, 8};
    for (size_t k = 0; k < sizeof(lengths); ++k) {
        if (nmmp_outer_contains_xor(line + i, len - i, patterns[k], lengths[k], k == 1)) return -1;
    }
    return 0;
}

static inline int nmmp_outer_check_maps(void) {
    /* XOR 0x5a: "/proc/self/maps" */
    static const volatile uint8_t kMapsPath[] = {
        0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x37,0x3b,0x2a,0x29
    };
    char path[sizeof(kMapsPath) + 1];
    nmmp_outer_decode(kMapsPath, sizeof(kMapsPath), path);
    long fd = nmmp_outer_raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
    memset(path, 0, sizeof(path));
    if (fd < 0) return 0;

    char buf[16384];
    char line[1024];
    size_t line_len = 0;
    int overflow = 0;
    int detected = 0;
    for (;;) {
        long n = nmmp_outer_raw_read((int)fd, buf, sizeof(buf));
        if (n == -EINTR) continue;
        if (n <= 0) break;
        const char *cur = buf;
        const char *end = buf + n;
        while (cur < end) {
            const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
            if (nl) {
                const size_t seg = (size_t)(nl - cur);
                if (!line_len && !overflow) {
                    if (seg < sizeof(line) && nmmp_outer_inspect_map_line(cur, seg) != 0) {
                        detected = -1;
                        break;
                    }
                } else if (!overflow) {
                    if (line_len + seg < sizeof(line)) {
                        memcpy(line + line_len, cur, seg);
                        if (nmmp_outer_inspect_map_line(line, line_len + seg) != 0) {
                            detected = -1;
                            break;
                        }
                    }
                }
                line_len = 0;
                overflow = 0;
                cur = nl + 1;
            } else {
                const size_t seg = (size_t)(end - cur);
                if (!overflow) {
                    if (line_len + seg < sizeof(line)) {
                        memcpy(line + line_len, cur, seg);
                        line_len += seg;
                    } else {
                        overflow = 1;
                    }
                }
                break;
            }
        }
        if (detected) break;
    }
    if (!detected && line_len && !overflow && nmmp_outer_inspect_map_line(line, line_len) != 0) {
        detected = -1;
    }
    nmmp_outer_raw_close((int)fd);
    return detected;
}

static inline int nmmp_outer_check_tcp_line(const char *line, size_t len) {
    /* /proc/net/tcp: sl local_address rem_address st ... */
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i; /* sl */
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    size_t local_start = i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i;
    size_t local_end = i;
    const char *colon = NULL;
    for (size_t k = local_start; k < local_end; ++k) {
        if (line[k] == ':') colon = line + k;
    }
    if (!colon || (size_t)((line + local_end) - (colon + 1)) != 4u) return 0;
    /* Check port 0x5D8A (23946, IDA android_server64 default port), case-insensitive */
    static const uint8_t kPortTag[4] = {0x6f, 0x3e, 0x62, 0x3b};
    for (size_t k = 0; k < 4u; ++k) {
        if ((nmmp_outer_lower((uint8_t)colon[1 + k]) ^ 0x5au) != kPortTag[k]) return 0;
    }
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    while (i < len && line[i] != ' ' && line[i] != '\t') ++i; /* rem_address */
    while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
    if (i + 2u <= len && line[i] == '0' && nmmp_outer_lower((uint8_t)line[i + 1]) == 'a') {
        return -1; /* TCP_LISTEN */
    }
    return 0;
}

static inline int nmmp_outer_scan_tcp_file(const char *path) {
    long fd = nmmp_outer_raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[16384];
    char line[512];
    size_t line_len = 0;
    int overflow = 0;
    int detected = 0;
    for (;;) {
        long n = nmmp_outer_raw_read((int)fd, buf, sizeof(buf));
        if (n == -EINTR) continue;
        if (n <= 0) break;
        const char *cur = buf;
        const char *end = buf + n;
        while (cur < end) {
            const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
            if (nl) {
                const size_t seg = (size_t)(nl - cur);
                if (!line_len && !overflow) {
                    if (seg < sizeof(line) && nmmp_outer_check_tcp_line(cur, seg) != 0) {
                        detected = -1;
                        break;
                    }
                } else if (!overflow) {
                    if (line_len + seg < sizeof(line)) {
                        memcpy(line + line_len, cur, seg);
                        if (nmmp_outer_check_tcp_line(line, line_len + seg) != 0) {
                            detected = -1;
                            break;
                        }
                    }
                }
                line_len = 0;
                overflow = 0;
                cur = nl + 1;
            } else {
                const size_t seg = (size_t)(end - cur);
                if (!overflow) {
                    if (line_len + seg < sizeof(line)) {
                        memcpy(line + line_len, cur, seg);
                        line_len += seg;
                    } else {
                        overflow = 1;
                    }
                }
                break;
            }
        }
        if (detected) break;
    }
    if (!detected && line_len && !overflow && nmmp_outer_check_tcp_line(line, line_len) != 0) {
        detected = -1;
    }
    nmmp_outer_raw_close((int)fd);
    return detected;
}

static inline int nmmp_outer_check_ida_port(void) {
    /* XOR 0x5a: "/proc/net/tcp", "/proc/net/tcp6" */
    static const volatile uint8_t kTcpPath[] = {
        0x75,0x2a,0x28,0x35,0x39,0x75,0x34,0x3f,0x2e,0x75,0x2e,0x39,0x2a
    };
    static const volatile uint8_t kTcp6Path[] = {
        0x75,0x2a,0x28,0x35,0x39,0x75,0x34,0x3f,0x2e,0x75,0x2e,0x39,0x2a,0x6c
    };
    char path[sizeof(kTcp6Path) + 1];
    nmmp_outer_decode(kTcpPath, sizeof(kTcpPath), path);
    int detected = nmmp_outer_scan_tcp_file(path);
    memset(path, 0, sizeof(path));
    if (detected != 0) return detected;
    nmmp_outer_decode(kTcp6Path, sizeof(kTcp6Path), path);
    detected = nmmp_outer_scan_tcp_file(path);
    memset(path, 0, sizeof(path));
    return detected;
}

#else
static inline int nmmp_outer_check_tracer(void) { return 0; }
static inline int nmmp_outer_check_maps(void) { return 0; }
static inline int nmmp_outer_check_ida_port(void) { return 0; }
#endif

#endif
