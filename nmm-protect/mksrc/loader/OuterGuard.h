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

    char buf[4096];
    char line[1024];
    size_t line_len = 0;
    int overflow = 0;
    int detected = 0;
    for (;;) {
        long n = nmmp_outer_raw_read((int)fd, buf, sizeof(buf));
        if (n == -EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; ++i) {
            if (buf[i] == '\n') {
                if (!overflow && nmmp_outer_inspect_map_line(line, line_len) != 0) {
                    detected = -1;
                    break;
                }
                line_len = 0;
                overflow = 0;
            } else if (!overflow) {
                if (line_len + 1 < sizeof(line)) line[line_len++] = buf[i];
                else overflow = 1;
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

static inline int nmmp_outer_pre_unpack_check(void) {
#if defined(NMMP_PROTECTION_POLICY_FLAGS) && ((NMMP_PROTECTION_POLICY_FLAGS) & 1u)
    if (nmmp_outer_check_tracer() != 0) return -1;
    if (nmmp_outer_check_maps() != 0) return -1;
#endif
    return 0;
}

#else
static inline int nmmp_outer_pre_unpack_check(void) { return 0; }
#endif

#endif
