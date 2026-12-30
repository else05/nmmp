#include "Envelope.h"
#include "vendor/monocypher/monocypher.h"
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <asm/unistd.h>
#endif

static void *nmmp_alloc_secret(size_t size) {
    if (!size) return NULL;
#if defined(__ANDROID__) && defined(__aarch64__)
    register long x0 __asm__("x0") = 0;
    register long x1 __asm__("x1") = (long)size;
    register long x2 __asm__("x2") = PROT_READ | PROT_WRITE;
    register long x3 __asm__("x3") = MAP_PRIVATE | MAP_ANONYMOUS;
    register long x4 __asm__("x4") = -1;
    register long x5 __asm__("x5") = 0;
    register long x8 __asm__("x8") = __NR_mmap;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return (unsigned long)x0 >= (unsigned long)-4095L ? NULL : (void *)x0;
#else
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
#endif
}

uint32_t nmmp_u32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

uint64_t nmmp_u64(const uint8_t *p) {
    return (uint64_t)nmmp_u32(p) | (uint64_t)nmmp_u32(p + 4) << 32;
}

void nmmp_free_secret(void *data, size_t size) {
    if (data && size) {
        crypto_wipe(data, size);
#if defined(__ANDROID__) && defined(__aarch64__)
        register long x0 __asm__("x0") = (long)data;
        register long x1 __asm__("x1") = (long)size;
        register long x8 __asm__("x8") = __NR_munmap;
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
#else
        munmap(data, size);
#endif
    }
}

/* Strict bounds-checked built-in LZ4 raw block decompressor (zero libz.so dependency). */
static int lz4_decompress_exact(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_len) {
    size_t sp = 0, dp = 0;
    if (!dst_len) return (src_len == 1u && src[0] == 0u) ? 0 : -1;
    while (sp < src_len) {
        if (dp == dst_len) return -1;
        const uint8_t token = src[sp++];
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15u) {
            for (;;) {
                if (sp >= src_len) return -1;
                const uint8_t extra = src[sp++];
                if (extra > dst_len - dp || lit_len > dst_len - dp - extra) return -1;
                lit_len += extra;
                if (extra != 255u) break;
            }
        }
        if (lit_len > src_len - sp || lit_len > dst_len - dp) return -1;
        if (lit_len) {
            memcpy(dst + dp, src + sp, lit_len);
            sp += lit_len;
            dp += lit_len;
        }
        if (sp == src_len) {
            return dp == dst_len ? 0 : -1;
        }
        if (src_len - sp < 2u) return -1;
        const size_t offset = (size_t)src[sp] | ((size_t)src[sp + 1] << 8);
        sp += 2u;
        if (offset == 0 || offset > dp) return -1;
        size_t match_len = (size_t)(token & 0x0fu) + 4u;
        if ((token & 0x0fu) == 15u) {
            for (;;) {
                if (sp >= src_len) return -1;
                const uint8_t extra = src[sp++];
                if (extra > dst_len - dp || match_len > dst_len - dp - extra) return -1;
                match_len += extra;
                if (extra != 255u) break;
            }
        }
        if (match_len > dst_len - dp) return -1;
        for (size_t i = 0; i < match_len; ++i) {
            dst[dp + i] = dst[dp - offset + i];
        }
        dp += match_len;
    }
    return dp == dst_len ? 0 : -1;
}

int nmmp_open_payload(const uint8_t *p, size_t size, const uint8_t key[32],
                      const uint8_t build_id[16], uint8_t **out, size_t *out_size) {
    *out = NULL;
    *out_size = 0;
    /* Non-ASCII 8-byte envelope magic (0x89,0x4e,0x50,0x1a,0x0d,0x0a,0x32,0x02) + LZ4 (id=2). */
    if (!p || size < 96 || nmmp_u32(p) != UINT32_C(0x1a504e89) ||
        nmmp_u32(p + 4) != UINT32_C(0x02320a0d) || nmmp_u32(p + 8) != 1 ||
        nmmp_u32(p + 12) != 1 || nmmp_u32(p + 16) != 183 || nmmp_u32(p + 20) != 2 ||
        nmmp_u32(p + 24) != 1 || nmmp_u32(p + 28) != 80 || nmmp_u32(p + 76) ||
        crypto_verify16(p + 32, build_id)) return -1;
    uint64_t cipher_size = nmmp_u64(p + 48), decoded_size = nmmp_u64(p + 56);
    if (!cipher_size || cipher_size > NMMP_LOADER_LIMIT || cipher_size != size - 96 ||
        decoded_size < 64 || decoded_size > NMMP_LOADER_LIMIT) return -1;
    uint8_t *compressed = nmmp_alloc_secret((size_t)cipher_size);
    if (!compressed) return -2;
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, p + 64);
    int status = crypto_aead_read(&ctx, compressed, p + 80 + cipher_size,
                                 p, 80, p + 80, (size_t)cipher_size);
    crypto_wipe(&ctx, sizeof(ctx));
    if (status) {
        nmmp_free_secret(compressed, (size_t)cipher_size);
        return -3;
    }
    /* Neither the allocator for decoded data nor the decompressor sees unauthenticated bytes. */
    uint8_t *decoded = nmmp_alloc_secret((size_t)decoded_size);
    if (!decoded) {
        nmmp_free_secret(compressed, (size_t)cipher_size);
        return -2;
    }
    int valid = lz4_decompress_exact(compressed, (size_t)cipher_size,
                                     decoded, (size_t)decoded_size) == 0;
    nmmp_free_secret(compressed, (size_t)cipher_size);
    if (!valid) {
        nmmp_free_secret(decoded, (size_t)decoded_size);
        return -4;
    }
    *out = decoded;
    *out_size = (size_t)decoded_size;
    return 0;
}
