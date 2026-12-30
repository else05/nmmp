#define _GNU_SOURCE
#include "Loader.h"
#include "Envelope.h"
#include "Sha256.h"
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <asm/unistd.h>
static inline void *nmmp_loader_mmap(void *addr, size_t len, int prot, int flags, int fd, long off) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x2 __asm__("x2") = prot;
    register long x3 __asm__("x3") = flags;
    register long x4 __asm__("x4") = fd;
    register long x5 __asm__("x5") = off;
    register long x8 __asm__("x8") = __NR_mmap;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return (unsigned long)x0 >= (unsigned long)-4095L ? MAP_FAILED : (void *)x0;
}
static inline int nmmp_loader_mprotect(void *addr, size_t len, int prot) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x2 __asm__("x2") = prot;
    register long x8 __asm__("x8") = __NR_mprotect;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return (unsigned long)x0 >= (unsigned long)-4095L ? -1 : 0;
}
static inline int nmmp_loader_munmap(void *addr, size_t len) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x8 __asm__("x8") = __NR_munmap;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
    return (unsigned long)x0 >= (unsigned long)-4095L ? -1 : 0;
}
static inline int nmmp_loader_madvise(void *addr, size_t len, int advice) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x2 __asm__("x2") = advice;
    register long x8 __asm__("x8") = __NR_madvise;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return (unsigned long)x0 >= (unsigned long)-4095L ? -1 : 0;
}
#else
static inline void *nmmp_loader_mmap(void *addr, size_t len, int prot, int flags, int fd, long off) {
    return mmap(addr, len, prot, flags, fd, off);
}
static inline int nmmp_loader_mprotect(void *addr, size_t len, int prot) {
    return mprotect(addr, len, prot);
}
static inline int nmmp_loader_munmap(void *addr, size_t len) {
    return munmap(addr, len);
}
static inline int nmmp_loader_madvise(void *addr, size_t len, int advice) {
    return madvise(addr, len, advice);
}
#endif

#define MAX_LOADS NMMP_PRIVATE_MAX_SEGMENTS
#define MAX_BLOCKS 4
#define MAX_SYMBOLS 65536
#define MAX_RELOCS 1000000

typedef struct {
    uint64_t addr, filesz, memsz, align, flags, offset;
} Segment;
typedef struct { uint32_t kind; uint64_t addr, size, offset; } Block;
typedef struct {
    uint64_t hash, strings, strsz, symbols, rela, relasz, jmprel, pltsz;
    uint64_t init, fini, init_array, init_size, fini_array, fini_size;
    uint64_t versym, verneed, vercount;
    uint32_t needed[5], needed_count;
} Dynamic;
typedef struct {
    uint8_t *data;
    size_t size;
    uint32_t nseg, nblock, nimport, nsym, entry;
    Segment segments[MAX_LOADS];
    Block blocks[MAX_BLOCKS];
    const uint8_t *imports;
    Dynamic dynamic;
    uint64_t relro_addr, relro_size;
    size_t page;
    uint64_t low, high;
    uint64_t hash_size;
    uint64_t ver_ranges[326][2];
    unsigned ver_range_count;
    uint64_t note_ranges[8][2];
    unsigned note_range_count;
    uint32_t version_names[256], version_providers[256];
} Content;

struct NmmpModule {
    void *mapping;
    size_t size;
    uintptr_t bias;
    void *dependencies[5];
    uint32_t dependency_count;
    void *bootstrap;
    void (*init)(void);
    uintptr_t *init_array;
    size_t init_count;
    int constructing;
    size_t segment_count;
    NmmpImageSegment segments[NMMP_PRIVATE_MAX_SEGMENTS];
    size_t import_slot_count;
    NmmpImportSlot import_slots[NMMP_PRIVATE_MAX_IMPORT_SLOTS];
};

static int page_flags(const Content *c, uint64_t addr);

static int range(uint64_t offset, uint64_t size, uint64_t limit) {
    return offset <= limit && size <= limit - offset;
}
static int overlap(uint64_t a, uint64_t n, uint64_t b, uint64_t m) {
    return n && m && a < b + m && b < a + n;
}
static uint64_t down(uint64_t a, size_t page) { return a & ~((uint64_t)page - 1); }
static uint64_t up(uint64_t a, size_t page) { return (a + page - 1) & ~((uint64_t)page - 1); }

static const Segment *segment(const Content *c, uint64_t addr, uint64_t size, int file) {
    for (uint32_t i = 0; i < c->nseg; ++i) {
        const Segment *s = &c->segments[i];
        if (addr >= s->addr && range(addr - s->addr, size, file ? s->filesz : s->memsz)) return s;
    }
    return NULL;
}
static const uint8_t *at(const Content *c, uint64_t addr, uint64_t size) {
    const Segment *s = segment(c, addr, size, 1);
    return s ? c->data + s->offset + addr - s->addr : NULL;
}
static const char *string_at(const Content *c, uint32_t offset) {
    const Dynamic *d = &c->dynamic;
    if (offset >= d->strsz) return NULL;
    const uint8_t *p = at(c, d->strings + offset, d->strsz - offset);
    return p && memchr(p, 0, (size_t)d->strsz - offset) ? (const char *)p : NULL;
}
static int eq_xor(const char *s, const volatile uint8_t *enc, size_t len) {
    if (!s) return 0;
    for (size_t i = 0; i < len; ++i) {
        if (!s[i] || ((uint8_t)s[i] ^ 0x5au) != enc[i]) return 0;
    }
    return s[len] == '\0';
}
static void decode_xor(const volatile uint8_t *enc, size_t len, char *out) {
    for (size_t i = 0; i < len; ++i) out[i] = (char)(enc[i] ^ 0x5au);
    out[len] = '\0';
}
static int public_library(const char *s) {
    static const volatile uint8_t kLibc[]   = {0x36,0x33,0x38,0x39,0x74,0x29,0x35};
    static const volatile uint8_t kLibm[]   = {0x36,0x33,0x38,0x37,0x74,0x29,0x35};
    static const volatile uint8_t kLibdl[]  = {0x36,0x33,0x38,0x3e,0x36,0x74,0x29,0x35};
    static const volatile uint8_t kLiblog[] = {0x36,0x33,0x38,0x36,0x35,0x3d,0x74,0x29,0x35};
    static const volatile uint8_t kLibz[]   = {0x36,0x33,0x38,0x20,0x74,0x29,0x35};
    return eq_xor(s, kLibc, sizeof(kLibc)) || eq_xor(s, kLibm, sizeof(kLibm)) ||
           eq_xor(s, kLibdl, sizeof(kLibdl)) || eq_xor(s, kLiblog, sizeof(kLiblog)) ||
           eq_xor(s, kLibz, sizeof(kLibz));
}
static int executable(const Content *c, uint64_t addr) {
    const Segment *s = segment(c, addr, 4, 0);
    return s && (s->flags & 1) && !(addr & 3);
}

static int tables(Content *c) {
    if (c->size < 64 || c->size > NMMP_LOADER_LIMIT ||
        (nmmp_u32(c->data) ^ UINT32_C(0x5a5a5a5a)) != UINT32_C(0x130c080a) ||
        (nmmp_u32(c->data + 4) ^ UINT32_C(0x5a5a5a5a)) != UINT32_C(0x6b6a1d17) ||
        nmmp_u32(c->data + 8) != 1 || nmmp_u32(c->data + 12) != (3U << 16 | 183U) ||
        nmmp_u32(c->data + 16)) return 0;
    c->nseg = nmmp_u32(c->data + 20);
    c->nblock = nmmp_u32(c->data + 24);
    c->nimport = nmmp_u32(c->data + 28);
    c->nsym = nmmp_u32(c->data + 32);
    c->entry = nmmp_u32(c->data + 36);
    if (!c->nseg || c->nseg > MAX_LOADS || c->nblock < 2 || c->nblock > MAX_BLOCKS ||
        !c->nsym || c->nsym > MAX_SYMBOLS || c->entry >= c->nsym || c->nimport >= c->nsym) return 0;
    uint64_t boff = 64 + c->nseg * 56, ioff = boff + c->nblock * 32;
    uint64_t cursor = ioff + c->nimport * 20;
    if (nmmp_u64(c->data + 40) != 64 || nmmp_u64(c->data + 48) != boff ||
        nmmp_u64(c->data + 56) != ioff || !range(0, cursor, c->size)) return 0;
    c->imports = c->data + ioff;
    for (uint32_t i = 0; i < c->nblock; ++i) {
        const uint8_t *p = c->data + boff + i * 32;
        Block *b = &c->blocks[i];
        b->kind = nmmp_u32(p); b->addr = nmmp_u64(p + 8);
        b->size = nmmp_u64(p + 16); b->offset = nmmp_u64(p + 24);
        if ((i < 2 ? b->kind != i + 1 : (b->kind < 3 || b->kind > 4 || b->kind <= c->blocks[i - 1].kind)) ||
            nmmp_u32(p + 4) || b->offset != cursor || !b->size ||
            !range(cursor, b->size, c->size) || !range(b->addr, b->size, NMMP_LOADER_LIMIT)) return 0;
        if ((i == 0 && (b->size % 56 || b->size / 56 > 32)) ||
            (i == 1 && b->size % 16) || (i >= 2 && (b->size % 24 || b->size / 24 > MAX_RELOCS))) return 0;
        cursor += b->size;
        for (uint32_t j = 0; j < i; ++j)
            if (overlap(b->addr, b->size, c->blocks[j].addr, c->blocks[j].size)) return 0;
    }
    c->low = NMMP_LOADER_LIMIT;
    for (uint32_t i = 0; i < c->nseg; ++i) {
        const uint8_t *p = c->data + 64 + i * 56;
        Segment *s = &c->segments[i];
        s->addr = nmmp_u64(p); s->filesz = nmmp_u64(p + 8); s->memsz = nmmp_u64(p + 16);
        s->align = nmmp_u64(p + 24); s->flags = nmmp_u64(p + 32); s->offset = nmmp_u64(p + 40);
        if (!s->memsz || s->filesz > s->memsz || !range(s->addr, s->memsz, NMMP_LOADER_LIMIT) ||
            s->offset != cursor || nmmp_u64(p + 48) != s->filesz || !range(cursor, s->filesz, c->size) ||
            !s->align || s->align > c->page || (s->align & (s->align - 1)) ||
            (s->flags & ~7) || !(s->flags & 4) || (s->flags & 3) == 3) return 0;
        cursor += s->filesz;
        uint64_t start = down(s->addr, c->page), end = up(s->addr + s->memsz, c->page);
        if (start < c->low) c->low = start;
        if (end > c->high) c->high = end;
        for (uint32_t j = 0; j < i; ++j) {
            const Segment *t = &c->segments[j];
            if (overlap(s->addr, s->memsz, t->addr, t->memsz)) return 0;
            if (overlap(start, end - start, down(t->addr, c->page),
                        up(t->addr + t->memsz, c->page) - down(t->addr, c->page)) &&
                ((s->flags | t->flags) & 3) == 3) return 0;
        }
    }
    if (cursor != c->size || c->high - c->low > NMMP_LOADER_LIMIT) return 0;
    for (uint32_t i = 0; i < c->nblock; ++i) {
        Block *b = &c->blocks[i];
        uint8_t *p = (uint8_t *)at(c, b->addr, b->size);
        if (!p) return 0;
        for (uint64_t j = 0; j < b->size; ++j) if (p[j]) return 0;
        memcpy(p, c->data + b->offset, b->size);
    }
    return 1;
}

static int program_headers(Content *c) {
    const Block *b = &c->blocks[0];
    const uint8_t *p = c->data + b->offset;
    unsigned loads = 0, dynamics = 0, relros = 0, phdrs = 0;
    for (uint64_t i = 0; i < b->size; i += 56) {
        uint32_t type = nmmp_u32(p + i), flags = nmmp_u32(p + i + 4);
        uint64_t offset = nmmp_u64(p + i + 8), addr = nmmp_u64(p + i + 16);
        uint64_t filesz = nmmp_u64(p + i + 32), memsz = nmmp_u64(p + i + 40), align = nmmp_u64(p + i + 48);
        if (filesz > memsz || !range(addr, memsz, NMMP_LOADER_LIMIT)) return 0;
        switch (type) {
            case 0: break;
            case 1: {
                if (loads >= c->nseg) return 0;
                const Segment *s = &c->segments[loads++];
                if (s->addr != addr || s->filesz != filesz || s->memsz != memsz ||
                    s->align != align || s->flags != flags || offset % align != addr % align) return 0;
                break;
            }
            case 2:
                if (++dynamics != 1 || addr != c->blocks[1].addr || filesz != c->blocks[1].size) return 0;
                break;
            case 6:
                if (++phdrs != 1 || addr != b->addr || filesz != b->size) return 0;
                break;
            case 4:
                if (filesz && !at(c, addr, filesz)) return 0;
                if (filesz && c->note_range_count < 8u) {
                    c->note_ranges[c->note_range_count][0] = addr;
                    c->note_ranges[c->note_range_count][1] = filesz;
                    ++c->note_range_count;
                }
                break;
            case 0x6474e550:
                if (filesz && !at(c, addr, filesz)) return 0;
                break;
            case 0x6474e551: if (flags & 1) return 0; break;
            case 0x6474e552:
                if (++relros != 1 || !memsz) return 0;
                c->relro_addr = down(addr, c->page);
                c->relro_size = up(addr + memsz, c->page) - c->relro_addr;
                break;
            default: return 0;
        }
    }
    if (c->relro_size) {
        if (c->relro_addr < c->low || !range(c->relro_addr - c->low, c->relro_size, c->high - c->low)) return 0;
        for (uint64_t addr = c->relro_addr; addr < c->relro_addr + c->relro_size; addr += c->page) {
            int flags = page_flags(c, addr);
            if (!flags || (flags & 1)) return 0;
        }
    }
    return loads == c->nseg && dynamics == 1;
}

static int dynamic_table(Content *c) {
    const Block *b = &c->blocks[1];
    const uint8_t *p = c->data + b->offset;
    Dynamic *d = &c->dynamic;
    uint64_t seen[40] = {0};
    unsigned count = 0;
    int ended = 0;
    for (uint64_t i = 0; i < b->size; i += 16) {
        uint64_t tag = nmmp_u64(p + i), v = nmmp_u64(p + i + 8);
        if (!tag) { ended = 1; break; }
        if (tag != 1) {
            for (unsigned j = 0; j < count; ++j) if (seen[j] == tag) return 0;
            if (count == 40) return 0;
            seen[count++] = tag;
        }
        switch (tag) {
            case 1: if (d->needed_count == 5 || v > UINT32_MAX) return 0;
                d->needed[d->needed_count++] = (uint32_t)v; break;
            case 2: d->pltsz = v; break;
            case 3: if (!segment(c, v, 24, 0)) return 0; break;
            case 4: d->hash = v; break;
            case 5: d->strings = v; break;
            case 6: d->symbols = v; break;
            case 7: d->rela = v; break;
            case 8: d->relasz = v; break;
            case 9: case 11: if (v != 24) return 0; break;
            case 10: d->strsz = v; break;
            case 12: d->init = v; break;
            case 13: d->fini = v; break;
            case 14: if (v > UINT32_MAX) return 0; break;
            case 16: case 24: if (v) return 0; break;
            case 20: if (v != 7) return 0; break;
            case 21: if (v) return 0; break;
            case 23: d->jmprel = v; break;
            case 25: d->init_array = v; break;
            case 26: d->fini_array = v; break;
            case 27: d->init_size = v; break;
            case 28: d->fini_size = v; break;
            case 30: if (v & ~UINT64_C(10)) return 0; break;
            case 0x6ffffff9: if (v > MAX_RELOCS) return 0; break;
            case 0x6ffffffb: if (v & ~UINT64_C(1)) return 0; break;
            case 0x6ffffff0: d->versym = v; break;
            case 0x6ffffffe: d->verneed = v; break;
            case 0x6fffffff: d->vercount = v; break;
            default: return 0;
        }
    }
    if (!ended || !d->strsz || d->strsz > NMMP_LOADER_LIMIT || !at(c, d->strings, d->strsz) ||
        *at(c, d->strings, 1) || !at(c, d->symbols, c->nsym * 24)) return 0;
    const uint8_t *hash = at(c, d->hash, 8);
    if (!hash || !nmmp_u32(hash) || nmmp_u32(hash) > MAX_SYMBOLS || nmmp_u32(hash + 4) != c->nsym) return 0;
    uint32_t words = nmmp_u32(hash) + c->nsym;
    c->hash_size = 8u + (uint64_t)words * 4u;
    hash = at(c, d->hash + 8, (uint64_t)words * 4);
    if (!hash) return 0;
    for (uint32_t i = 0; i < words; ++i) if (nmmp_u32(hash + i * 4) >= c->nsym) return 0;
    /* No hash-chain traversal is needed: entry and import indices are explicit. */
    uint64_t addresses[2] = {d->rela, d->jmprel}, sizes[2] = {d->relasz, d->pltsz};
    for (unsigned i = 0; i < 2; ++i) {
        if (!!addresses[i] != !!sizes[i] || sizes[i] % 24 || sizes[i] / 24 > MAX_RELOCS) return 0;
        const Block *found = NULL;
        for (uint32_t j = 0; j < c->nblock; ++j) if (c->blocks[j].kind == i + 3) found = &c->blocks[j];
        if (!!found != !!sizes[i] || (found && (found->addr != addresses[i] || found->size != sizes[i]))) return 0;
    }
    uint64_t arrays[2] = {d->init_array, d->fini_array}, lengths[2] = {d->init_size, d->fini_size};
    for (unsigned i = 0; i < 2; ++i)
        if (!!arrays[i] != !!lengths[i] || arrays[i] % 8 || lengths[i] % 8 || lengths[i] > 8192 ||
            (lengths[i] && !at(c, arrays[i], lengths[i]))) return 0;
    if ((d->init && !executable(c, d->init)) || (d->fini && !executable(c, d->fini))) return 0;
    for (uint32_t i = 0; i < d->needed_count; ++i) {
        if (!public_library(string_at(c, d->needed[i]))) return 0;
        for (uint32_t j = 0; j < i; ++j)
            if (!strcmp(string_at(c, d->needed[i]), string_at(c, d->needed[j]))) return 0;
    }
    return 1;
}

static uint32_t version_hash(const char *name) {
    uint32_t hash = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p) {
        hash = (hash << 4) + *p;
        uint32_t high = hash & 0xf0000000U;
        hash ^= high >> 24;
        hash &= ~high;
    }
    return hash;
}

static int versions(Content *c) {
    Dynamic *d = &c->dynamic;
    if (!d->versym && !d->verneed && !d->vercount) return 1;
    if (!d->versym || !d->verneed || !d->vercount || d->vercount > 5 ||
        !at(c, d->versym, c->nsym * 2)) return 0;
    uint64_t cursor = d->verneed, ranges[326][2];
    unsigned nranges = 0;
    ranges[nranges][0] = d->versym; ranges[nranges++][1] = c->nsym * 2;
    for (uint64_t i = 0; i < d->vercount; ++i) {
        const uint8_t *p = at(c, cursor, 16);
        if (!p) return 0;
        uint32_t count = nmmp_u32(p) >> 16, provider = nmmp_u32(p + 4);
        uint32_t aux = nmmp_u32(p + 8), next = nmmp_u32(p + 12);
        if ((nmmp_u32(p) & 65535) != 1 || !count || count > 64 || aux < 16 || aux % 4) return 0;
        int found = 0;
        for (uint32_t k = 0; k < d->needed_count; ++k)
            if (string_at(c, provider) && !strcmp(string_at(c, provider), string_at(c, d->needed[k]))) found = 1;
        if (!found) return 0;
        ranges[nranges][0] = cursor; ranges[nranges++][1] = 16;
        uint64_t a = cursor + aux;
        for (uint32_t j = 0; j < count; ++j) {
            p = at(c, a, 16);
            if (!p) return 0;
            uint32_t value = nmmp_u32(p), index = nmmp_u32(p + 4) >> 16;
            uint32_t name = nmmp_u32(p + 8), link = nmmp_u32(p + 12);
            const char *text = string_at(c, name);
            if ((nmmp_u32(p + 4) & 65535) || index < 2 || index >= 256 ||
                c->version_names[index] || !name || !text || version_hash(text) != value) return 0;
            c->version_names[index] = name;
            c->version_providers[index] = provider;
            ranges[nranges][0] = a; ranges[nranges++][1] = 16;
            if (j + 1 == count ? link != 0 : link < 16 || link % 4) return 0;
            a += link;
        }
        if (i + 1 == d->vercount ? next != 0 : next < 16 || next % 4) return 0;
        cursor += next;
    }
    for (unsigned i = 0; i < nranges; ++i) for (unsigned j = 0; j < i; ++j)
        if (overlap(ranges[i][0], ranges[i][1], ranges[j][0], ranges[j][1])) return 0;
    c->ver_range_count = nranges;
    memcpy(c->ver_ranges, ranges, nranges * sizeof(ranges[0]));
    return 1;
}

static int symbols(Content *c) {
    const uint8_t *syms = at(c, c->dynamic.symbols, c->nsym * 24);
    for (unsigned j = 0; j < 24; ++j) if (syms[j]) return 0;
    const uint8_t *version = c->dynamic.versym ? at(c, c->dynamic.versym, c->nsym * 2) : NULL;
    if (version && (version[0] || version[1])) return 0;
    uint32_t imports = 0;
    for (uint32_t i = 1; i < c->nsym; ++i) {
        const uint8_t *s = syms + i * 24;
        unsigned bind = s[4] >> 4, type = s[4] & 15, shndx = s[6] | (unsigned)s[7] << 8;
        uint64_t addr = nmmp_u64(s + 8), size = nmmp_u64(s + 16);
        unsigned ver = version ? (unsigned)version[i * 2] | (unsigned)version[i * 2 + 1] << 8 : 1;
        if (bind > 2 || type > 2 || (s[5] & ~3) || shndx >= 0xff00 || !string_at(c, nmmp_u32(s))) return 0;
        if (!ver || ver >= 256 || (ver > 1 && !c->version_names[ver])) return 0;
        if (shndx) {
            if (ver != 1 || !segment(c, addr, size ? size : 1, 0)) return 0;
        } else {
            if (imports >= c->nimport || !bind || addr || size) return 0;
            const uint8_t *m = c->imports + imports++ * 20;
            if (nmmp_u32(m) != i || nmmp_u32(m + 8) != c->version_names[ver] ||
                nmmp_u32(m + 12) != bind || nmmp_u32(m + 16) != type) return 0;
            int found = 0;
            for (uint32_t k = 0; k < c->dynamic.needed_count; ++k)
                if (nmmp_u32(m + 4) == c->dynamic.needed[k]) found = 1;
            if (!found) return 0;
            if (ver > 1 && strcmp(string_at(c, nmmp_u32(m + 4)), string_at(c, c->version_providers[ver]))) return 0;
        }
    }
    static const volatile uint8_t kBootstrapSym[] = {
            0x28,0x2f,0x34,0x2e,0x33,0x37,0x3f,0x05,0x33,0x34,0x34,0x3f,0x28,0x05,0x38,0x35,
            0x35,0x2e,0x29,0x2e,0x28,0x3b,0x2a,0x05,0x2c,0x6b
    };
    const uint8_t *entry = syms + c->entry * 24;
    return imports == c->nimport && entry[4] == 18 && entry[5] == 0 && (entry[6] || entry[7]) &&
           eq_xor(string_at(c, nmmp_u32(entry)), kBootstrapSym, sizeof(kBootstrapSym)) &&
           executable(c, nmmp_u64(entry + 8));
}

static uint32_t critical_import(const char *name) {
    /* XOR 0x5a: open, open64, openat, openat64, pthread_create, mprotect, mmap,
       dlopen, dlsym, dl_iterate_phdr, __system_property_get, clock_gettime */
    static const volatile uint8_t kCrit1[]  = {0x35,0x2a,0x3f,0x34};
    static const volatile uint8_t kCrit2[]  = {0x35,0x2a,0x3f,0x34,0x6c,0x6e};
    static const volatile uint8_t kCrit3[]  = {0x35,0x2a,0x3f,0x34,0x3b,0x2e};
    static const volatile uint8_t kCrit4[]  = {0x35,0x2a,0x3f,0x34,0x3b,0x2e,0x6c,0x6e};
    static const volatile uint8_t kCrit5[]  = {0x2a,0x2e,0x32,0x28,0x3f,0x3b,0x3e,0x05,0x39,0x28,0x3f,0x3b,0x2e,0x3f};
    static const volatile uint8_t kCrit6[]  = {0x37,0x2a,0x28,0x35,0x2e,0x3f,0x39,0x2e};
    static const volatile uint8_t kCrit7[]  = {0x37,0x37,0x3b,0x2a};
    static const volatile uint8_t kCrit8[]  = {0x3e,0x36,0x35,0x2a,0x3f,0x34};
    static const volatile uint8_t kCrit9[]  = {0x3e,0x36,0x29,0x23,0x37};
    static const volatile uint8_t kCrit10[] = {0x3e,0x36,0x05,0x33,0x2e,0x3f,0x28,0x3b,0x2e,0x3f,0x05,0x2a,0x32,0x3e,0x28};
    static const volatile uint8_t kCrit11[] = {0x05,0x05,0x29,0x23,0x29,0x2e,0x3f,0x37,0x05,0x2a,0x28,0x35,0x2a,0x3f,0x28,0x2e,0x23,0x05,0x3d,0x3f,0x2e};
    static const volatile uint8_t kCrit12[] = {0x39,0x36,0x35,0x39,0x31,0x05,0x3d,0x3f,0x2e,0x2e,0x33,0x37,0x3f};
    static const struct { const volatile uint8_t *bytes; size_t len; } kCrits[] = {
        {kCrit1, sizeof(kCrit1)}, {kCrit2, sizeof(kCrit2)},
        {kCrit3, sizeof(kCrit3)}, {kCrit4, sizeof(kCrit4)},
        {kCrit5, sizeof(kCrit5)}, {kCrit6, sizeof(kCrit6)},
        {kCrit7, sizeof(kCrit7)}, {kCrit8, sizeof(kCrit8)},
        {kCrit9, sizeof(kCrit9)}, {kCrit10, sizeof(kCrit10)},
        {kCrit11, sizeof(kCrit11)}, {kCrit12, sizeof(kCrit12)}
    };
    if (!name) return 0;
    for (uint32_t i = 0; i < (uint32_t)(sizeof(kCrits) / sizeof(kCrits[0])); ++i) {
        if (eq_xor(name, kCrits[i].bytes, kCrits[i].len)) return i + 1u;
    }
    return 0;
}

static void wipe_mapped_metadata_range(const Content *c, const NmmpModule *m,
                                       uint64_t vaddr, uint64_t size) {
    if (!size) return;
    const Segment *s = segment(c, vaddr, size, 1);
    /* Only wipe non-executable segments so authenticated code shards stay intact. */
    if (!s || (s->flags & 1)) return;
    volatile uint8_t *dst = (volatile uint8_t *)(m->bias + vaddr);
    for (uint64_t i = 0; i < size; ++i) dst[i] = 0;
}

static void wipe_mapped_elf_metadata(const Content *c, const NmmpModule *m) {
    /* Erase ELF64 header at vaddr 0 (non-exec PF_R segment on Android lld). */
    wipe_mapped_metadata_range(c, m, 0, 64u);
    for (uint32_t i = 0; i < c->nblock; ++i) {
        wipe_mapped_metadata_range(c, m, c->blocks[i].addr, c->blocks[i].size);
    }
    wipe_mapped_metadata_range(c, m, c->dynamic.symbols, (uint64_t)c->nsym * 24u);
    wipe_mapped_metadata_range(c, m, c->dynamic.strings, c->dynamic.strsz);
    wipe_mapped_metadata_range(c, m, c->dynamic.hash, c->hash_size);
    for (unsigned i = 0; i < c->ver_range_count; ++i) {
        wipe_mapped_metadata_range(c, m, c->ver_ranges[i][0], c->ver_ranges[i][1]);
    }
    for (unsigned i = 0; i < c->note_range_count; ++i) {
        wipe_mapped_metadata_range(c, m, c->note_ranges[i][0], c->note_ranges[i][1]);
    }
}

static int relocation_table(Content *c, uint64_t addr, uint64_t size, NmmpModule *m, const uintptr_t *resolved) {
    const uint8_t *p = size ? at(c, addr, size) : NULL;
    if (size && !p) return 0;
    for (uint64_t i = 0; i < size; i += 24) {
        uint64_t target = nmmp_u64(p + i), info = nmmp_u64(p + i + 8), a = nmmp_u64(p + i + 16);
        uint32_t type = (uint32_t)info, sym = (uint32_t)(info >> 32);
        if (sym >= c->nsym || (type != 0 && type != 257 && type != 1025 && type != 1026 && type != 1027)) return 0;
        if (!type) continue;
        const Segment *s = segment(c, target, 8, 0);
        if (!s || !(s->flags & 2) || (s->flags & 1) || (target & 7)) return 0;
        if (type == 1027 && (sym || a >= NMMP_LOADER_LIMIT || !segment(c, a, 1, 0))) return 0;
        if (m) {
            uintptr_t base = type == 1027 ? m->bias : resolved[sym], value;
            if (a <= INT64_MAX) {
                if (base > UINTPTR_MAX - a) return 0;
                value = base + a;
            } else {
                uint64_t magnitude = (~a) + 1;
                if (base < magnitude) return 0;
                value = base - magnitude;
            }
            memcpy((void *)(m->bias + target), &value, sizeof(value));
            if (type == 1025 || type == 1026) {
                const uint8_t *symbol = at(c, c->dynamic.symbols + (uint64_t)sym * 24, 24);
                const uint32_t id = symbol && !symbol[6] && !symbol[7]
                        ? critical_import(string_at(c, nmmp_u32(symbol))) : 0;
                if (id) {
                    if (m->import_slot_count == NMMP_PRIVATE_MAX_IMPORT_SLOTS) return 0;
                    m->import_slots[m->import_slot_count++] = (NmmpImportSlot){m->bias + target, value, id, 0};
                }
            }
        }
    }
    return 1;
}

static int page_flags(const Content *c, uint64_t addr) {
    int flags = 0;
    for (uint32_t i = 0; i < c->nseg; ++i) {
        const Segment *s = &c->segments[i];
        if (overlap(addr, c->page, s->addr, s->memsz)) flags |= (int)s->flags;
    }
    return flags;
}

void nmmp_discard_image(NmmpModule *m) {
    if (!m || m->constructing) return;
    if (m->mapping) nmmp_loader_munmap(m->mapping, m->size);
    for (uint32_t i = m->dependency_count; i; --i) dlclose(m->dependencies[i - 1]);
    free(m);
}

int nmmp_map_image(uint8_t *decoded, size_t size, NmmpModule **out) {
    *out = NULL;
    Content c = {0};
    c.data = decoded; c.size = size;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > NMMP_LOADER_LIMIT || (page & (page - 1))) return -1;
    c.page = (size_t)page;
    if (!decoded || !tables(&c) || !program_headers(&c) || !dynamic_table(&c) || !versions(&c) || !symbols(&c) ||
        !relocation_table(&c, c.dynamic.rela, c.dynamic.relasz, NULL, NULL) ||
        !relocation_table(&c, c.dynamic.jmprel, c.dynamic.pltsz, NULL, NULL)) return -1;
    /* Reject duplicate relocation targets in linear space (1 bit per 8-byte slot). */
    const size_t target_bits = (size_t)((c.high - c.low) / 8 + 1);
    const size_t targets_bytes = (target_bits + 7) / 8;
    uint8_t *targets = nmmp_loader_mmap(NULL, targets_bytes, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (targets == MAP_FAILED) return -2;
    uint64_t ra[2] = {c.dynamic.rela, c.dynamic.jmprel}, rz[2] = {c.dynamic.relasz, c.dynamic.pltsz};
    for (unsigned t = 0; t < 2; ++t) for (uint64_t i = 0; i < rz[t]; i += 24) {
        const uint8_t *r = at(&c, ra[t] + i, 24);
        if (!nmmp_u32(r + 8)) continue;
        size_t index = (size_t)((nmmp_u64(r) - c.low) / 8);
        const uint8_t mask = (uint8_t)(1u << (index & 7u));
        if (targets[index >> 3] & mask) { nmmp_loader_munmap(targets, targets_bytes); return -1; }
        targets[index >> 3] |= mask;
    }
    nmmp_loader_munmap(targets, targets_bytes);
    typedef struct {
        char expected_path[5][PATH_MAX];
        char verified_fname[5][PATH_MAX];
        char actual_path[PATH_MAX];
        struct stat expected_stat[5];
        int identity_ready[5];
    } DepIdentityCache;
    NmmpModule *m = calloc(1, sizeof(*m));
    const size_t resolved_bytes = (size_t)c.nsym * sizeof(uintptr_t);
    uintptr_t *resolved = nmmp_loader_mmap(NULL, resolved_bytes, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    DepIdentityCache *dep_cache = nmmp_loader_mmap(NULL, sizeof(DepIdentityCache), PROT_READ | PROT_WRITE,
                                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!m || resolved == MAP_FAILED || dep_cache == MAP_FAILED) {
        free(m);
        if (resolved != MAP_FAILED) nmmp_loader_munmap(resolved, resolved_bytes);
        if (dep_cache != MAP_FAILED) nmmp_loader_munmap(dep_cache, sizeof(DepIdentityCache));
        return -2;
    }
    m->size = (size_t)(c.high - c.low);
    void *mapping = nmmp_loader_mmap(NULL, m->size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) goto failed;
    m->mapping = mapping;
    if ((uintptr_t)mapping < c.low) goto failed;
    m->bias = (uintptr_t)mapping - c.low;
    /* Only LOAD-owned pages become writable; coalesce contiguous page runs. */
    for (uint64_t addr = c.low; addr < c.high;) {
        if (!page_flags(&c, addr)) {
            addr += c.page;
            continue;
        }
        uint64_t run_start = addr;
        addr += c.page;
        while (addr < c.high && page_flags(&c, addr)) addr += c.page;
        if (nmmp_loader_mprotect((void *)(m->bias + run_start), (size_t)(addr - run_start), PROT_READ | PROT_WRITE)) goto failed;
    }
    for (uint32_t i = 0; i < c.nseg; ++i) {
        const Segment *s = &c.segments[i];
        memcpy((void *)(m->bias + s->addr), decoded + s->offset, (size_t)s->filesz);
        m->segments[i] = (NmmpImageSegment){m->bias + s->addr, (size_t)s->filesz,
                                          (size_t)s->memsz, (uint32_t)s->flags, 0};
        /* The caller authenticated decoded before mapping. Executable ranges
           cannot contain relocation targets (enforced by relocation_table). */
        if (s->flags & NMMP_IMAGE_EXEC) for (uint32_t shard = 0; shard < NMMP_EXECUTABLE_SHARD_COUNT; ++shard) {
            size_t shard_offset, shard_length;
            if (!nmmpExecutableShardRange((size_t)s->filesz, shard, &shard_offset, &shard_length)) goto failed;
            nmmpSha256(decoded + s->offset + shard_offset, shard_length,
                       m->segments[i].executable_digests[shard]);
        }
        /* Anonymous pages already zero BSS, including tails sharing LOAD pages. */
    }
    m->segment_count = c.nseg;
    /* Cache canonical path/stat per public dependency (max 5) on heap to avoid large stack frames and O(imports) syscalls. */
    static const volatile uint8_t kSysLib64Fmt[] = {
            0x75,0x29,0x23,0x29,0x2e,0x3f,0x37,0x75,0x36,0x33,0x38,0x6c,0x6e,0x75,0x7f,0x29
    };
    char libFmt[sizeof(kSysLib64Fmt) + 1];
    decode_xor(kSysLib64Fmt, sizeof(kSysLib64Fmt), libFmt);
    for (uint32_t i = 0; i < c.dynamic.needed_count; ++i) {
        char path[64];
        snprintf(path, sizeof(path), libFmt, string_at(&c, c.dynamic.needed[i]));
        void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        if (!handle) { memset(libFmt, 0, sizeof(libFmt)); memset(path, 0, sizeof(path)); goto failed; }
        m->dependencies[m->dependency_count++] = handle;
        dep_cache->verified_fname[i][0] = '\0';
        if (realpath(path, dep_cache->expected_path[i]) && !stat(path, &dep_cache->expected_stat[i])
                && S_ISREG(dep_cache->expected_stat[i].st_mode)) {
            dep_cache->identity_ready[i] = 1;
        }
        memset(path, 0, sizeof(path));
    }
    memset(libFmt, 0, sizeof(libFmt));
    const uint8_t *syms = at(&c, c.dynamic.symbols, c.nsym * 24);
    for (uint32_t i = 1; i < c.nsym; ++i) {
        const uint8_t *s = syms + i * 24;
        if (s[6] || s[7]) resolved[i] = m->bias + nmmp_u64(s + 8);
    }
    for (uint32_t i = 0; i < c.nimport; ++i) {
        const uint8_t *p = c.imports + i * 20;
        uint32_t sym = nmmp_u32(p), dep = nmmp_u32(p + 4);
        void *handle = NULL;
        uint32_t dep_index = 0;
        for (uint32_t j = 0; j < c.dynamic.needed_count; ++j)
            if (c.dynamic.needed[j] == dep) { handle = m->dependencies[j]; dep_index = j; break; }
        const char *name = string_at(&c, nmmp_u32(syms + sym * 24));
        dlerror();
        void *value = dlsym(handle, name);
        const char *error = dlerror();
        if ((error || !value) && nmmp_u32(p + 12) != 2) goto failed;
        int missing = error || !value;
        if (nmmp_u32(p + 8)) {
            dlerror();
            void *versioned = dlvsym(handle, name, string_at(&c, nmmp_u32(p + 8)));
            const char *version_error = dlerror();
            if (missing ? (!version_error || versioned) : (version_error || versioned != value)) goto failed;
        }
        if (!missing) {
            Dl_info identity;
            if (!dladdr(value, &identity) || !identity.dli_fname || !dep_cache->identity_ready[dep_index]) goto failed;
            if (!dep_cache->verified_fname[dep_index][0]
                    || strcmp(identity.dli_fname, dep_cache->verified_fname[dep_index])) {
                struct stat actual_stat;
                if (!realpath(identity.dli_fname, dep_cache->actual_path)
                        || strcmp(dep_cache->actual_path, dep_cache->expected_path[dep_index])
                        || stat(dep_cache->actual_path, &actual_stat)
                        || !S_ISREG(actual_stat.st_mode)
                        || actual_stat.st_dev != dep_cache->expected_stat[dep_index].st_dev
                        || actual_stat.st_ino != dep_cache->expected_stat[dep_index].st_ino) goto failed;
                const size_t fname_len = strlen(identity.dli_fname);
                if (fname_len < sizeof(dep_cache->verified_fname[dep_index])) {
                    memcpy(dep_cache->verified_fname[dep_index], identity.dli_fname, fname_len + 1);
                }
            }
        }
        /* Unresolved weak S=0; addend checks are identical for all supported S+A relocations. */
        resolved[sym] = missing ? 0 : (uintptr_t)value;
    }
    nmmp_loader_munmap(dep_cache, sizeof(DepIdentityCache));
    dep_cache = NULL;
    if (!relocation_table(&c, c.dynamic.rela, c.dynamic.relasz, m, resolved) ||
        !relocation_table(&c, c.dynamic.jmprel, c.dynamic.pltsz, m, resolved)) goto failed;
    m->bootstrap = (void *)resolved[c.entry];
    m->init = c.dynamic.init ? (void (*)(void))(m->bias + c.dynamic.init) : NULL;
    m->init_array = c.dynamic.init_size ? (uintptr_t *)(m->bias + c.dynamic.init_array) : NULL;
    m->init_count = (size_t)(c.dynamic.init_size / 8);
    for (size_t i = 0; i < m->init_count; ++i) {
        uintptr_t f = m->init_array[i];
        if (f && f != UINTPTR_MAX && (f < m->bias || !executable(&c, f - m->bias))) goto failed;
    }
    for (uint32_t i = 0; i < c.nseg; ++i) {
        const Segment *s = &c.segments[i];
        if (s->flags & 1) __builtin___clear_cache((char *)(m->bias + s->addr), (char *)(m->bias + s->addr + s->memsz));
    }
    /* Erase ELF dynamic metadata (PHDR/DYNAMIC/RELA/JMPREL/.dynsym/.dynstr/.hash/versions)
       in mapped non-executable pages before mprotect seals them PROT_READ. */
    wipe_mapped_elf_metadata(&c, m);
    /* Reclaim completely zeroed read-only pages (such as wiped ELF metadata pages)
       so they consume 0 Private Dirty RAM while still reading back as zeros. */
    for (uint64_t addr = c.low; addr < c.high; addr += c.page) {
        int flags = page_flags(&c, addr);
        if ((flags & 7) != 4 || overlap(addr, c.page, c.relro_addr, c.relro_size)) continue;
        const uint64_t *words = (const uint64_t *)(m->bias + addr);
        const size_t nwords = c.page / sizeof(uint64_t);
        uint64_t acc = 0;
        for (size_t w = 0; w < nwords; ++w) {
            acc |= words[w];
            if (acc) break;
        }
        if (!acc) (void)nmmp_loader_madvise((void *)(m->bias + addr), c.page, MADV_DONTNEED);
    }
    /* Apply final page protections (including RELRO), coalescing contiguous equal-prot runs. */
    for (uint64_t addr = c.low; addr < c.high;) {
        int flags = page_flags(&c, addr);
        int run_prot = (flags & 4 ? PROT_READ : 0) | (flags & 2 ? PROT_WRITE : 0) | (flags & 1 ? PROT_EXEC : 0);
        if (overlap(addr, c.page, c.relro_addr, c.relro_size)) {
            if (!flags || (flags & 1)) goto failed;
            run_prot &= ~PROT_WRITE;
        }
        uint64_t run_start = addr;
        addr += c.page;
        while (addr < c.high) {
            int next_flags = page_flags(&c, addr);
            int next_prot = (next_flags & 4 ? PROT_READ : 0) | (next_flags & 2 ? PROT_WRITE : 0) | (next_flags & 1 ? PROT_EXEC : 0);
            if (overlap(addr, c.page, c.relro_addr, c.relro_size)) {
                if (!next_flags || (next_flags & 1)) goto failed;
                next_prot &= ~PROT_WRITE;
            }
            if (next_prot != run_prot) break;
            addr += c.page;
        }
        if (nmmp_loader_mprotect((void *)(m->bias + run_start), (size_t)(addr - run_start), run_prot)) goto failed;
    }
    if (dep_cache) nmmp_loader_munmap(dep_cache, sizeof(DepIdentityCache));
    nmmp_loader_munmap(resolved, resolved_bytes);
    *out = m;
    return 0;
failed:
    if (dep_cache) nmmp_loader_munmap(dep_cache, sizeof(DepIdentityCache));
    nmmp_loader_munmap(resolved, resolved_bytes);
    nmmp_discard_image(m);
    return -3;
}

int nmmp_run_constructors(NmmpModule *m) {
    if (!m || m->constructing) return -1;
    m->constructing = 1;
    if (m->init) m->init();
    for (size_t i = 0; i < m->init_count; ++i)
        if (m->init_array[i] && m->init_array[i] != UINTPTR_MAX) ((void (*)(void))m->init_array[i])();
    return 0;
}
void *nmmp_bootstrap_address(const NmmpModule *m) { return m ? m->bootstrap : NULL; }
uintptr_t nmmp_image_bias(const NmmpModule *m) { return m ? m->bias : 0; }
const void *nmmp_image_start(const NmmpModule *m) { return m ? m->mapping : NULL; }
size_t nmmp_image_size(const NmmpModule *m) { return m ? m->size : 0; }
const NmmpImageSegment *nmmp_image_segments(const NmmpModule *m, size_t *count) {
    if (!count) return NULL;
    *count = m ? m->segment_count : 0;
    return m ? m->segments : NULL;
}
const NmmpImportSlot *nmmp_import_slots(const NmmpModule *m, size_t *count) {
    if (!count) return NULL;
    *count = m ? m->import_slot_count : 0;
    return m ? m->import_slots : NULL;
}
