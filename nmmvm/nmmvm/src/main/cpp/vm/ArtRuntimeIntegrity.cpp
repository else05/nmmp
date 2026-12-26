#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ArtRuntimeIntegrity.h"
#include "Arm64Syscall.h"
#include "ProcessMaps.h"
#include "ProcessMemory.h"
#include "CheckLog.h"
#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>
#include <cerrno>
#if defined(__ANDROID__)
#include <android/api-level.h>
#endif

namespace {
static int64_t signedBits(uint32_t value, unsigned bits) {
    const int64_t sign = INT64_C(1) << (bits - 1);
    return (static_cast<int64_t>(value) ^ sign) - sign;
}
static bool addOffset(uintptr_t address, int64_t offset, uintptr_t *out) {
    if (offset >= 0) {
        if (static_cast<uint64_t>(offset) > UINTPTR_MAX - address) return false;
        *out = address + static_cast<uintptr_t>(offset);
    } else {
        const uint64_t magnitude = static_cast<uint64_t>(-offset);
        if (magnitude > address) return false;
        *out = address - magnitude;
    }
    return true;
}

#if defined(__ANDROID__) && defined(__aarch64__)
static bool range(uint64_t offset, uint64_t count, size_t size) {
    return offset <= size && count <= size - offset;
}
static void decodeXorArt(const volatile uint8_t *encoded, size_t size, char *out) {
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<char>(encoded[i] ^ 0x5a);
    out[size] = '\0';
}
// XOR 0x5a: "/system/lib64/libart.so"
static const volatile uint8_t kEncodedLibArtPath[] = {
    0x75,0x29,0x23,0x29,0x2e,0x3f,0x37,0x75,0x36,0x33,0x38,0x6c,0x6e,0x75,0x36,0x33,0x38,0x3b,0x28,0x2e,0x74,0x29,0x35
};
// XOR 0x5a: art_quick_generic_jni_trampoline, art_quick_to_interpreter_bridge, art_quick_resolution_trampoline
static const volatile uint8_t kEncodedTramp0[] = {
    0x3b,0x28,0x2e,0x05,0x2b,0x2f,0x33,0x39,0x31,0x05,0x3d,0x3f,0x34,0x3f,0x28,0x33,0x39,0x05,0x30,0x34,0x33,0x05,0x2e,0x28,0x3b,0x37,0x2a,0x35,0x36,0x33,0x34,0x3f
};
static const volatile uint8_t kEncodedTramp1[] = {
    0x3b,0x28,0x2e,0x05,0x2b,0x2f,0x33,0x39,0x31,0x05,0x2e,0x35,0x05,0x33,0x34,0x2e,0x3f,0x28,0x2a,0x28,0x3f,0x2e,0x3f,0x28,0x05,0x38,0x28,0x33,0x3e,0x3d,0x3f
};
static const volatile uint8_t kEncodedTramp2[] = {
    0x3b,0x28,0x2e,0x05,0x2b,0x2f,0x33,0x39,0x31,0x05,0x28,0x3f,0x29,0x35,0x36,0x2f,0x2e,0x33,0x35,0x34,0x05,0x2e,0x28,0x3b,0x37,0x2a,0x35,0x36,0x33,0x34,0x3f
};
struct EncodedArtSymbol { const volatile uint8_t *bytes; size_t size; };
static const EncodedArtSymbol kEncodedTrampolines[3] = {
    {kEncodedTramp0, sizeof(kEncodedTramp0)},
    {kEncodedTramp1, sizeof(kEncodedTramp1)},
    {kEncodedTramp2, sizeof(kEncodedTramp2)}
};
// XOR 0x5a: "_ZN3art3Dbg15gDebuggerActiveE"
static const volatile uint8_t kEncodedDebuggerActive[] = {
    0x05,0x00,0x14,0x69,0x3b,0x28,0x2e,0x69,0x1e,0x38,0x3d,0x6b,0x6f,0x3d,0x1e,0x3f,
    0x38,0x2f,0x3d,0x3d,0x3f,0x28,0x1b,0x39,0x2e,0x33,0x2c,0x3f,0x1f
};

struct TrampolineBaseline {
    bool valid;
    uintptr_t address;
    uint8_t original[32];
};

struct ArtRuntimeBaselineCache {
    bool initialized;
    TrampolineBaseline points[3];
    bool debuggerActiveValid;
    uintptr_t debuggerActiveAddress;
};

static pthread_mutex_t gArtBaselineLock = PTHREAD_MUTEX_INITIALIZER;
static ArtRuntimeBaselineCache gArtBaseline = {};

// Single-pass symbol table lookup for all 3 trampoline symbols + gDebuggerActive.
static void findArtSymbols(const uint8_t *file, size_t size, const Elf64_Ehdr &header,
                           Elf64_Sym out[3], bool found[3],
                           Elf64_Sym *dbgSym, bool *dbgFound) {
    for (unsigned k = 0; k < 3; ++k) found[k] = false;
    *dbgFound = false;
    if (header.e_shentsize != sizeof(Elf64_Shdr) || !header.e_shnum
            || !range(header.e_shoff, uint64_t(header.e_shnum) * sizeof(Elf64_Shdr), size)) return;
    char names[3][40];
    for (unsigned k = 0; k < 3; ++k) {
        decodeXorArt(kEncodedTrampolines[k].bytes, kEncodedTrampolines[k].size, names[k]);
    }
    char dbgName[sizeof(kEncodedDebuggerActive) + 1];
    decodeXorArt(kEncodedDebuggerActive, sizeof(kEncodedDebuggerActive), dbgName);
    unsigned remaining = 4;
    for (unsigned i = 0; i < header.e_shnum && remaining; ++i) {
        Elf64_Shdr section;
        memcpy(&section, file + header.e_shoff + i * sizeof(section), sizeof(section));
        if (section.sh_type != SHT_DYNSYM && section.sh_type != SHT_SYMTAB) continue;
        if (section.sh_entsize != sizeof(Elf64_Sym) || section.sh_link >= header.e_shnum
                || section.sh_size % sizeof(Elf64_Sym) || !range(section.sh_offset, section.sh_size, size)) continue;
        Elf64_Shdr strings;
        memcpy(&strings, file + header.e_shoff + section.sh_link * sizeof(strings), sizeof(strings));
        if (strings.sh_type != SHT_STRTAB || !range(strings.sh_offset, strings.sh_size, size)) continue;
        for (uint64_t offset = 0; offset < section.sh_size && remaining; offset += sizeof(Elf64_Sym)) {
            Elf64_Sym entry;
            memcpy(&entry, file + section.sh_offset + offset, sizeof(entry));
            if (entry.st_shndx == SHN_UNDEF || entry.st_name >= strings.sh_size) continue;
            const char *text = reinterpret_cast<const char *>(file + strings.sh_offset + entry.st_name);
            if (!memchr(text, 0, strings.sh_size - entry.st_name)) continue;
            if (!*dbgFound && entry.st_size >= 1 && !strcmp(text, dbgName)) {
                *dbgSym = entry;
                *dbgFound = true;
                --remaining;
                continue;
            }
            if (entry.st_size < 32) continue;
            for (unsigned k = 0; k < 3; ++k) {
                if (!found[k] && !strcmp(text, names[k])) {
                    out[k] = entry;
                    found[k] = true;
                    --remaining;
                    break;
                }
            }
        }
    }
    memset(names, 0, sizeof(names));
    memset(dbgName, 0, sizeof(dbgName));
}

static void initBaselineLocked(const NmmpMapsSnapshot *callerMaps) {
    if (gArtBaseline.initialized) return;
    const int api = android_get_device_api_level();
    if (api != 26 && api != 27) {
        gArtBaseline.initialized = true;
        return;
    }
    char libArtPath[sizeof(kEncodedLibArtPath) + 1];
    decodeXorArt(kEncodedLibArtPath, sizeof(kEncodedLibArtPath), libArtPath);
    const long fdLong = nmmpRawOpenAt(AT_FDCWD, libArtPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0);
    if (fdLong < 0) {
        memset(libArtPath, 0, sizeof(libArtPath));
        return;
    }
    const int fd = static_cast<int>(fdLong);
    struct stat statbuf = {};
    if (nmmpRawFstat(fd, &statbuf) || !S_ISREG(statbuf.st_mode) || statbuf.st_size < sizeof(Elf64_Ehdr)
            || statbuf.st_size > 64 * 1024 * 1024) {
        nmmpRawClose(fd);
        memset(libArtPath, 0, sizeof(libArtPath));
        gArtBaseline.initialized = true;
        return;
    }
    const size_t size = static_cast<size_t>(statbuf.st_size);
    const auto *file = static_cast<const uint8_t *>(mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0));
    nmmpRawClose(fd);
    if (file == MAP_FAILED) {
        memset(libArtPath, 0, sizeof(libArtPath));
        return;
    }

    NmmpMapsSnapshot *ownedMaps = nullptr;
    const NmmpMapsSnapshot *maps = (callerMaps && callerMaps->status == NMMP_MAPS_COMPLETE)
            ? callerMaps : nullptr;
    if (!maps) {
        ownedMaps = static_cast<NmmpMapsSnapshot *>(malloc(sizeof(NmmpMapsSnapshot)));
        if (!ownedMaps) {
            munmap(const_cast<uint8_t *>(file), size);
            return;
        }
        nmmpReadProcessMaps(ownedMaps);
        maps = ownedMaps;
    }

    if (maps->status == NMMP_MAPS_COMPLETE) {
        Elf64_Ehdr header;
        memcpy(&header, file, sizeof(header));
        bool valid = !memcmp(header.e_ident, ELFMAG, SELFMAG)
                && header.e_ident[EI_CLASS] == ELFCLASS64 && header.e_ident[EI_DATA] == ELFDATA2LSB
                && header.e_machine == EM_AARCH64 && header.e_type == ET_DYN
                && header.e_phentsize == sizeof(Elf64_Phdr) && header.e_phnum && header.e_phnum <= 128
                && range(header.e_phoff, uint64_t(header.e_phnum) * sizeof(Elf64_Phdr), size);
        Elf64_Phdr loads[128];
        unsigned count = 0;
        if (valid) for (unsigned i = 0; i < header.e_phnum; ++i) {
            Elf64_Phdr entry;
            memcpy(&entry, file + header.e_phoff + i * sizeof(entry), sizeof(entry));
            if (!range(entry.p_offset, entry.p_filesz, size)) { valid = false; break; }
            if (entry.p_type == PT_LOAD) loads[count++] = entry;
            if (entry.p_type == PT_DYNAMIC) {
                for (uint64_t off = 0; off + sizeof(Elf64_Dyn) <= entry.p_filesz; off += sizeof(Elf64_Dyn)) {
                    Elf64_Dyn item;
                    memcpy(&item, file + entry.p_offset + off, sizeof(item));
                    if (item.d_tag == DT_NULL) break;
                    if (item.d_tag == DT_TEXTREL || (item.d_tag == DT_FLAGS && (item.d_un.d_val & DF_TEXTREL))) {
                        valid = false;
                    }
                }
            }
        }
        if (valid) {
            Elf64_Sym syms[3] = {};
            bool found[3] = {};
            Elf64_Sym dbgSym = {};
            bool dbgFound = false;
            findArtSymbols(file, size, header, syms, found, &dbgSym, &dbgFound);
            bool haveLoadBias = false;
            uintptr_t loadBias = 0;
            for (unsigned k = 0; k < 3; ++k) {
                if (!found[k]) {
                    NMMP_CHECK_LOG("point=%u status=UNSUPPORTED reason=symbol_unavailable", k);
                    continue;
                }
                for (unsigned i = 0; i < count; ++i) {
                    const auto &load = loads[i];
                    if (!(load.p_flags & PF_X) || syms[k].st_value < load.p_vaddr
                            || !range(syms[k].st_value - load.p_vaddr, 32, load.p_filesz)) continue;
                    const uint64_t offset = load.p_offset + syms[k].st_value - load.p_vaddr;
                    for (size_t m = 0; m < maps->count; ++m) {
                        const auto &mapping = maps->entries[m];
                        if (!(mapping.permissions & NMMP_MAP_EXEC)
                                || strcmp(nmmpMappingName(maps, &mapping), libArtPath)
                                || mapping.inode != static_cast<uint64_t>(statbuf.st_ino)
                                || mapping.deviceMajor != major(statbuf.st_dev)
                                || mapping.deviceMinor != minor(statbuf.st_dev)
                                || offset < mapping.offset
                                || !range(offset - mapping.offset, 32, mapping.end - mapping.start)) continue;
                        const uintptr_t symAddr =
                                mapping.start + static_cast<uintptr_t>(offset - mapping.offset);
                        gArtBaseline.points[k].address = symAddr;
                        memcpy(gArtBaseline.points[k].original, file + offset, 32);
                        gArtBaseline.points[k].valid = true;
                        if (!haveLoadBias && symAddr >= syms[k].st_value) {
                            loadBias = symAddr - static_cast<uintptr_t>(syms[k].st_value);
                            haveLoadBias = true;
                        }
                        break;
                    }
                    break;
                }
            }
            if (dbgFound && haveLoadBias && dbgSym.st_value <= UINTPTR_MAX - loadBias) {
                bool inLoad = false;
                for (unsigned i = 0; i < count; ++i) {
                    const auto &load = loads[i];
                    if (dbgSym.st_value >= load.p_vaddr
                            && dbgSym.st_value - load.p_vaddr < load.p_memsz) {
                        inLoad = true;
                        break;
                    }
                }
                if (inLoad) {
                    const uintptr_t dbgAddr = loadBias + static_cast<uintptr_t>(dbgSym.st_value);
                    const auto *owner = nmmpFindMapping(maps, dbgAddr);
                    if (owner && (owner->permissions & NMMP_MAP_READ)) {
                        const char *ownerName = nmmpMappingName(maps, owner);
                        // .data is backed by libart.so; .bss may span into an anonymous rw-p VMA.
                        if (!strcmp(ownerName, libArtPath) || ownerName[0] == '\0'
                                || !strcmp(ownerName, "[anon:.bss]")) {
                            gArtBaseline.debuggerActiveAddress = dbgAddr;
                            gArtBaseline.debuggerActiveValid = true;
                        }
                    }
                }
            }
        }
        gArtBaseline.initialized = true;
    }
    memset(libArtPath, 0, sizeof(libArtPath));
    free(ownedMaps);
    munmap(const_cast<uint8_t *>(file), size);
}
#endif
}

bool nmmpArtRedirectTarget(const uint8_t original[32], const uint8_t runtime[32],
                           uintptr_t address, uintptr_t *target) {
    if (!original || !runtime || !target || !memcmp(original, runtime, 32)) return false;
    uint32_t code[8]; memcpy(code, runtime, sizeof(code));
    if ((code[0] & 0xfc000000U) == 0x14000000U)
        return addOffset(address, signedBits(code[0] & 0x03ffffffU, 26) * 4, target);
    // LDR Xt, literal; BR Xt. The literal must be inside the captured window.
    if ((code[0] & 0xff000000U) == 0x58000000U
            && (code[1] & 0xfffffc1fU) == 0xd61f0000U
            && (code[0] & 31U) == ((code[1] >> 5) & 31U)) {
        const int64_t offset = signedBits((code[0] >> 5) & 0x7ffffU, 19) * 4;
        if (offset >= 8 && offset <= 24) {
            uint64_t destination; memcpy(&destination, runtime + offset, sizeof(destination));
            if (destination > UINTPTR_MAX) return false;
            *target = static_cast<uintptr_t>(destination); return true;
        }
    }
    // ADRP Xn; ADD Xn, Xn, #imm; BR Xn.
    const unsigned reg = code[0] & 31U;
    if ((code[0] & 0x9f000000U) == 0x90000000U
            && (code[1] & 0xff800000U) == 0x91000000U
            && (code[1] & 31U) == reg && ((code[1] >> 5) & 31U) == reg
            && (code[2] & 0xfffffc1fU) == 0xd61f0000U && ((code[2] >> 5) & 31U) == reg) {
        const uint32_t immediate = ((code[0] >> 5) & 0x7ffffU) << 2 | ((code[0] >> 29) & 3U);
        const int64_t offset = signedBits(immediate, 21) * 4096
                + static_cast<int64_t>((code[1] >> 10) & 0xfffU) * ((code[1] & (1U << 22)) ? 4096 : 1);
        return addOffset(address & ~uintptr_t(4095), offset, target);
    }
    return false;
}

ArtRuntimeReport nmmpCheckArtRuntimeIntegrityWithMaps(const NmmpMapsSnapshot *callerMaps) {
    ArtRuntimeReport report = {ArtIntegrityResult::UNSUPPORTED, 0, 0, 0};
#if !defined(__ANDROID__) || !defined(__aarch64__)
    (void)callerMaps;
    return report;
#else
    const int api = android_get_device_api_level();
    if (api != 26 && api != 27) return report;

    TrampolineBaseline points[3] = {};
    pthread_mutex_lock(&gArtBaselineLock);
    if (!gArtBaseline.initialized) {
        initBaselineLocked(callerMaps);
    }
    memcpy(points, gArtBaseline.points, sizeof(points));
    pthread_mutex_unlock(&gArtBaselineLock);

    NmmpMapsSnapshot *lazyMaps = nullptr;
    const NmmpMapsSnapshot *maps = (callerMaps && callerMaps->status == NMMP_MAPS_COMPLETE)
            ? callerMaps : nullptr;

    char libArtPath[sizeof(kEncodedLibArtPath) + 1];
    decodeXorArt(kEncodedLibArtPath, sizeof(kEncodedLibArtPath), libArtPath);

    for (unsigned k = 0; k < 3; ++k) {
        if (!points[k].valid) {
            NMMP_CHECK_LOG("point=%u status=UNSUPPORTED reason=baseline_unavailable", k);
            continue;
        }
        uint8_t runtime[32];
        struct iovec local = {runtime, sizeof(runtime)};
        struct iovec remote = {reinterpret_cast<void *>(points[k].address), sizeof(runtime)};
        ssize_t bytes;
        unsigned interruptions = 0;
        do { bytes = nmmpReadSelfMemory(&local, &remote); }
        while (bytes < 0 && errno == EINTR && ++interruptions <= 64);
        if (bytes != sizeof(runtime)) {
            NMMP_CHECK_LOG("point=%u status=UNSUPPORTED reason=read_unavailable", k);
            continue;
        }
        ++report.checked;
        const bool modified = memcmp(points[k].original, runtime, sizeof(runtime)) != 0;
        NMMP_CHECK_LOG("point=%u status=%s bytes=32", k, modified ? "MODIFIED" : "PASS");
        if (modified) {
            ++report.modified;
            uintptr_t target;
            if (nmmpArtRedirectTarget(points[k].original, runtime, points[k].address, &target)) {
                if (!maps) {
                    lazyMaps = static_cast<NmmpMapsSnapshot *>(malloc(sizeof(NmmpMapsSnapshot)));
                    if (lazyMaps) {
                        nmmpReadProcessMaps(lazyMaps);
                        if (lazyMaps->status == NMMP_MAPS_COMPLETE) maps = lazyMaps;
                    }
                }
                const auto *owner = maps ? nmmpFindMapping(maps, target) : nullptr;
                if (!owner || !(owner->permissions & NMMP_MAP_EXEC)
                        || strcmp(nmmpMappingName(maps, owner), libArtPath)) {
                    ++report.externalTargets;
                }
            }
            NMMP_CHECK_LOG("ART_ENTRY_MODIFIED point=%u redirect_external=%u",
                           k, report.externalTargets);
        }
    }
    memset(libArtPath, 0, sizeof(libArtPath));
    free(lazyMaps);
    report.result = report.modified ? ArtIntegrityResult::MODIFIED
            : report.checked == 3 ? ArtIntegrityResult::NORMAL : ArtIntegrityResult::UNSUPPORTED;
    return report;
#endif
}

ArtRuntimeReport nmmpCheckArtRuntimeIntegrity() {
    return nmmpCheckArtRuntimeIntegrityWithMaps(nullptr);
}

NmmpCheckStatus nmmpCheckArtDebuggerActiveWithMaps(const NmmpMapsSnapshot *callerMaps) {
#if !defined(__ANDROID__) || !defined(__aarch64__)
    (void)callerMaps;
    return NMMP_CHECK_NOT_APPLICABLE;
#else
    const int api = android_get_device_api_level();
    if (api != 26 && api != 27) return NMMP_CHECK_NOT_APPLICABLE;

    bool valid = false;
    uintptr_t address = 0;
    pthread_mutex_lock(&gArtBaselineLock);
    if (!gArtBaseline.initialized) {
        initBaselineLocked(callerMaps);
    }
    valid = gArtBaseline.debuggerActiveValid;
    address = gArtBaseline.debuggerActiveAddress;
    pthread_mutex_unlock(&gArtBaselineLock);

    if (!valid || !address) return NMMP_CHECK_NOT_APPLICABLE;
    uint8_t active = 0;
    struct iovec local = {&active, sizeof(active)};
    struct iovec remote = {reinterpret_cast<void *>(address), sizeof(active)};
    ssize_t bytes;
    unsigned interruptions = 0;
    do { bytes = nmmpReadSelfMemory(&local, &remote); }
    while (bytes < 0 && errno == EINTR && ++interruptions <= 64);
    if (bytes != sizeof(active)) return NMMP_CHECK_UNKNOWN;
    return active != 0 ? NMMP_CHECK_SIGNAL : NMMP_CHECK_PASS;
#endif
}
