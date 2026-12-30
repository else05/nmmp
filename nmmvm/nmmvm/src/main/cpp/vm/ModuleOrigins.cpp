#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ModuleOrigins.h"
#include "PrivateLoaderState.h"
#include "VmCodecConfig.h"
#include <link.h>
#include <sys/mman.h>
#include <cstring>
#include <cstdlib>

namespace {
bool prefix(const char *value, const char *start) {
    return !std::strncmp(value, start, std::strlen(start));
}
bool prefixXor(const char *value, const volatile uint8_t *encoded, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        if (!value[i] || (static_cast<uint8_t>(value[i]) ^ 0x5a) != encoded[i]) return false;
    }
    return true;
}
bool hasSuffix(const char *value, size_t length, const char *suffix) {
    const size_t suffixLength = std::strlen(suffix);
    return length >= suffixLength && !std::memcmp(value + length - suffixLength, suffix, suffixLength);
}
bool contains(const NmmpLoadedModule &module, uintptr_t address) {
    for (size_t i = 0; i < module.count; ++i)
        if (address >= module.loads[i].start && address < module.loads[i].end) return true;
    return false;
}
int collect(dl_phdr_info *info, size_t size, void *opaque) {
    auto *result = static_cast<NmmpLoadedModules *>(opaque);
    if (size < offsetof(dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum)
            || !info->dlpi_name || info->dlpi_phnum > 128) {
        result->complete = false;
        return 1;
    }
    // API27 can enumerate a linker placeholder with no program headers.
    // It contributes no ranges; maps can still label the linker diagnostically.
    if (!info->dlpi_phnum) return 0;
    if (!info->dlpi_phdr || result->count >= NMMP_MAX_LOADED_MODULES) {
        result->complete = false;
        return 1;
    }
    if (result->count == result->capacity) {
        size_t nextCapacity = result->capacity ? result->capacity * 2 : 128;
        if (nextCapacity > NMMP_MAX_LOADED_MODULES) nextCapacity = NMMP_MAX_LOADED_MODULES;
        const size_t newBytes = nextCapacity * sizeof(NmmpLoadedModule);
        void *mem = mmap(nullptr, newBytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            result->complete = false;
            return 1;
        }
        auto *grown = static_cast<NmmpLoadedModule *>(mem);
        if (result->modules) {
            std::memcpy(grown, result->modules, result->count * sizeof(NmmpLoadedModule));
            munmap(result->modules, result->capacity * sizeof(NmmpLoadedModule));
        }
        result->modules = grown;
        result->capacity = nextCapacity;
    }
    NmmpLoadedModule &module = result->modules[result->count];
    module.count = 0;
    module.bias = info->dlpi_addr;
    const size_t length = strnlen(info->dlpi_name, sizeof(module.name));
    if (length == sizeof(module.name)) { result->complete = false; return 1; }
    std::memcpy(module.name, info->dlpi_name, length + 1);
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD || !ph.p_memsz) continue;
        if (module.count == 16 || ph.p_vaddr > UINTPTR_MAX - module.bias
                || ph.p_memsz > UINTPTR_MAX - (module.bias + ph.p_vaddr)) {
            result->complete = false;
            return 1;
        }
        module.loads[module.count++] = {module.bias + ph.p_vaddr, module.bias + ph.p_vaddr + ph.p_memsz};
    }
    if (module.count) ++result->count;
    return 0;
}
bool systemPath(const char *name) {
    return prefix(name, "/system/") || prefix(name, "/vendor/") || prefix(name, "/apex/");
}
bool oatPath(const char *name) {
    size_t length = std::strlen(name);
    static const char kDeleted[] = " (deleted)";
    if (hasSuffix(name, length, kDeleted)) length -= sizeof(kDeleted) - 1;
    return hasSuffix(name, length, ".oat") || hasSuffix(name, length, ".odex");
}
bool ownAppDataDir(const char *name) {
#if defined(NMMP_VM_PACKAGE_NAME)
    const char *pkg = NMMP_VM_PACKAGE_NAME;
    const size_t pkgLen = std::strlen(pkg);
    if (!pkgLen) return false;
    const char *rest = nullptr;
    if (prefix(name, "/data/data/")) {
        rest = name + 11;
    } else if (prefix(name, "/data/user/")) {
        const char *p = name + 11;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') ++p;
        if (*p != '/') return false;
        rest = p + 1;
    } else {
        return false;
    }
    return !std::strncmp(rest, pkg, pkgLen) && rest[pkgLen] == '/';
#else
    (void)name;
    return false;
#endif
}
const NmmpLoadedModule *findOuterModule(const NmmpLoadedModules *modules) {
    if (!modules || !modules->complete || !modules->outerAnchor
            || modules->count > NMMP_MAX_LOADED_MODULES
            || (modules->count && !modules->modules)) return nullptr;
    const NmmpLoadedModule *outer = nullptr;
    for (size_t i = 0; i < modules->count; ++i) {
        const auto &module = modules->modules[i];
        if (module.count > 16) return nullptr;
        if (contains(module, modules->outerAnchor)) outer = &module;
    }
    return outer;
}

struct ModuleSegmentRef {
    uintptr_t start;
    uintptr_t end;
    uint32_t moduleIdx;
};

struct ModuleIndex {
    ModuleSegmentRef *segments;
    size_t count;
    size_t mappedBytes;
    bool valid;
    bool disjoint;
};

int compareSegmentRef(const void *a, const void *b) {
    const auto *x = static_cast<const ModuleSegmentRef *>(a);
    const auto *y = static_cast<const ModuleSegmentRef *>(b);
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    if (x->end != y->end) return x->end < y->end ? -1 : 1;
    return (x->moduleIdx > y->moduleIdx) - (x->moduleIdx < y->moduleIdx);
}

void buildModuleIndex(const NmmpLoadedModules *modules, ModuleIndex *index) {
    *index = {nullptr, 0, 0, false, false};
    if (!modules || !modules->complete || modules->count > NMMP_MAX_LOADED_MODULES
            || (modules->count && !modules->modules)) return;
    size_t total = 0;
    for (size_t i = 0; i < modules->count; ++i) {
        if (modules->modules[i].count > 16) return;
        total += modules->modules[i].count;
    }
    index->valid = true;
    if (!total) {
        index->disjoint = true;
        return;
    }
    const size_t bytes = total * sizeof(ModuleSegmentRef);
    void *mem = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return;
    auto *segs = static_cast<ModuleSegmentRef *>(mem);
    size_t pos = 0;
    for (size_t i = 0; i < modules->count; ++i) {
        const auto &m = modules->modules[i];
        for (size_t j = 0; j < m.count; ++j) {
            segs[pos++] = {m.loads[j].start, m.loads[j].end, static_cast<uint32_t>(i)};
        }
    }
    std::qsort(segs, pos, sizeof(ModuleSegmentRef), compareSegmentRef);
    bool disjoint = true;
    uintptr_t maxEnd = 0;
    for (size_t i = 0; i < pos; ++i) {
        if (i && segs[i].start < maxEnd) {
            disjoint = false;
            break;
        }
        if (segs[i].end > maxEnd) maxEnd = segs[i].end;
    }
    if (!disjoint) {
        munmap(segs, bytes);
        return;
    }
    index->segments = segs;
    index->count = pos;
    index->mappedBytes = bytes;
    index->disjoint = true;
}

void freeModuleIndex(ModuleIndex *index) {
    if (index && index->segments && index->mappedBytes) {
        munmap(index->segments, index->mappedBytes);
    }
    if (index) *index = {nullptr, 0, 0, false, false};
}

NmmpAddressInfo inspectMapping(const NmmpMapsSnapshot *maps,
        const NmmpMapEntry *mapping, const NmmpLoadedModules *modules,
        const NmmpLoadedModule *outer, const NmmpImageSegment *privateSegments,
        size_t privateCount, uintptr_t address, const ModuleIndex *modIndex = nullptr) {
    NmmpAddressInfo result = {NMMP_OWNER_UNKNOWN, 0, false, false, false};
    if (!mapping) return result;
    result.permissions = mapping->permissions;
    const char *name = nmmpMappingName(maps, mapping);
    if (!name) return result;
    const size_t nameTotalLen = std::strlen(name);
    result.deleted = nameTotalLen >= 10u && std::strstr(name, " (deleted)") != nullptr;
    result.memfd = prefix(name, "memfd:") || prefix(name, "/memfd:");
    static const volatile uint8_t kTmpDir[] = {
            0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x36,0x35,0x39,0x3b,0x36,0x75,0x2e,0x37,0x2a,0x75
    };
    static const volatile uint8_t kSdDir[] = {
            0x75,0x29,0x3e,0x39,0x3b,0x28,0x3e,0x75
    };
    static const volatile uint8_t kStorageDir[] = {
            0x75,0x29,0x2e,0x35,0x28,0x3b,0x3d,0x3f,0x75,0x3f,0x37,0x2f,0x36,0x3b,0x2e,0x3f,0x3e,0x75
    };
    result.temporaryPath = prefixXor(name, kTmpDir, sizeof(kTmpDir))
            || prefixXor(name, kSdDir, sizeof(kSdDir))
            || prefixXor(name, kStorageDir, sizeof(kStorageDir));
    if (!modules || !modules->complete || modules->count > NMMP_MAX_LOADED_MODULES
            || (modules->count && !modules->modules)
            || privateCount > NMMP_PRIVATE_MAX_SEGMENTS
            || (privateCount && !privateSegments)) return result;
    for (size_t i = 0; i < privateCount; ++i) {
        const auto &segment = privateSegments[i];
        if (address >= segment.start && address - segment.start < segment.memory_size) {
            result.owner = NMMP_OWNER_PRIVATE;
            return result;
        }
    }
    const NmmpLoadedModule *owner = nullptr;
    if (modIndex && modIndex->valid && modIndex->disjoint) {
        size_t lo = 0, hi = modIndex->count;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            const auto &seg = modIndex->segments[mid];
            if (address < seg.start) hi = mid;
            else if (address >= seg.end) lo = mid + 1;
            else {
                owner = &modules->modules[seg.moduleIdx];
                break;
            }
        }
    } else {
        for (size_t i = 0; i < modules->count; ++i) {
            const auto &module = modules->modules[i];
            if (module.count > 16) return result;
            if (contains(module, address)) {
                if (owner) return result; // Conflicting module observations.
                owner = &module;
            }
        }
    }
    if (owner) {
        // A module can unload between linker enumeration and maps capture.
        // A name disagreement is unknown, never a confident source label.
        // Background dexopt on Android 8.x can replace a live .oat/.odex file
        // leaving " (deleted)" in maps while dl_iterate_phdr keeps the path.
        size_t nameLen = std::strlen(name);
        static const char kDeleted[] = " (deleted)";
        if (result.deleted && hasSuffix(name, nameLen, kDeleted)) {
            nameLen -= sizeof(kDeleted) - 1;
        }
        const char *apkSeparator = std::strstr(owner->name, "!/");
        const bool same = (std::strlen(owner->name) == nameLen
                    && !std::memcmp(owner->name, name, nameLen))
                || (apkSeparator && nameLen == static_cast<size_t>(apkSeparator - owner->name)
                    && !std::memcmp(owner->name, name, apkSeparator - owner->name));
        if (!same) return result;
        if (result.deleted) {
            if (oatPath(owner->name)) { result.owner = NMMP_OWNER_OAT; return result; }
            return result;
        }
        if (owner == outer) { result.owner = NMMP_OWNER_OUTER; return result; }
        // ART can expose an OAT/ODEX image through dl_iterate_phdr as well as
        // maps. Preserve its diagnostic type in either observation path.
        if (oatPath(owner->name)) { result.owner = NMMP_OWNER_OAT; return result; }
        const char *base = std::strrchr(owner->name, '/');
        base = base ? base + 1 : owner->name;
        if (systemPath(owner->name)) {
            result.owner = !std::strcmp(base, "libc.so") ? NMMP_OWNER_LIBC
                    : !std::strcmp(base, "libart.so") ? NMMP_OWNER_ART
                    : (!std::strcmp(base, "linker64") || !std::strcmp(base, "linker")) ? NMMP_OWNER_LINKER
                    : NMMP_OWNER_SYSTEM;
        } else if (outer) {
            static const volatile uint8_t kDataApp[] = {
                    0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x3b,0x2a,0x2a,0x75
            };
            char appPfx[sizeof(kDataApp) + 1];
            for (size_t i = 0; i < sizeof(kDataApp); ++i) appPfx[i] = static_cast<char>(kDataApp[i] ^ 0x5a);
            appPfx[sizeof(kDataApp)] = '\0';
            const bool isDataApp = prefix(outer->name, appPfx);
            std::memset(appPfx, 0, sizeof(appPfx));
            if (isDataApp) {
                const char *end = std::strchr(outer->name + 10, '/');
                if (end && !std::strncmp(owner->name, outer->name, end - outer->name + 1)) result.owner = NMMP_OWNER_APP;
                else if (ownAppDataDir(owner->name)) result.owner = NMMP_OWNER_APP;
                else result.owner = NMMP_OWNER_OTHER;
            } else if (ownAppDataDir(owner->name)) {
                result.owner = NMMP_OWNER_APP;
            } else {
                result.owner = NMMP_OWNER_OTHER;
            }
        } else if (ownAppDataDir(owner->name)) {
            result.owner = NMMP_OWNER_APP;
        } else {
            result.owner = NMMP_OWNER_OTHER;
        }
        return result;
    }
    // ART/JIT labels are diagnostic names; they do not confer trust on code.
    if (!std::strcmp(name, "/system/bin/linker64") || !std::strcmp(name, "/system/bin/linker")) result.owner = NMMP_OWNER_LINKER;
    else if (prefix(name, "[anon:dalvik-jit-code-cache]")
            || !std::strcmp(name, "/memfd:jit-cache (deleted)")
            || prefix(name, "/memfd:jit-zygote-cache")
            || prefix(name, "memfd:jit-cache")) result.owner = NMMP_OWNER_JIT;
    else {
        if (oatPath(name)) result.owner = NMMP_OWNER_OAT;
        else if (!*name || result.memfd || prefix(name, "[anon:")) result.owner = NMMP_OWNER_ANONYMOUS;
        else result.owner = NMMP_OWNER_OTHER;
    }
    return result;
}
}

void nmmpReadLoadedModules(NmmpLoadedModules *modules, uintptr_t outerAnchor) {
    if (!modules) return;
    modules->count = 0;
    modules->outerAnchor = outerAnchor;
    modules->complete = true;
    dl_iterate_phdr(collect, modules);
    if (!modules->count) modules->complete = false;
}

void nmmpFreeLoadedModules(NmmpLoadedModules *modules) {
    if (!modules) return;
    if (modules->modules && modules->capacity) {
        munmap(modules->modules, modules->capacity * sizeof(NmmpLoadedModule));
    }
    modules->modules = nullptr;
    modules->count = 0;
    modules->capacity = 0;
    modules->outerAnchor = 0;
    modules->complete = false;
}

NmmpAddressInfo nmmpInspectAddress(const NmmpMapsSnapshot *maps,
        const NmmpLoadedModules *modules, const NmmpImageSegment *privateSegments,
        size_t privateCount, uintptr_t address) {
    const NmmpMapEntry *mapping = nmmpFindMapping(maps, address);
    const NmmpLoadedModule *outer = findOuterModule(modules);
    return inspectMapping(maps, mapping, modules, outer, privateSegments, privateCount, address);
}

NmmpCheckStatus nmmpCheckModuleOriginsWithModules(const NmmpMapsSnapshot *maps,
        const NmmpLoadedModules *modules) {
    if (!maps || maps->status != NMMP_MAPS_COMPLETE) return NMMP_CHECK_UNKNOWN;
    NmmpLoadedModules localModules = {};
    const NmmpLoadedModules *active = modules;
    const NmmpImageSegment *segments = nullptr;
    size_t count = 0;
#if defined(NMMP_PRIVATE_LINKER)
    segments = nmmp_private_segments;
    count = nmmp_private_segment_count;
#endif
    if (!active) {
        uintptr_t anchor = 0;
#if defined(NMMP_PRIVATE_LINKER)
        anchor = reinterpret_cast<uintptr_t>(nmmp_private_failure_state);
#endif
        nmmpReadLoadedModules(&localModules, anchor);
        active = &localModules;
    }
    NmmpCheckStatus status = active->complete ? NMMP_CHECK_PASS : NMMP_CHECK_UNKNOWN;
    const NmmpLoadedModule *outer = active->complete ? findOuterModule(active) : nullptr;
    ModuleIndex modIndex = {};
    if (active->complete) buildModuleIndex(active, &modIndex);
    if (active->complete) for (size_t i = 0; i < maps->count; ++i) {
        const auto &entry = maps->entries[i];
        if (!(entry.permissions & NMMP_MAP_EXEC)) continue;
        const auto source = inspectMapping(maps, &entry, active, outer, segments, count, entry.start, &modIndex);
        if (source.owner == NMMP_OWNER_UNKNOWN && status == NMMP_CHECK_PASS) status = NMMP_CHECK_UNKNOWN;
        if (source.temporaryPath) { status = NMMP_CHECK_SIGNAL; break; }
        const char *name = nmmpMappingName(maps, &entry);
        if (source.owner == NMMP_OWNER_OTHER && name
                && (prefix(name, "/data/user/") || prefix(name, "/data/data/"))
                && !(!source.deleted && ownAppDataDir(name))) {
            status = NMMP_CHECK_SIGNAL;
            break;
        }
    }
    freeModuleIndex(&modIndex);
    if (!modules) nmmpFreeLoadedModules(&localModules);
    return status;
}

NmmpCheckStatus nmmpCheckModuleOrigins(const NmmpMapsSnapshot *maps) {
    return nmmpCheckModuleOriginsWithModules(maps, nullptr);
}
