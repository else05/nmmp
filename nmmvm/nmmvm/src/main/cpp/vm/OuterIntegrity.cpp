#include "OuterIntegrity.h"
#include "ArtifactApk.h"
#include "Sha256.h"
#include <elf.h>
#include <sys/mman.h>
#include <cstring>
#include <cstdlib>

namespace {
struct Baseline {
    size_t count;
    NmmpImageSegment segments[NMMP_PRIVATE_MAX_SEGMENTS];
    size_t importCount;
    NmmpImportSlot imports[NMMP_PRIVATE_MAX_IMPORT_SLOTS];
};
static const Baseline *baseline;
static uint32_t gOuterStartupVerified;
bool range(uint64_t offset, uint64_t length, size_t size) {
    return offset <= size && length <= size - offset;
}
}

bool nmmpBuildOuterCodeBaseline(const uint8_t *image, size_t size,
        const NmmpLoadedModule *module, NmmpImageSegment *segments, size_t *count) {
    if (!count) return false;
    *count = 0;
    if (!image || size < sizeof(Elf64_Ehdr) || size > NMMP_PRIVATE_MAX_IMAGE_BYTES
            || !module || !module->count || module->count > 16 || !segments) return false;
    Elf64_Ehdr header;
    std::memcpy(&header, image, sizeof(header));
    if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64
            || header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_ident[EI_VERSION] != EV_CURRENT
            || header.e_version != EV_CURRENT || header.e_machine != EM_AARCH64 || header.e_type != ET_DYN
            || header.e_ehsize != sizeof(header) || header.e_phentsize != sizeof(Elf64_Phdr)
            || !header.e_phnum || header.e_phnum > 128
            || !range(header.e_phoff, size_t(header.e_phnum) * sizeof(Elf64_Phdr), size)) return false;
    size_t loads = 0, executable = 0;
    for (size_t i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr ph;
        std::memcpy(&ph, image + header.e_phoff + i * sizeof(ph), sizeof(ph));
        if (ph.p_type == PT_DYNAMIC) {
            if (!range(ph.p_offset, ph.p_filesz, size) || ph.p_filesz % sizeof(Elf64_Dyn)) return false;
            bool ended = false;
            for (size_t j = 0; j < ph.p_filesz; j += sizeof(Elf64_Dyn)) {
                Elf64_Dyn entry;
                std::memcpy(&entry, image + ph.p_offset + j, sizeof(entry));
                if (entry.d_tag == DT_NULL) { ended = true; break; }
                if (entry.d_tag == DT_TEXTREL || (entry.d_tag == DT_FLAGS && (entry.d_un.d_val & DF_TEXTREL))) return false;
            }
            if (!ended) return false;
        }
        if (ph.p_type != PT_LOAD || !ph.p_memsz) continue;
        if (loads == module->count || ph.p_filesz > ph.p_memsz || (ph.p_flags & ~7u)
                || !range(ph.p_offset, ph.p_filesz, size) || ph.p_vaddr > UINTPTR_MAX - module->bias
                || ph.p_memsz > UINTPTR_MAX - (module->bias + ph.p_vaddr)
                || (ph.p_align > 1 && ((ph.p_align & (ph.p_align - 1))
                    || ph.p_offset % ph.p_align != ph.p_vaddr % ph.p_align))) return false;
        const uintptr_t start = module->bias + ph.p_vaddr;
        if (module->loads[loads].start != start || module->loads[loads].end != start + ph.p_memsz) return false;
        for (size_t previous = 0; previous < loads; ++previous)
            if (start < module->loads[previous].end && module->loads[previous].start < start + ph.p_memsz) return false;
        ++loads;
        if (!(ph.p_flags & PF_X)) continue;
        if ((ph.p_flags & PF_W) || !(ph.p_flags & PF_R) || !ph.p_filesz || executable == NMMP_PRIVATE_MAX_SEGMENTS) return false;
        NmmpImageSegment &segment = segments[executable++];
        segment = {start, static_cast<size_t>(ph.p_filesz), static_cast<size_t>(ph.p_memsz), ph.p_flags, 0, {0}};
        for (uint32_t shard = 0; shard < NMMP_EXECUTABLE_SHARD_COUNT; ++shard) {
            size_t shardOffset, shardLength;
            if (!nmmpExecutableShardRange(segment.file_size, shard, &shardOffset, &shardLength)) return false;
            nmmpSha256(image + ph.p_offset + shardOffset, shardLength, segment.executable_digests[shard]);
        }
    }
    if (loads != module->count || !executable) return false;
    *count = executable;
    return true;
}

bool nmmpLocateOuterEntry(const NmmpArtifactEntry *entries, size_t count, uintptr_t anchor,
        size_t *entryIndex, NmmpLoadedModule *outerModule, NmmpLoadedModule *libcModule) {
    if (!entries || !count || count > NMMP_ARTIFACT_MAX_ENTRIES || !anchor
            || !entryIndex || !outerModule || !libcModule) return false;
    NmmpLoadedModules modules = {};
    nmmpReadLoadedModules(&modules, anchor);
    const NmmpLoadedModule *outer = nullptr;
    NmmpLoadedModule foundLibc = {};
    bool valid = modules.complete;
    static const volatile uint8_t kSysLibc[] = {
            0x75,0x29,0x23,0x29,0x2e,0x3f,0x37,0x75,0x36,0x33,0x38,0x6c,0x6e,0x75,0x36,0x33,
            0x38,0x39,0x74,0x29,0x35
    };
    static const volatile uint8_t kApexLibc[] = {
            0x75,0x3b,0x2a,0x3f,0x22,0x75,0x39,0x35,0x37,0x74,0x3b,0x34,0x3e,0x28,0x35,0x33,
            0x3e,0x74,0x28,0x2f,0x34,0x2e,0x33,0x37,0x3f,0x75,0x36,0x33,0x38,0x6c,0x6e,0x75,
            0x38,0x33,0x35,0x34,0x33,0x39,0x75,0x36,0x33,0x38,0x39,0x74,0x29,0x35
    };
    static const volatile uint8_t kLibArm64Prefix[] = {
            0x36,0x33,0x38,0x75,0x3b,0x28,0x37,0x6c,0x6e,0x77,0x2c,0x62,0x3b,0x75
    };
    char sysLibc[sizeof(kSysLibc) + 1];
    char apexLibc[sizeof(kApexLibc) + 1];
    for (size_t i = 0; i < sizeof(kSysLibc); ++i) sysLibc[i] = static_cast<char>(kSysLibc[i] ^ 0x5a);
    sysLibc[sizeof(kSysLibc)] = '\0';
    for (size_t i = 0; i < sizeof(kApexLibc); ++i) apexLibc[i] = static_cast<char>(kApexLibc[i] ^ 0x5a);
    apexLibc[sizeof(kApexLibc)] = '\0';
    if (valid) for (size_t i = 0; i < modules.count; ++i) {
        const auto &candidate = modules.modules[i];
        if (!std::strcmp(candidate.name, sysLibc)
                || !std::strcmp(candidate.name, apexLibc)) {
            if (foundLibc.count) { valid = false; break; }
            foundLibc = candidate;
        }
        for (size_t j = 0; j < candidate.count; ++j) {
            if (anchor >= candidate.loads[j].start && anchor < candidate.loads[j].end) {
                if (outer) { valid = false; break; }
                outer = &candidate;
            }
        }
        if (!valid) break;
    }
    std::memset(sysLibc, 0, sizeof(sysLibc));
    std::memset(apexLibc, 0, sizeof(apexLibc));
    if (!valid || !outer || !foundLibc.count) {
        nmmpFreeLoadedModules(&modules);
        return false;
    }
    *outerModule = *outer;
    *libcModule = foundLibc;
    nmmpFreeLoadedModules(&modules);
    const char *name = std::strrchr(outerModule->name, '/');
    name = name ? name + 1 : outerModule->name;
    const size_t nameLen = std::strlen(name);
    char prefix[sizeof(kLibArm64Prefix) + 1];
    for (size_t i = 0; i < sizeof(kLibArm64Prefix); ++i) prefix[i] = static_cast<char>(kLibArm64Prefix[i] ^ 0x5a);
    prefix[sizeof(kLibArm64Prefix)] = '\0';
    const size_t prefixLen = sizeof(kLibArm64Prefix);
    size_t matched = count;
    for (size_t i = 0; i < count; ++i) {
        if (entries[i].name_size == prefixLen + nameLen
                && !std::memcmp(entries[i].name, prefix, prefixLen)
                && !std::memcmp(entries[i].name + prefixLen, name, nameLen)) {
            if (matched != count) { std::memset(prefix, 0, sizeof(prefix)); return false; }
            matched = i;
        }
    }
    if (matched == count) {
        // On some Android 8.0 ROMs with extractNativeLibs="false", dl_iterate_phdr
        // reports only ".../base.apk" without "!/lib/arm64-v8a/<soname>".
        // Fall back only when the inventory contains a unique arm64-v8a core .so;
        // nmmpBuildOuterCodeBaseline still cryptographically verifies PT_LOAD layout and digests.
        const size_t outerPathLen = std::strlen(outerModule->name);
        if (outerPathLen >= 4 && !std::memcmp(outerModule->name + outerPathLen - 4, ".apk", 4)) {
            for (size_t i = 0; i < count; ++i) {
                const size_t entryLen = entries[i].name_size;
                if (entryLen > prefixLen + 3
                        && !std::memcmp(entries[i].name, prefix, prefixLen)
                        && !std::memcmp(entries[i].name + entryLen - 3, ".so", 3)) {
                    if (matched != count) { std::memset(prefix, 0, sizeof(prefix)); return false; }
                    matched = i;
                }
            }
        }
    }
    std::memset(prefix, 0, sizeof(prefix));
    if (matched == count) return false;
    *entryIndex = matched;
    return true;
}

bool nmmpPrepareOuterImageFromBuffer(const NmmpLoadedModule *outer, const NmmpLoadedModule *libcModule,
        const uint8_t *image, size_t size) {
    if (!outer || !libcModule || !image || !size
            || __atomic_load_n(&baseline, __ATOMIC_ACQUIRE)) return false;
    uint8_t *libcImage = nullptr;
    size_t libcSize = 0;
    Baseline pending = {};
    const bool valid = nmmpBuildOuterCodeBaseline(image, size, outer, pending.segments, &pending.count)
            && nmmpVerifyExecutableSegments(pending.segments, pending.count) == NMMP_NATIVE_MATCH
            && nmmpReadSystemLibc(libcModule, &libcImage, &libcSize)
            && nmmpBuildOuterImportBaseline(image, size, outer,
                    libcImage, libcSize, libcModule, pending.imports, &pending.importCount)
            && (pending.importCount == 0 || nmmpVerifyImportSlots(pending.imports, pending.importCount) == NMMP_NATIVE_MATCH);
    nmmpFreeSystemLibc(libcImage, libcSize);
    if (!valid) return false;
    void *memory = mmap(nullptr, sizeof(Baseline), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) return false;
    std::memcpy(memory, &pending, sizeof(pending));
    if (mprotect(memory, sizeof(Baseline), PROT_READ)) { munmap(memory, sizeof(Baseline)); return false; }
    const Baseline *expected = nullptr;
    if (!__atomic_compare_exchange_n(&baseline, &expected, static_cast<const Baseline *>(memory), false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        munmap(memory, sizeof(Baseline));
        return false;
    }
    __atomic_store_n(&gOuterStartupVerified, 1, __ATOMIC_RELEASE);
    return true;
}

bool nmmpConsumeOuterStartupVerified() {
    uint32_t expected = 1;
    return __atomic_load_n(&baseline, __ATOMIC_ACQUIRE) != nullptr
            && __atomic_compare_exchange_n(&gOuterStartupVerified, &expected, 0, false,
                                           __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

bool nmmpPrepareOuterImageFromApk(int fd, const NmmpArtifactEntry *entries,
        size_t count, uintptr_t anchor) {
    if (fd < 0 || __atomic_load_n(&baseline, __ATOMIC_ACQUIRE)) return false;
    size_t index = 0;
    NmmpLoadedModule outerModule = {};
    NmmpLoadedModule libcModule = {};
    if (!nmmpLocateOuterEntry(entries, count, anchor, &index, &outerModule, &libcModule)) return false;
    uint8_t *image = nullptr;
    const bool ok = nmmpReadArtifactImage(fd, entries + index, &image)
            && nmmpPrepareOuterImageFromBuffer(&outerModule, &libcModule, image, static_cast<size_t>(entries[index].size));
    nmmpFreeArtifactBuffer(image, static_cast<size_t>(entries[index].size));
    return ok;
}

NmmpNativeIntegrityResult nmmpVerifyOuterImage() {
    const Baseline *current = __atomic_load_n(&baseline, __ATOMIC_ACQUIRE);
    if (!current) return NMMP_NATIVE_UNAVAILABLE;
    const auto imports = nmmpVerifyImportSlots(current->imports, current->importCount);
    if (imports == NMMP_NATIVE_UNAVAILABLE || imports == NMMP_NATIVE_MISMATCH) return imports;
    return nmmpVerifyExecutableSegments(current->segments, current->count);
}

NmmpNativeIntegrityResult nmmpVerifyOuterImageShard(uint32_t shard) {
    const Baseline *current = __atomic_load_n(&baseline, __ATOMIC_ACQUIRE);
    if (!current) return NMMP_NATIVE_UNAVAILABLE;
    const auto imports = nmmpVerifyImportSlots(current->imports, current->importCount);
    if (imports == NMMP_NATIVE_UNAVAILABLE || imports == NMMP_NATIVE_MISMATCH) return imports;
    return nmmpVerifyExecutableSegmentsShard(current->segments, current->count, shard);
}
