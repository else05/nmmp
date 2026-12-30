#include "ArtifactSignature.h"
#include "ArtifactApk.h"
#include "Arm64Syscall.h"
#include "VmCodecConfig.h"
#if defined(NMMP_PRIVATE_LINKER) && NMMP_VM_SIGNATURE_BINDING
#include "OuterIntegrity.h"
#include "PrivateLoaderState.h"
#endif
#include "monocypher-ed25519.h"
#include <cstring>
#include <cstdlib>

namespace {
uint32_t big32(const uint8_t *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
uint64_t fnvUpdate(uint64_t h, const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; ++i) h = (h ^ data[i]) * UINT64_C(0x100000001b3);
    return h;
}
uint64_t mixProof64(uint64_t x) {
    x = (x ^ (x >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27U)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31U);
}
}

uint64_t nmmpArtifactBindingProofExpected(const uint8_t *public_key, size_t public_key_size,
                                          uint64_t build_id, const uint8_t *package, size_t package_size) {
    uint64_t h = UINT64_C(0x84222325cbf29ce4);
    if (public_key && public_key_size) h = fnvUpdate(h, public_key, public_key_size);
    const uint8_t sep = 0xa7;
    h = fnvUpdate(h, &sep, 1);
    if (package && package_size) h = fnvUpdate(h, package, package_size);
    uint8_t idBytes[8];
    for (unsigned i = 0; i < 8; ++i) idBytes[i] = static_cast<uint8_t>(build_id >> (i * 8U));
    h = fnvUpdate(h, idBytes, sizeof(idBytes));
    return mixProof64(h);
}

bool nmmpVerifySignedArtifactApkWithProof(int fd, const uint8_t *public_key, size_t public_key_size,
                                          uint64_t build_id, const uint8_t *package, size_t package_size,
                                          uint64_t *proofOut) {
    if (proofOut) *proofOut = UINT64_C(0x5f3759df9e3779b9);
    struct stat before = {}, after = {};
    if (fd < 0 || !public_key || public_key_size != 32 || nmmpRawFstat(fd, &before)) return false;
    uint8_t *envelope = nullptr;
    size_t envelope_size = 0, count = 0;
    if (!nmmpReadArtifactEnvelope(fd, &envelope, &envelope_size)) return false;
    auto *entries = static_cast<NmmpArtifactEntry *>(std::calloc(NMMP_ARTIFACT_MAX_ENTRIES, sizeof(NmmpArtifactEntry)));
    bool verified = entries && nmmpAuthenticateArtifactInventory(envelope, envelope_size, public_key, public_key_size,
            build_id, package, package_size, entries, NMMP_ARTIFACT_MAX_ENTRIES, &count);
#if defined(NMMP_PRIVATE_LINKER) && NMMP_VM_SIGNATURE_BINDING
    if (verified) {
        size_t outerIndex = 0;
        NmmpLoadedModule outerModule = {};
        NmmpLoadedModule libcModule = {};
        uint8_t *outerImage = nullptr;
        verified = nmmpLocateOuterEntry(entries, count,
                    reinterpret_cast<uintptr_t>(nmmp_private_failure_state),
                    &outerIndex, &outerModule, &libcModule)
                && nmmpVerifyArtifactApkCapture(fd, entries, count, outerIndex, &outerImage)
                && nmmpPrepareOuterImageFromBuffer(&outerModule, &libcModule,
                    outerImage, static_cast<size_t>(entries[outerIndex].size));
        if (outerImage) {
            nmmpFreeArtifactBuffer(outerImage, static_cast<size_t>(entries[outerIndex].size));
        }
    }
#else
    if (verified) {
        verified = nmmpVerifyArtifactApk(fd, entries, count);
    }
#endif
    verified = verified && !nmmpRawFstat(fd, &after)
            && before.st_dev == after.st_dev && before.st_ino == after.st_ino && before.st_size == after.st_size
            && before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec
            && before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    std::free(entries);
    std::free(envelope);
    if (verified && proofOut) {
        *proofOut = nmmpArtifactBindingProofExpected(public_key, public_key_size, build_id, package, package_size);
    }
    return verified;
}

bool nmmpVerifySignedArtifactApk(int fd, const uint8_t *public_key, size_t public_key_size,
                               uint64_t build_id, const uint8_t *package, size_t package_size) {
    return nmmpVerifySignedArtifactApkWithProof(fd, public_key, public_key_size, build_id, package, package_size, nullptr);
}

bool nmmpAuthenticateArtifactInventory(const uint8_t *envelope, size_t envelope_size,
                                      const uint8_t *public_key, size_t public_key_size,
                                      uint64_t build_id, const uint8_t *package, size_t package_size,
                                      NmmpArtifactEntry *entries, size_t capacity, size_t *count) {
    if (!count) return false;
    *count = 0;
    if (!envelope || !public_key || public_key_size != 32 || envelope_size < 80
            || envelope_size > NMMP_ARTIFACT_MAX_BODY + 80u || std::memcmp(envelope, "ARTSIG01", 8)
            || big32(envelope + 8) != 1) return false;
    const uint32_t size = big32(envelope + 12);
    if (!size || size > NMMP_ARTIFACT_MAX_BODY || envelope_size - 80 != size) return false;
    if (crypto_ed25519_check(envelope + 16 + size, public_key, envelope, 16 + size)) return false;
    return nmmpParseArtifactInventory(envelope + 16, size, build_id, package, package_size, entries, capacity, count);
}
