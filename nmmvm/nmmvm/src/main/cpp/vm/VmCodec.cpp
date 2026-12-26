#include "VmCodec.h"

#include "VmInit.h"
#include <sys/mman.h>
#include <time.h>
#include "NativeProgramConfig.h"

struct SeedContext { uint64_t maskedSeed, seedPad, maskTag; };
static const uint64_t kSeedPadCookie = UINT64_C(0xa55a93c7e12d4b83);
static VmInit gCodecInit = NMMP_VM_INIT;
static const SeedContext *gSeed = nullptr;
static void wipe(void *data, size_t size) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(data);
    while (size--) *p++ = 0;
}
static uint64_t rotl64(uint64_t x, unsigned r) { return (x << r) | (x >> (64U - r)); }
static uint64_t rotr64(uint64_t x, unsigned r) { return (x >> r) | (x << (64U - r)); }
static uint64_t maskTag(uint64_t x) {
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}
static uint64_t deriveRuntimePad(const void *memory, uint64_t salt) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t mixVal = (static_cast<uint64_t>(ts.tv_sec) << 29U) ^ static_cast<uint64_t>(ts.tv_nsec)
            ^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(memory))
            ^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&ts)) ^ salt;
    uint64_t pad = maskTag(mixVal ^ UINT64_C(0x6c8e9cf570932bd5));
    return pad ? pad : UINT64_C(0x2545f4914f6cdd1d);
}
static bool initializeSeed(void *argument) {
    uint64_t mask = *static_cast<uint64_t *>(argument), seed = 0;
    // This host entry is reached only after binding verification, or explicit unbound setup.
    uint64_t inputs[4] = {1, NMMP_VM_SEED_DATA, mask, NMMP_VM_BUILD_ID};
    bool valid = nmmpNativeRun(&NMMP_ROOT_PROGRAM, inputs, 4, &seed);
    wipe(inputs, sizeof(inputs));
    if (!valid) { wipe(&mask, sizeof(mask)); return false; }
    void *memory = mmap(nullptr, sizeof(SeedContext), PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) { wipe(&seed, sizeof(seed)); wipe(&mask, sizeof(mask)); return false; }
    auto *context = static_cast<SeedContext *>(memory);
    uint64_t pad = deriveRuntimePad(memory, maskTag(mask));
    context->maskedSeed = seed ^ pad;
    context->seedPad = rotl64(pad, 17U) ^ kSeedPadCookie;
    context->maskTag = maskTag(mask);
    wipe(&pad, sizeof(pad)); wipe(&seed, sizeof(seed)); wipe(&mask, sizeof(mask));
    if (mprotect(memory, sizeof(SeedContext), PROT_READ)) {
        wipe(memory, sizeof(SeedContext)); munmap(memory, sizeof(SeedContext)); return false;
    }
    gSeed = context;
    return true;
}

extern "C"
bool vmCodecActivate(uint64_t bindingMask) {
    bool ready = vmInitRun(&gCodecInit, initializeSeed, &bindingMask);
    bool matched = ready && gSeed->maskTag == maskTag(bindingMask);
    wipe(&bindingMask, sizeof(bindingMask));
    return matched;
}

extern "C"
bool vmCodecGetSeed(uint64_t *seed) {
    if (!seed || !vmCodecIsActivated()) return false;
    uint64_t pad = rotr64(gSeed->seedPad ^ kSeedPadCookie, 17U);
    *seed = gSeed->maskedSeed ^ pad;
    wipe(&pad, sizeof(pad));
    return true;
}

extern "C"
bool vmCodecIsActivated(void) {
    return __atomic_load_n(&gCodecInit.state, __ATOMIC_ACQUIRE) == 2;
}

extern "C"
void vmCodecTransform(uint8_t *data,
                      uint32_t size,
                      uint32_t id,
                      uint32_t domain) {
    vmCodecTransformRange(data, size, id, domain, 0);
}

extern "C"
bool vmCodecTransformRange(uint8_t *data, uint32_t size, uint32_t id,
                           uint32_t domain, uint32_t offset) {
    if ((!data && size) || size > UINT32_MAX - offset) return false;
    uint64_t seed = 0;
    if (!vmCodecGetSeed(&seed)) return false;
    const uint64_t base = seed
            ^ ((uint64_t) id * UINT64_C(0x9e3779b97f4a7c15))
            ^ ((uint64_t) domain * UINT64_C(0xd6e8feb86659fd93));
    uint32_t i = 0;
    while (i < size) {
        const uint32_t pos = offset + i;
        uint64_t value = base ^ ((uint64_t) pos >> 3U);
        value = (value ^ (value >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27U)) * UINT64_C(0x94d049bb133111eb);
        value ^= value >> 31U;
        for (unsigned lane = pos & 7U; lane < 8U && i < size; ++lane, ++i) {
            data[i] ^= (uint8_t) ((value >> (lane * 8U)) & UINT64_C(0xff));
        }
        wipe(&value, sizeof(value));
    }
    wipe(&seed, sizeof(seed));
    return true;
}

extern "C"
uint32_t vmCodecHash(const uint8_t *data, uint32_t size) {
    uint32_t hash = UINT32_C(0x811c9dc5);
    for (uint32_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= UINT32_C(0x01000193);
    }
    return hash;
}
