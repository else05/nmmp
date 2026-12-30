#include "Bootstrap.h"
#include "BuildId.h"
#include "Envelope.h"
#include "Loader.h"
#include "Once.h"
#include "OuterGuard.h"
#include "ProtectionManifestConfig.h"
#include "Stage0.h"
#include "vendor/monocypher/monocypher.h"
#include "CheckLog.h"
#include <android/log.h>
#include <android/api-level.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <asm/unistd.h>
#include <sys/mman.h>
#endif

extern const unsigned char nmmp_payload[];
extern const size_t nmmp_payload_size;
extern const NmmpNativeProgram nmmp_stage0_programs[4];
static NmmpOnce load_once = NMMP_ONCE_INIT;
static NmmpModule *module;
static NmmpHostV1 host;
typedef struct { JavaVM *vm; void *reserved; } LoadArguments;

static uint64_t nanos(void) {
#if defined(__ANDROID__) && defined(__aarch64__)
    uint64_t cnt = 0;
    uint64_t freq = 0;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(cnt));
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq != 0) {
        const uint64_t sec = cnt / freq;
        uint64_t rem = cnt % freq;
        uint64_t div = freq;
        while (div > UINT64_C(18000000000)) {
            rem >>= 1;
            div >>= 1;
        }
        const uint64_t ns = sec * UINT64_C(1000000000) + (rem * UINT64_C(1000000000)) / div;
        return ns ? ns : UINT64_C(1);
    }
    struct timespec ts = {0, 0};
    register long x0 __asm__("x0") = CLOCK_MONOTONIC;
    register long x1 __asm__("x1") = (long)&ts;
    register long x8 __asm__("x8") = __NR_clock_gettime;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
    if (x0 != 0) return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
#else
    struct timespec time;
    return clock_gettime(CLOCK_MONOTONIC, &time) == 0
            ? (uint64_t)time.tv_sec * UINT64_C(1000000000) + (uint64_t)time.tv_nsec
            : 0;
#endif
}

typedef struct {
    uint64_t delta[3];
    uint8_t ran[3];
} OuterGuardState;

static uint64_t outer_host_probe_0(void *ctx, uint64_t salt, uint64_t mix_val) {
#if defined(NMMP_PROTECTION_POLICY_FLAGS) && ((NMMP_PROTECTION_POLICY_FLAGS) & 1u)
    OuterGuardState *state = (OuterGuardState *)ctx;
    if (!state->ran[0]) {
        state->delta[0] = nmmp_outer_check_tracer() != 0 ? UINT64_C(0x1111222233334444) : 0u;
        state->ran[0] = 1u;
    }
    return (salt ^ mix_val) ^ state->delta[0];
#else
    (void)ctx;
    return salt ^ mix_val;
#endif
}

static uint64_t outer_host_probe_1(void *ctx, uint64_t salt, uint64_t mix_val) {
#if defined(NMMP_PROTECTION_POLICY_FLAGS) && ((NMMP_PROTECTION_POLICY_FLAGS) & 1u)
    OuterGuardState *state = (OuterGuardState *)ctx;
    if (!state->ran[1]) {
        state->delta[1] = nmmp_outer_check_maps() != 0 ? UINT64_C(0x5555666677778888) : 0u;
        state->ran[1] = 1u;
    }
    return (salt ^ state->delta[1]) ^ mix_val;
#else
    (void)ctx;
    return salt ^ mix_val;
#endif
}

static uint64_t outer_host_probe_2(void *ctx, uint64_t salt, uint64_t mix_val) {
#if defined(NMMP_PROTECTION_POLICY_FLAGS) && ((NMMP_PROTECTION_POLICY_FLAGS) & 1u)
    OuterGuardState *state = (OuterGuardState *)ctx;
    if (!state->ran[2]) {
        state->delta[2] = nmmp_outer_check_ida_port() != 0 ? UINT64_C(0x9999aaaabbbbcccc) : 0u;
        state->ran[2] = 1u;
    }
    return salt ^ (mix_val ^ state->delta[2]);
#else
    (void)ctx;
    return salt ^ mix_val;
#endif
}

static void reclaim_payload_pages(const void *ptr, size_t size) {
#if defined(__ANDROID__) && defined(__aarch64__)
    long page = sysconf(_SC_PAGESIZE);
    if (!ptr || page <= 0 || (page & (page - 1)) || size < (size_t)page * 2u) return;
    const uintptr_t mask = (uintptr_t)page - 1u;
    const uintptr_t start = ((uintptr_t)ptr + mask) & ~mask;
    const uintptr_t end = ((uintptr_t)ptr + size) & ~mask;
    if (end > start) {
        register long x0 __asm__("x0") = (long)start;
        register long x1 __asm__("x1") = (long)(end - start);
        register long x2 __asm__("x2") = MADV_DONTNEED;
        register long x8 __asm__("x8") = __NR_madvise;
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    }
#else
    (void)ptr;
    (void)size;
#endif
}

static int initialize(void *opaque) {
    LoadArguments *args = opaque;
    int api = android_get_device_api_level();
    if (api != 26 && api != 27) return -1;
    JNIEnv *env = NULL;
    if ((*args->vm)->GetEnv(args->vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    uint8_t key[32] = {0}, *decoded = NULL;
    size_t decoded_size = 0;
    int error = -6;
    uint64_t start = nanos();
    OuterGuardState guard_state = {{0}, {0}};
    const uint64_t host_mask = start ^ (uint64_t)(uintptr_t)&guard_state ^ UINT64_C(0x9fb21c651e98df25);
    const uintptr_t p0 = (uintptr_t)outer_host_probe_0;
    const uintptr_t p1 = (uintptr_t)outer_host_probe_1;
    const uintptr_t p2 = (uintptr_t)outer_host_probe_2;
    uintptr_t code_start = p0 < p1 ? p0 : p1;
    if (p2 < code_start) code_start = p2;
    uintptr_t code_end = p0 > p1 ? p0 : p1;
    if (p2 > code_end) code_end = p2;
    if (code_end < UINTPTR_MAX) ++code_end;
    uintptr_t host_entries[3] = {
        nmmpNativeMaskHostFn(outer_host_probe_0, host_mask, 0u),
        nmmpNativeMaskHostFn(outer_host_probe_1, host_mask, 1u),
        nmmpNativeMaskHostFn(outer_host_probe_2, host_mask, 2u),
    };
    const NmmpNativeHostTable hosts = {host_entries, 3u, host_mask, &guard_state, code_start, code_end};
    const bool stage0_ok = nmmpRecoverStage0WithHosts(nmmp_stage0_programs, nmmp_build_id, &hosts, key);
    crypto_wipe(host_entries, sizeof(host_entries));
    crypto_wipe(&guard_state, sizeof(guard_state));
    if (!stage0_ok) goto failed;
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    uint64_t recovered = nanos();
#endif
    error = nmmp_open_payload(nmmp_payload, nmmp_payload_size, key, nmmp_build_id, &decoded, &decoded_size);
    crypto_wipe(key, sizeof(key));
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    uint64_t unpacked = nanos();
#endif
    if (error) goto failed;
    reclaim_payload_pages(nmmp_payload, nmmp_payload_size);
    error = nmmp_map_image(decoded, decoded_size, &module);
    nmmp_free_secret(decoded, decoded_size);
    decoded = NULL;
    if (error) goto failed;
    uint64_t mapped = nanos();
#if defined(NMMP_PROTECTION_POLICY_FLAGS) && ((NMMP_PROTECTION_POLICY_FLAGS) & 1u)
    /* Pure in-memory Stage0 + ChaCha20 unpack + private ELF map completes in <50ms.
       Exceeding 4s indicates single-stepping or heavy instrumentation (e.g. Stalker). */
    if (start && mapped >= start && (mapped - start) > UINT64_C(4000000000)) {
        error = -8;
        goto failed;
    }
#endif
    host.abi_version = NMMP_PRIVATE_BOOTSTRAP_ABI;
    host.struct_size = sizeof(host);
    memcpy(host.build_id, nmmp_build_id, 16);
    memcpy(host.manifest_id, NMMP_PROTECTION_MANIFEST_ID, 16);
    host.outer_anchor = &load_once;
    host.failure_state = &load_once.failed;
    host.image_start = nmmp_image_start(module);
    host.image_size = nmmp_image_size(module);
    host.segments = nmmp_image_segments(module, &host.segment_count);
    host.import_slots = nmmp_import_slots(module, &host.import_slot_count);
    error = nmmp_run_constructors(module);
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    uint64_t constructed = nanos();
#endif
    if (error || __atomic_load_n(&load_once.failed, __ATOMIC_ACQUIRE)) goto failed;
    NmmpInnerResultV1 result = {NMMP_PRIVATE_BOOTSTRAP_ABI, sizeof(result), {0}, {0}, JNI_ERR, -1};
    error = ((NmmpBootstrapV1)nmmp_bootstrap_address(module))(args->vm, args->reserved, &host, &result);
    if (error || result.abi_version != NMMP_PRIVATE_BOOTSTRAP_ABI || result.struct_size != sizeof(result) || result.error ||
        result.jni_version != JNI_VERSION_1_6 || memcmp(result.build_id, nmmp_build_id, 16) ||
        memcmp(result.manifest_id, NMMP_PROTECTION_MANIFEST_ID, 16) ||
        (*env)->ExceptionCheck(env) || __atomic_load_n(&load_once.failed, __ATOMIC_ACQUIRE)) {
        error = -5;
        goto failed;
    }
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    NMMP_LOG(ANDROID_LOG_INFO, "RuntimeLoader",
                        "ready id=%02x%02x%02x%02x bias=%p size=%zu unpack_us=%llu map_us=%llu constructors_us=%llu bootstrap_us=%llu key_us=%llu",
                        nmmp_build_id[0], nmmp_build_id[1], nmmp_build_id[2], nmmp_build_id[3],
                        (void *)nmmp_image_bias(module), nmmp_image_size(module),
                        (unsigned long long)((unpacked - start) / 1000),
                        (unsigned long long)((mapped - unpacked) / 1000),
                        (unsigned long long)((constructed - mapped) / 1000),
                        (unsigned long long)((nanos() - constructed) / 1000),
                        (unsigned long long)((recovered - start) / 1000));
#endif
    return 0;
failed:
    crypto_wipe(key, sizeof(key));
    __atomic_store_n(&load_once.failed, 1, __ATOMIC_RELEASE);
    nmmp_free_secret(decoded, decoded_size);
    nmmp_discard_image(module); /* Does nothing after constructors have started. */
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    NMMP_LOG(ANDROID_LOG_ERROR, "RuntimeLoader", "initialization failed (%d)", error);

#endif
    return -1;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    LoadArguments args = {vm, reserved};
    return nmmp_once(&load_once, initialize, &args) ? JNI_ERR : JNI_VERSION_1_6;
}
