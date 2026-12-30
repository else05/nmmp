#include "ProtectionPolicy.h"

#include "Arm64Syscall.h"
#include "ProtectionManifest.h"
#include "ProtectionPolicyInternal.h"
#include "ProcessMaps.h"
#include "NativeIntegrity.h"
#include "EnvironmentChecks.h"
#include "JavaEnvironmentChecks.h"
#include "ModuleOrigins.h"
#include "OuterIntegrity.h"
#include "ArtMethodChecks.h"
#include "ArtRuntimeIntegrity.h"
#include "VmCodecConfig.h"
#include "CheckLog.h"
#include "ProtectionEntryGuard.h"
#include "ProtectionMarker.h"
#include "PrivateLoaderState.h"
#include "VmCodec.h"
#include "JNIWrapper.h"
#include "NativeVm.h"
#include "NativeProgramConfig.h"
#if defined(__ANDROID__)
#include <android/api-level.h>
#endif

extern "C" {
void vmExecuteToken(void);
void vmInterpretReader(void);
}

#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <cstring>
#include <cstdlib>
#include <pthread.h>
#include <sys/mman.h>

NmmpProtectionEntryGuard nmmpProtectionEntryGuard = {};

#if defined(__ANDROID__) && defined(__aarch64__)
extern "C" __attribute__((noinline)) uint64_t nmmpMonotonicNanosHwSlow(void) {
    return nmmpMonotonicNanosHw();
}
extern "C" __attribute__((noinline)) uint64_t nmmpMonotonicNanosEntrySlow(void) {
    return nmmpMonotonicNanosFast(&nmmpProtectionEntryGuard);
}
#endif

namespace {

// A legal decision is non-zero and carries an independently encoded inverse.
// Integrity failure is terminal: a sampler may never replace it.
static uint64_t gDecision __attribute__((aligned(8))) =
        NMMP_ENCODED_DECISION(NMMP_PROTECTION_UNKNOWN, 0);
static const uint32_t kIntegrityLatchReady = UINT32_C(0x4e4d5259);
static const uint32_t kIntegrityLatchFailed = UINT32_C(0xb1b2ada6);
static uint32_t gIntegrityLatch = kIntegrityLatchReady;
static uint64_t gLastCheckNanos;
static uint64_t gStartedNanos;
static uint32_t gInitialized;
static uint32_t gSampling;
static uint64_t gRetryNanos;
static JavaVM *gJavaVm;
static int gCallerStackStatus = NMMP_CHECK_NOT_APPLICABLE;
static uint64_t gLastStackCheckNanos;
static uint32_t gStackChecking;
// A failed clock read invalidates freshness, not content integrity. Retry only
// the clock until it recovers; one sampler then establishes a fresh result.
static uint32_t gClockUnavailable;
static bool gAppDebugValid;
static bool gAppDebuggable;
static int gNativeIntegrity = NMMP_NATIVE_NOT_APPLICABLE;
static uint32_t gNativeShard;
static NmmpProtectionEvidence gStartupEnvironment = {};
static uint64_t gPoisonPad;
static uint64_t gEncodedPoison;
static uint64_t gPoisonNonce;
static uint32_t gPoisonEpoch;
static uint32_t gPoisonBusy;
static volatile uint32_t gAuxvAccessDetected;
static uint32_t gAuxvEscalated;
static uint32_t gNoNewPrivsActive;
static uint32_t gNoNewPrivsEscalated;
static uint32_t gEscalatedNativeTick;
static uint64_t gLastTimingCheckNanos;
static uint32_t gTimingEscalated;
static uint32_t gTimingConsecutiveHits;
static int gTimingRatioStatus = NMMP_CHECK_NOT_APPLICABLE;

// Cached android/os/Debug GlobalRef & jmethodIDs to avoid per-round JNI lookup.
static pthread_mutex_t gJavaDebugLock = PTHREAD_MUTEX_INITIALIZER;
static jclass gDebugClass;
static jmethodID gIsDebuggerConnected;
static jmethodID gWaitingForDebugger;

// Persistent background sampling worker (created lazily on first due round).
static pthread_mutex_t gWorkerMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gWorkerCond = PTHREAD_COND_INITIALIZER;
static pthread_t gWorkerThread;
static bool gWorkerRunning;
static bool gWorkerPending;
static bool gWorkerStop;
static bool gWorkerStopping;

#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
static uint64_t gDiagnosticRound;
static void logEvidence(const NmmpProtectionEvidence &evidence, uint32_t flags, bool startup) {
    struct Point { uint32_t bit, flag; const char *name; bool cached; };
    static const Point points[] = {
        {NMMP_CHECK_TRACER, NMMP_POLICY_CHECK_DEBUG, "TracerPid", false},
        {NMMP_CHECK_JAVA_DEBUG, NMMP_POLICY_CHECK_DEBUG, "JavaDebugger", false},
        {NMMP_CHECK_APP_DEBUG, NMMP_POLICY_CHECK_DEBUG, "ApplicationDebuggable", true},
        {NMMP_CHECK_IDA_PORT, NMMP_POLICY_CHECK_DEBUG, "ProcNetTcp23946", false},
        {NMMP_CHECK_ART_DEBUGGER, NMMP_POLICY_CHECK_DEBUG, "ArtDebuggerActive", false},
        {NMMP_CHECK_TIMING_RATIO, NMMP_POLICY_CHECK_DEBUG, "SyscallTimingRatio", false},
        {NMMP_CHECK_MAPS, NMMP_POLICY_CHECK_MAPS, "InjectedMaps", false},
        {NMMP_CHECK_MODULE_ORIGINS, NMMP_POLICY_CHECK_MAPS, "ModuleOrigins", false},
        {NMMP_CHECK_THREADS, NMMP_POLICY_CHECK_ENVIRONMENT, "ThreadNames", false},
        {NMMP_CHECK_PORT_PRIMARY, NMMP_POLICY_CHECK_ENVIRONMENT, "Loopback27042", false},
        {NMMP_CHECK_PORT_SECONDARY, NMMP_POLICY_CHECK_ENVIRONMENT, "Loopback27043", false},
        {NMMP_CHECK_FRAMEWORK_CLASSES, NMMP_POLICY_CHECK_ENVIRONMENT, "FrameworkClasses", true},
        {NMMP_CHECK_PACKAGE_CREATOR, NMMP_POLICY_CHECK_ENVIRONMENT, "PackageCreator", true},
        {NMMP_CHECK_APP_ENV, NMMP_POLICY_CHECK_ENVIRONMENT, "AppEnvironment", true}
    };
    unsigned executed = 0, cached = 0, disabled = 0, pass = 0, signal = 0, unknown = 0, na = 0;
    for (const auto &point : points) {
        const bool enabled = (flags & point.flag) != 0;
        const char *mode = !enabled ? "DISABLED" : point.cached && !startup ? "CACHED" : "EXECUTED";
        const char *status = !enabled ? "SKIPPED" : evidence.notApplicable & point.bit ? "NOT_APPLICABLE"
                : !(evidence.valid & point.bit) ? "UNKNOWN" : evidence.signals & point.bit ? "SIGNAL" : "PASS";
        if (!enabled) ++disabled;
        else {
            if (point.cached && !startup) ++cached; else ++executed;
            if (evidence.notApplicable & point.bit) ++na;
            else if (!(evidence.valid & point.bit)) ++unknown;
            else if (evidence.signals & point.bit) ++signal; else ++pass;
        }
        NMMP_CHECK_LOG("round=%llu point=%s mode=%s status=%s", (unsigned long long)gDiagnosticRound, point.name, mode, status);
    }
    NMMP_CHECK_LOG("round=%llu environment_points=%u executed=%u cached=%u disabled=%u pass=%u signal=%u unknown=%u not_applicable=%u",
                   (unsigned long long)gDiagnosticRound,
                   static_cast<unsigned>(sizeof(points) / sizeof(points[0])),
                   executed, cached, disabled, pass, signal, unknown, na);
}
#endif

static uint64_t monotonicNanos() {
    return nmmpMonotonicNanosFast(&nmmpProtectionEntryGuard);
}

#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
class NmmpDiagnosticTimer {
public:
    explicit NmmpDiagnosticTimer(const char *point)
            : point_(point), started_(monotonicNanos()) {}

    ~NmmpDiagnosticTimer() {
        const uint64_t finished = monotonicNanos();
        const bool valid = started_ != 0 && finished >= started_;
        const long long elapsed = valid
                ? static_cast<long long>((finished - started_) / UINT64_C(1000)) : -1;
        NMMP_CHECK_LOG("[RUNTIME_TIMING] round=%llu point=%s elapsed_us=%lld valid=%d",
                       (unsigned long long)gDiagnosticRound, point_, elapsed, valid ? 1 : 0);
    }

private:
    const char *point_;
    uint64_t started_;
};

#define NMMP_DIAGNOSTIC_TIMER_NAME2(prefix, line) prefix##line
#define NMMP_DIAGNOSTIC_TIMER_NAME(prefix, line) NMMP_DIAGNOSTIC_TIMER_NAME2(prefix, line)
#define NMMP_CHECK_TIMER(point) \
    NmmpDiagnosticTimer NMMP_DIAGNOSTIC_TIMER_NAME(nmmpDiagnosticTimer_, __LINE__)(point)
#else
#define NMMP_CHECK_TIMER(point)
#endif

static uint64_t intervalNanos(uint64_t now) {
    const uint64_t start = __atomic_load_n(&gStartedNanos, __ATOMIC_ACQUIRE);
    const uint64_t elapsed = start && now >= start ? now - start : 0;
    return elapsed < UINT64_C(180000000000) ? UINT64_C(5000000000)
            : elapsed < UINT64_C(300000000000) ? UINT64_C(10000000000)
            : UINT64_C(30000000000);
}

static void recordCheck(NmmpProtectionEvidence *evidence, uint32_t bit, NmmpCheckStatus status) {
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    const char *name = bit == NMMP_CHECK_THREADS ? "threads"
            : bit == NMMP_CHECK_PORT_PRIMARY ? "port27042"
            : bit == NMMP_CHECK_PORT_SECONDARY ? "port27043"
            : bit == NMMP_CHECK_FRAMEWORK_CLASSES ? "frameworkClasses"
            : bit == NMMP_CHECK_PACKAGE_CREATOR ? "packageCreator"
            : bit == NMMP_CHECK_IDA_PORT ? "idaPort23946"
            : bit == NMMP_CHECK_ART_DEBUGGER ? "artDebuggerActive"
            : bit == NMMP_CHECK_TIMING_RATIO ? "syscallTimingRatio"
            : bit == NMMP_CHECK_APP_ENV ? "appEnvironment" : "moduleOrigins";
    const char *result = status == NMMP_CHECK_PASS ? "PASS"
            : status == NMMP_CHECK_SIGNAL ? "SIGNAL"
            : status == NMMP_CHECK_UNKNOWN ? "UNKNOWN" : "NOT_APPLICABLE";
    NMMP_CHECK_LOG("check=%s status=%s", name, result);
#endif
    if (status == NMMP_CHECK_PASS || status == NMMP_CHECK_SIGNAL) evidence->valid |= bit;
    if (status == NMMP_CHECK_SIGNAL) evidence->signals |= bit;
    if (status == NMMP_CHECK_NOT_APPLICABLE) evidence->notApplicable |= bit;
}

static bool integrityLatchReady() {
    return __atomic_load_n(&gIntegrityLatch, __ATOMIC_ACQUIRE) == kIntegrityLatchReady;
}

static uint64_t ensurePoisonPad(uint64_t seedHint) {
    const uint64_t existing = __atomic_load_n(&gPoisonPad, __ATOMIC_ACQUIRE);
    if (existing) return existing;
    uint64_t x = seedHint ^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&gPoisonPad))
            ^ (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&nmmpProtectionEntryGuard)) << 13U)
            ^ NMMP_VM_BUILD_ID ^ UINT64_C(0x6c8e9cf570932bd5);
    x = (x ^ (x >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27U)) * UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31U;
    if (!x) x = UINT64_C(0x517cc1b727220a95);
    uint64_t expected = 0;
    if (__atomic_compare_exchange_n(&gPoisonPad, &expected, x, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return x;
    }
    return expected;
}

static uint64_t policyHostGuard(void *raw, uint64_t salt, uint64_t mixVal) {
    const uint32_t flags = raw ? *static_cast<const uint32_t *>(raw) : nmmpProtectionPolicyFlags();
    uint64_t delta = 0;
    if (__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE)) delta |= UINT64_C(1);
    if (!integrityLatchReady()) delta |= UINT64_C(2);
    if (__atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE)) delta |= UINT64_C(4);
    const int nativeIntegrity = __atomic_load_n(&gNativeIntegrity, __ATOMIC_ACQUIRE);
    if (nativeIntegrity != NMMP_NATIVE_MATCH
            && !(nativeIntegrity == NMMP_NATIVE_UNAVAILABLE && !(flags & NMMP_POLICY_ENFORCE))) {
        delta |= UINT64_C(8);
    }
    if ((flags & NMMP_POLICY_ENFORCE)
            && __atomic_load_n(&gCallerStackStatus, __ATOMIC_ACQUIRE) == NMMP_CHECK_SIGNAL) {
        delta |= UINT64_C(16);
    }
    return salt ^ mixVal ^ delta;
}

static uint64_t policyHostDecision(void *raw, uint64_t salt, uint64_t mixVal) {
    const uint32_t flags = raw ? *static_cast<const uint32_t *>(raw) : nmmpProtectionPolicyFlags();
    NmmpProtectionState state = NMMP_PROTECTION_UNKNOWN;
    uint32_t reasons = 0;
    const uint64_t encoded = __atomic_load_n(&gDecision, __ATOMIC_ACQUIRE);
    if (!nmmpProtectionDecodeDecision(encoded, &state, &reasons)) {
        return salt ^ mixVal ^ UINT64_C(0x80000000);
    }
    if (state == NMMP_PROTECTION_INTEGRITY_FAILURE) {
        return salt ^ mixVal ^ (UINT64_C(0x40000000) | (static_cast<uint64_t>(reasons) << 2U) | 3U);
    }
    if (!nmmpProtectionAllowState(flags, state)) {
        return salt ^ mixVal ^ ((static_cast<uint64_t>(reasons) << 2U) | static_cast<uint64_t>(state) | 1U);
    }
    return salt ^ mixVal;
}

static void refreshEncodedPoison(uint64_t padHint = 0) {
    const uint64_t pad = ensurePoisonPad(padHint);
    __atomic_add_fetch(&gPoisonEpoch, 1u, __ATOMIC_ACQ_REL);
    uint32_t idle = 0;
    if (!__atomic_compare_exchange_n(&gPoisonBusy, &idle, 1u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        // Active writer will observe the bumped epoch and re-evaluate with latest state.
        return;
    }
    uintptr_t codeStart = 0;
    uintptr_t codeEnd = 0;
#if defined(NMMP_PRIVATE_LINKER)
    if (nmmp_private_image_start && nmmp_private_image_size) {
        codeStart = reinterpret_cast<uintptr_t>(nmmp_private_image_start);
        codeEnd = codeStart + nmmp_private_image_size;
    }
#endif
    for (;;) {
        const uint32_t epoch = __atomic_load_n(&gPoisonEpoch, __ATOMIC_ACQUIRE);
        uint32_t flags = nmmpProtectionPolicyFlags();
        const uint64_t nonce = __atomic_add_fetch(&gPoisonNonce, UINT64_C(0x9e3779b97f4a7c15), __ATOMIC_RELAXED)
                ^ __atomic_load_n(&gLastCheckNanos, __ATOMIC_RELAXED);
        const uint64_t hostMask = pad ^ nonce ^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&flags));
        uintptr_t entries[2] = {
            nmmpNativeMaskHostFn(policyHostGuard, hostMask, 0u),
            nmmpNativeMaskHostFn(policyHostDecision, hostMask, 1u),
        };
        const NmmpNativeHostTable hosts = {entries, 2u, hostMask, &flags, codeStart, codeEnd};
        const uint64_t inputs[3] = {NMMP_VM_BUILD_ID, pad, nonce};
        uint64_t encoded = 0;
        const bool ok = nmmpNativeRunWithHosts(&NMMP_POLICY_PROGRAM, inputs, 3u, &hosts, &encoded);
        volatile uint8_t *wipeEntries = reinterpret_cast<volatile uint8_t *>(entries);
        for (size_t i = 0; i < sizeof(entries); ++i) wipeEntries[i] = 0;
        if (!ok) {
            encoded = pad ^ UINT64_C(0x9e3779b97f4a7c15);
        }
        __atomic_store_n(&gEncodedPoison, encoded, __ATOMIC_RELEASE);
        if (__atomic_load_n(&gPoisonEpoch, __ATOMIC_ACQUIRE) == epoch) {
            __atomic_store_n(&gPoisonBusy, 0u, __ATOMIC_RELEASE);
            if (__atomic_load_n(&gPoisonEpoch, __ATOMIC_ACQUIRE) == epoch) return;
            idle = 0;
            if (!__atomic_compare_exchange_n(&gPoisonBusy, &idle, 1u, false,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
        }
    }
}

static void markIntegrityFailureState() {
    const uint32_t previous = __atomic_exchange_n(&gIntegrityLatch, kIntegrityLatchFailed, __ATOMIC_ACQ_REL);
    __atomic_store_n(&gDecision,
                     nmmpProtectionEncodeDecision(NMMP_PROTECTION_INTEGRITY_FAILURE,
                                                  NMMP_REASON_INTEGRITY),
                     __ATOMIC_RELEASE);
    refreshEncodedPoison();
    if (previous == kIntegrityLatchReady
            && (nmmpProtectionPolicyFlags() & NMMP_POLICY_ENFORCE)) {
        nmmpProtectionMarkerPersist();
    }
}

static bool loadDecision(NmmpProtectionState *state, uint32_t *reasons) {
    const uint64_t encoded = __atomic_load_n(&gDecision, __ATOMIC_ACQUIRE);
    if (nmmpProtectionDecodeDecision(encoded, state, reasons) && integrityLatchReady()) return true;
    markIntegrityFailureState();
    *state = NMMP_PROTECTION_INTEGRITY_FAILURE;
    *reasons = NMMP_REASON_INTEGRITY;
    return false;
}

static void publish(const NmmpProtectionDecision &result) {
    uint64_t previous = __atomic_load_n(&gDecision, __ATOMIC_ACQUIRE);
    const uint64_t next = nmmpProtectionEncodeDecision(result.state, result.reasons);
    for (;;) {
        NmmpProtectionState state;
        uint32_t reasons;
        if (!integrityLatchReady()) {
            refreshEncodedPoison();
            return;
        }
        if (!nmmpProtectionDecodeDecision(previous, &state, &reasons)) {
            markIntegrityFailureState();
            return;
        }
        if (state == NMMP_PROTECTION_INTEGRITY_FAILURE) {
            refreshEncodedPoison();
            return;
        }
        if (__atomic_compare_exchange_n(&gDecision, &previous, next, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            refreshEncodedPoison();
            return;
        }
    }
}

static void applyArtEvidence(NmmpProtectionDecision *result,
                             const NmmpMapsSnapshot *maps,
                             const NmmpLoadedModules *modules) {
    NmmpCheckStatus owners;
    NmmpNativeIntegrityResult art;
    {
        NMMP_CHECK_TIMER("ArtMethod");
        art = nmmpVerifyArtMethodsWithSnapshots(&owners, maps, modules);
    }
    NMMP_CHECK_LOG("point=RegisteredArtMethods status=%d (0=MATCH 1=MISMATCH -1=UNAVAILABLE 2=NOT_APPLICABLE)", (int)art);
    NMMP_CHECK_LOG("point=QuickEntryOwners status=%d (0=PASS 1=SIGNAL 2=UNKNOWN 3=NOT_APPLICABLE)", (int)owners);
    if (art == NMMP_NATIVE_MISMATCH) {
        result->state = NMMP_PROTECTION_SUSPICIOUS;
        result->reasons |= NMMP_REASON_ART_ENTRY;
        return;
    }
    if (art == NMMP_NATIVE_UNAVAILABLE || owners == NMMP_CHECK_UNKNOWN) {
        result->reasons |= NMMP_REASON_ART_UNAVAILABLE;
        if (result->state == NMMP_PROTECTION_CLEAN) result->state = NMMP_PROTECTION_UNKNOWN;
    }
    if (owners == NMMP_CHECK_SIGNAL) {
        result->state = NMMP_PROTECTION_SUSPICIOUS;
        result->reasons |= NMMP_REASON_ART_ENTRY;
    }
}

static void decodePolicyXor(const volatile uint8_t *encoded, size_t size, char *out) {
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<char>(encoded[i] ^ 0x5a);
    out[size] = '\0';
}

static bool readProcFile(const char *path, char *buffer, size_t capacity,
                         size_t *size, bool verifyNonMappable, bool *spoofed) {
    if (spoofed) *spoofed = false;
    if (!path || !buffer || capacity < 2 || !size) return false;
    const long descriptor = nmmpRawOpenAt(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (descriptor < 0) return false;
    const int fd = static_cast<int>(descriptor);
    if (verifyNonMappable) {
        // Real procfs /proc/self/status rejects mmap with -ENODEV. A successful
        // mapping proves the path was redirected to a spoofed regular file.
        const long mapped = nmmpRawMmap(nullptr, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        if (mapped != -ENOSYS
                && static_cast<unsigned long>(mapped) < static_cast<unsigned long>(-4095L)) {
            nmmpRawMunmap(reinterpret_cast<void *>(mapped), 4096);
            nmmpRawClose(fd);
            if (spoofed) *spoofed = true;
            *size = 0;
            buffer[0] = '\0';
            return true;
        }
    }
    size_t used = 0;
    bool valid = true;
    while (used + 1 < capacity) {
        long count = nmmpRawRead(fd, buffer + used, capacity - used - 1);
        if (count == -EINTR) continue;
        if (count < 0) { valid = false; break; }
        if (count == 0) break;
        used += static_cast<size_t>(count);
    }
    if (valid && used + 1 == capacity) {
        char extra;
        long count;
        do {
            count = nmmpRawRead(fd, &extra, 1);
        } while (count == -EINTR);
        valid = count == 0;
    }
    nmmpRawClose(fd);
    buffer[used] = '\0';
    *size = used;
    return valid;
}

static bool readProc(const char *path, char *buffer, size_t capacity, size_t *size) {
    return readProcFile(path, buffer, capacity, size, false, nullptr);
}

static bool tracerPid(bool *traced, bool *noNewPrivs) {
    if (noNewPrivs) *noNewPrivs = false;
    // XOR 0x5a: "/proc/self/status", "TracerPid:", "NoNewPrivs:"
    static const volatile uint8_t kStatusPath[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x29,0x2e,0x3b,0x2e,0x2f,0x29
    };
    static const volatile uint8_t kTracerKey[] = {
            0x0e,0x28,0x3b,0x39,0x3f,0x28,0x0a,0x33,0x3e,0x60
    };
    static const volatile uint8_t kNoNewPrivsKey[] = {
            0x14,0x35,0x14,0x3f,0x2d,0x0a,0x28,0x33,0x2c,0x29,0x60
    };
    char statusPath[sizeof(kStatusPath) + 1];
    for (size_t i = 0; i < sizeof(kStatusPath); ++i) statusPath[i] = static_cast<char>(kStatusPath[i] ^ 0x5a);
    statusPath[sizeof(kStatusPath)] = '\0';
    char buffer[16384];
    size_t size = 0;
    bool spoofed = false;
    const bool ok = readProcFile(statusPath, buffer, sizeof(buffer), &size, true, &spoofed);
    std::memset(statusPath, 0, sizeof(statusPath));
    if (!ok) return false;
    if (spoofed) {
        *traced = true;
        return true;
    }
    if (noNewPrivs) {
        bool checkPrivs = true;
#if defined(__ANDROID__) && defined(__aarch64__)
        const int api = android_get_device_api_level();
        const long curUid = nmmpRawGetuid();
        checkPrivs = (api == 26 || api == 27) && curUid >= 0 && (curUid % 100000L) < 90000L;
#endif
        if (checkPrivs) {
            char privsKey[sizeof(kNoNewPrivsKey) + 1];
            decodePolicyXor(kNoNewPrivsKey, sizeof(kNoNewPrivsKey), privsKey);
            const char *privField = std::strstr(buffer, privsKey);
            std::memset(privsKey, 0, sizeof(privsKey));
            if (privField && (privField == buffer || privField[-1] == '\n')) {
                privField += sizeof(kNoNewPrivsKey);
                while (*privField == ' ' || *privField == '\t') ++privField;
                if (*privField >= '1' && *privField <= '9') *noNewPrivs = true;
            }
        }
    }
    char tracerKey[sizeof(kTracerKey) + 1];
    for (size_t i = 0; i < sizeof(kTracerKey); ++i) tracerKey[i] = static_cast<char>(kTracerKey[i] ^ 0x5a);
    tracerKey[sizeof(kTracerKey)] = '\0';
    const char *field = std::strstr(buffer, tracerKey);
    std::memset(tracerKey, 0, sizeof(tracerKey));
    if (!field) return false;
    field += sizeof(kTracerKey);
    while (*field == ' ' || *field == '\t') ++field;
    unsigned value = 0;
    bool digit = false;
    while (*field >= '0' && *field <= '9') {
        digit = true;
        if (value > 1000000U) return false;
        value = value * 10U + static_cast<unsigned>(*field++ - '0');
    }
    *traced = digit && value != 0;
    return digit;
}

static NmmpCheckStatus probeSyscallTimingRatio(bool tightened) {
    // Require raw getpid() baseline (non-openat syscall unaffected by seccomp-BPF openat traps).
    if (nmmpRawGetpid() < 0) return NMMP_CHECK_NOT_APPLICABLE;
    // XOR 0x5a: "/proc/self/status"
    static const volatile uint8_t kStatusPath[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x29,0x2e,0x3b,0x2e,0x2f,0x29
    };
    char statusPath[sizeof(kStatusPath) + 1];
    decodePolicyXor(kStatusPath, sizeof(kStatusPath), statusPath);

    uint64_t statusNs[3] = {0, 0, 0};
    uint64_t baseNs[3] = {0, 0, 0};
    uint32_t statusIters[3] = {0, 0, 0};
    bool applicable = true;
    // Per-batch cap (~40ms) bounds background latency while still evaluating the completed count,
    // so heavy ptrace/Stalker/seccomp interception cannot escape via timeout.
    static const uint64_t kBatchBudgetNs = UINT64_C(40000000);
    for (unsigned batch = 0; batch < 3u && applicable; ++batch) {
        const uint64_t s0 = monotonicNanos();
        if (!s0) { applicable = false; break; }
        uint32_t done = 0;
        uint64_t s1 = 0;
        for (uint32_t i = 0; i < NMMP_TIMING_BATCH_ITERS; ++i) {
            const long fd = nmmpRawOpenAt(AT_FDCWD, statusPath, O_RDONLY | O_CLOEXEC, 0);
            if (fd < 0) { applicable = false; break; }
            nmmpRawClose(static_cast<int>(fd));
            done = i + 1u;
            if (i == 0u || (done & 7u) == 0u) {
                const uint64_t now = monotonicNanos();
                if (!now || now < s0) { applicable = false; break; }
                if (done == NMMP_TIMING_BATCH_ITERS || now - s0 >= kBatchBudgetNs) {
                    s1 = now;
                    break;
                }
            }
        }
        if (!applicable || !done) { applicable = false; break; }
        if (!s1) s1 = monotonicNanos();
        if (!s1 || s1 <= s0) { applicable = false; break; }
        statusNs[batch] = s1 - s0;
        statusIters[batch] = done;

        const uint64_t b0 = monotonicNanos();
        for (uint32_t i = 0; i < NMMP_TIMING_BATCH_ITERS; ++i) {
            if (nmmpRawGetpid() < 0) { applicable = false; break; }
        }
        const uint64_t b1 = monotonicNanos();
        if (!applicable || !b0 || !b1 || b1 <= b0) { applicable = false; break; }
        baseNs[batch] = b1 - b0;
    }
    std::memset(statusPath, 0, sizeof(statusPath));
    if (!applicable) return NMMP_CHECK_NOT_APPLICABLE;
    const unsigned verdict = nmmpEvaluateSyscallTimingRatio(statusNs, baseNs, statusIters, tightened);
    return verdict == 1u ? NMMP_CHECK_SIGNAL
            : verdict == 0u ? NMMP_CHECK_PASS : NMMP_CHECK_NOT_APPLICABLE;
}

static uint8_t lower(uint8_t value) {
    return value >= 'A' && value <= 'Z' ? static_cast<uint8_t>(value + ('a' - 'A')) : value;
}

static bool matchesEncodedAt(const char *data, size_t size, size_t pos,
                             const uint8_t *encoded, size_t encodedSize) {
    if (pos + encodedSize > size) return false;
    for (size_t j = 1; j < encodedSize; ++j) {
        if ((lower(static_cast<uint8_t>(data[pos + j])) ^ 0x5a) != encoded[j]) return false;
    }
    return true;
}

static void scanInjectedMaps(const NmmpMapsSnapshot *snapshot, bool *injected) {
    static const uint8_t kFrida[]     = {0x3c,0x28,0x33,0x3e,0x3b};                  // frida (5)
    static const uint8_t kXposed[]    = {0x22,0x2a,0x35,0x29,0x3f,0x3e};             // xposed (6)
    static const uint8_t kSubstrate[] = {0x29,0x2f,0x38,0x29,0x2e,0x28,0x3b,0x2e,0x3f}; // substrate (9)
    static const uint8_t kZygisk[]    = {0x20,0x23,0x3d,0x33,0x29,0x31};             // zygisk (6)
    static const uint8_t kMagisk[]    = {0x37,0x3b,0x3d,0x33,0x29,0x31};             // magisk (6)
    static const uint8_t kSandhook[]  = {0x29,0x3b,0x34,0x3e,0x32,0x35,0x35,0x31};   // sandhook (8)
    *injected = false;
    for (size_t entry = 0; entry < snapshot->count && !*injected; ++entry) {
        if (!(snapshot->entries[entry].permissions & NMMP_MAP_EXEC)) continue;
        const char *name = nmmpMappingName(snapshot, snapshot->entries + entry);
        if (!name || !*name) continue;
        const size_t size = std::strlen(name);
        if (size < 5u) continue;
        for (size_t i = 0; i + 5u <= size; ++i) {
            const uint8_t c = lower(static_cast<uint8_t>(name[i]));
            switch (c) {
                case 'f':
                    if (matchesEncodedAt(name, size, i, kFrida, sizeof(kFrida))) { *injected = true; return; }
                    break;
                case 'x':
                    if (!(i > 0 && lower(static_cast<uint8_t>(name[i - 1])) == 'e')
                            && matchesEncodedAt(name, size, i, kXposed, sizeof(kXposed))) { *injected = true; return; }
                    break;
                case 's':
                    if (matchesEncodedAt(name, size, i, kSubstrate, sizeof(kSubstrate))
                            || matchesEncodedAt(name, size, i, kSandhook, sizeof(kSandhook))) { *injected = true; return; }
                    break;
                case 'z':
                    if (matchesEncodedAt(name, size, i, kZygisk, sizeof(kZygisk))) { *injected = true; return; }
                    break;
                case 'm':
                    if (matchesEncodedAt(name, size, i, kMagisk, sizeof(kMagisk))) { *injected = true; return; }
                    break;
                default:
                    break;
            }
        }
    }
}

static bool javaDebugState(JNIEnv *env, bool *debugged) {
    if (!env || env->ExceptionCheck()) return false;
    jclass cachedClass = nullptr;
    jmethodID connected = nullptr;
    jmethodID waiting = nullptr;
    pthread_mutex_lock(&gJavaDebugLock);
    cachedClass = gDebugClass;
    connected = gIsDebuggerConnected;
    waiting = gWaitingForDebugger;
    pthread_mutex_unlock(&gJavaDebugLock);

    if (cachedClass && connected && waiting) {
        const bool connectedValue = env->CallStaticBooleanMethod(cachedClass, connected);
        bool valid = !env->ExceptionCheck();
        const bool waitingValue = valid && env->CallStaticBooleanMethod(cachedClass, waiting);
        valid = valid && !env->ExceptionCheck();
        *debugged = valid && (connectedValue || waitingValue);
        return valid;
    }

    // XOR 0x5a: "android/os/Debug", "isDebuggerConnected", "waitingForDebugger", "()Z"
    static const volatile uint8_t kDebugCls[] = {
            0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x35,0x29,0x75,0x1e,0x3f,0x38,0x2f,0x3d
    };
    static const volatile uint8_t kIsDbgConn[] = {
            0x33,0x29,0x1e,0x3f,0x38,0x2f,0x3d,0x3d,0x3f,0x28,0x19,0x35,0x34,0x34,0x3f,0x39,0x2e,0x3f,0x3e
    };
    static const volatile uint8_t kWaitDbg[] = {
            0x2d,0x3b,0x33,0x2e,0x33,0x34,0x3d,0x1c,0x35,0x28,0x1e,0x3f,0x38,0x2f,0x3d,0x3d,0x3f,0x28
    };
    static const volatile uint8_t kBoolSig[] = {0x72,0x73,0x00};
    char nameBuf[32];
    char sigBuf[8];
    decodePolicyXor(kDebugCls, sizeof(kDebugCls), nameBuf);
    jclass debugClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!debugClass) return false;
    decodePolicyXor(kBoolSig, sizeof(kBoolSig), sigBuf);
    decodePolicyXor(kIsDbgConn, sizeof(kIsDbgConn), nameBuf);
    connected = env->GetStaticMethodID(debugClass, nameBuf, sigBuf);
    decodePolicyXor(kWaitDbg, sizeof(kWaitDbg), nameBuf);
    waiting = connected && !env->ExceptionCheck()
            ? env->GetStaticMethodID(debugClass, nameBuf, sigBuf) : nullptr;
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!connected || !waiting || env->ExceptionCheck()) {
        env->DeleteLocalRef(debugClass);
        return false;
    }
    const bool connectedValue = env->CallStaticBooleanMethod(debugClass, connected);
    bool valid = !env->ExceptionCheck();
    const bool waitingValue = valid && env->CallStaticBooleanMethod(debugClass, waiting);
    valid = valid && !env->ExceptionCheck();
    if (valid && env->functions && env->functions->NewGlobalRef) {
        jclass globalRef = static_cast<jclass>(env->NewGlobalRef(debugClass));
        if (globalRef && !env->ExceptionCheck()) {
            bool discard = false;
            pthread_mutex_lock(&gJavaDebugLock);
            if (!gDebugClass) {
                gDebugClass = globalRef;
                gIsDebuggerConnected = connected;
                gWaitingForDebugger = waiting;
            } else {
                discard = true;
            }
            pthread_mutex_unlock(&gJavaDebugLock);
            if (discard && env->functions->DeleteGlobalRef) {
                env->DeleteGlobalRef(globalRef);
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }
    env->DeleteLocalRef(debugClass);
    *debugged = valid && (connectedValue || waitingValue);
    return valid;
}

static bool applicationDebuggable(JNIEnv *env, jobject context, bool *debuggable) {
    if (!env || !context || env->ExceptionCheck()) return false;
    static const volatile uint8_t kGetAppInfo[] = {
            0x3d,0x3f,0x2e,0x1b,0x2a,0x2a,0x36,0x33,0x39,0x3b,0x2e,0x33,0x35,0x34,0x13,0x34,0x3c,0x35
    };
    static const volatile uint8_t kGetAppInfoSig[] = {
            0x72,0x73,0x16,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x39,0x35,0x34,0x2e,0x3f,
            0x34,0x2e,0x75,0x2a,0x37,0x75,0x1b,0x2a,0x2a,0x36,0x33,0x39,0x3b,0x2e,0x33,0x35,
            0x34,0x13,0x34,0x3c,0x35,0x61
    };
    static const volatile uint8_t kFlagsField[] = {0x3c,0x36,0x3b,0x3d,0x29};
    char nameBuf[24];
    char sigBuf[44];
    jclass contextClass = env->GetObjectClass(context);
    if (!contextClass) return false;
    decodePolicyXor(kGetAppInfo, sizeof(kGetAppInfo), nameBuf);
    decodePolicyXor(kGetAppInfoSig, sizeof(kGetAppInfoSig), sigBuf);
    jmethodID method = env->GetMethodID(contextClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    env->DeleteLocalRef(contextClass);
    if (!method || env->ExceptionCheck()) {
        return false;
    }
    jobject info = env->CallObjectMethod(context, method);
    if (!info || env->ExceptionCheck()) {
        if (info) env->DeleteLocalRef(info);
        return false;
    }
    jclass infoClass = env->GetObjectClass(info);
    decodePolicyXor(kFlagsField, sizeof(kFlagsField), nameBuf);
    jfieldID flags = infoClass ? env->GetFieldID(infoClass, nameBuf, "I") : nullptr;
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!infoClass || !flags || env->ExceptionCheck()) {
        if (infoClass) env->DeleteLocalRef(infoClass);
        env->DeleteLocalRef(info);
        return false;
    }
    *debuggable = (env->GetIntField(info, flags) & 2) != 0;
    const bool valid = !env->ExceptionCheck();
    env->DeleteLocalRef(infoClass);
    env->DeleteLocalRef(info);
    return valid;
}

static NmmpNativeIntegrityResult verifyImages(bool full, bool skipPrivate, bool skipOuter) {
    const uint32_t shard = full ? 0 : __atomic_fetch_add(&gNativeShard, 1, __ATOMIC_RELAXED)
            % NMMP_EXECUTABLE_SHARD_COUNT;
    NmmpNativeIntegrityResult inner = NMMP_NATIVE_MATCH;
    if (!skipPrivate) {
        NMMP_CHECK_LOG("point=PrivateImage BEGIN child_checks=GOT,PF_X mode=%s shard=%u",
                       full ? "FULL" : "SHARD", shard);
        {
            NMMP_CHECK_TIMER("PrivateImage");
            inner = full ? nmmpVerifyPrivateImage() : nmmpVerifyPrivateImageShard(shard);
        }
        NMMP_CHECK_LOG("point=PrivateImage status=%d (0=MATCH 1=MISMATCH -1=UNAVAILABLE 2=NOT_APPLICABLE)", (int)inner);
        if (inner == NMMP_NATIVE_UNAVAILABLE || inner == NMMP_NATIVE_MISMATCH) {
            NMMP_CHECK_LOG("point=OuterImage status=SKIPPED reason=private_image_failed");
            return inner;
        }
    }
#if defined(NMMP_PRIVATE_LINKER) && NMMP_VM_SIGNATURE_BINDING
    if (skipOuter) {
        NMMP_CHECK_LOG("point=OuterImage status=SKIPPED reason=startup_already_verified");
        return inner;
    }
    NMMP_CHECK_LOG("point=OuterImage BEGIN child_checks=GOT,PF_X mode=%s shard=%u",
                   full ? "FULL" : "SHARD", shard);
    NmmpNativeIntegrityResult outer;
    {
        NMMP_CHECK_TIMER("OuterImage");
        outer = full ? nmmpVerifyOuterImage() : nmmpVerifyOuterImageShard(shard);
    }
    NMMP_CHECK_LOG("point=OuterImage status=%d (0=MATCH 1=MISMATCH -1=UNAVAILABLE 2=NOT_APPLICABLE)", (int)outer);
    return outer;
#else
    (void)skipOuter;
    NMMP_CHECK_LOG("point=OuterImage status=NOT_APPLICABLE");
    return inner;
#endif
}

static void sample(JNIEnv *env, jobject context,
                   bool skipStartupPrivate = false,
                   bool skipStartupOuter = false,
                   bool isBackgroundWorker = false,
                   uint64_t nowNanos = 0) {
    const uint32_t flags = nmmpProtectionPolicyFlags();
    NMMP_CHECK_LOG("round=%llu BEGIN groups=19 (environment=11 ART_entries=3 ArtMethod=1 entryOwners=1 callerStack=1 images=2) flags=0x%x native_codes=0:MATCH,1:MISMATCH,-1:UNAVAILABLE,2:NOT_APPLICABLE",
                   (unsigned long long)++gDiagnosticRound, flags);
    NMMP_CHECK_TIMER("RoundTotal");
    NmmpProtectionEvidence evidence = {};
    bool noNewPrivs = false;
    const bool auxvTriggered = __atomic_load_n(&gAuxvAccessDetected, __ATOMIC_ACQUIRE) != 0;
    if (flags & NMMP_POLICY_CHECK_ENVIRONMENT) {
        if (!__atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE)) {
            NmmpCheckStatus frameworkClasses;
            {
                NMMP_CHECK_TIMER("FrameworkClasses");
                frameworkClasses = nmmpCheckFrameworkClasses(env, context);
            }
            recordCheck(&gStartupEnvironment, NMMP_CHECK_FRAMEWORK_CLASSES, frameworkClasses);
            NmmpCheckStatus packageCreator;
            {
                NMMP_CHECK_TIMER("PackageCreator");
                packageCreator = nmmpCheckPackageCreator(env);
            }
            recordCheck(&gStartupEnvironment, NMMP_CHECK_PACKAGE_CREATOR, packageCreator);
            NmmpCheckStatus appEnv;
            {
                NMMP_CHECK_TIMER("AppEnvironment");
                appEnv = nmmpCheckAppEnvironment(env, context, NMMP_VM_PACKAGE_NAME);
            }
            recordCheck(&gStartupEnvironment, NMMP_CHECK_APP_ENV, appEnv);
        }
        evidence = gStartupEnvironment;
        NmmpCheckStatus threads;
        {
            NMMP_CHECK_TIMER("ThreadNames");
            threads = nmmpCheckThreadNames();
        }
        recordCheck(&evidence, NMMP_CHECK_THREADS, threads);
        NmmpCheckStatus primaryPort;
        {
            NMMP_CHECK_TIMER("Loopback27042");
            primaryPort = nmmpProbeLoopbackPort(27042);
        }
        recordCheck(&evidence, NMMP_CHECK_PORT_PRIMARY, primaryPort);
        NmmpCheckStatus secondaryPort;
        {
            NMMP_CHECK_TIMER("Loopback27043");
            secondaryPort = nmmpProbeLoopbackPort(27043);
        }
        recordCheck(&evidence, NMMP_CHECK_PORT_SECONDARY, secondaryPort);
    }
    if (flags & NMMP_POLICY_CHECK_DEBUG) {
        bool traced = false, javaDebugged = false;
        bool processValid;
        {
            NMMP_CHECK_TIMER("TracerPid");
            processValid = tracerPid(&traced, &noNewPrivs);
        }
        if (noNewPrivs) __atomic_store_n(&gNoNewPrivsActive, 1u, __ATOMIC_RELEASE);
        bool javaValid;
        {
            NMMP_CHECK_TIMER("JavaDebugger");
            javaValid = javaDebugState(env, &javaDebugged);
        }
        if (context) {
            NMMP_CHECK_TIMER("ApplicationDebuggable");
            gAppDebugValid = applicationDebuggable(env, context, &gAppDebuggable);
        }
        if (processValid) evidence.valid |= NMMP_CHECK_TRACER;
        if (javaValid) evidence.valid |= NMMP_CHECK_JAVA_DEBUG;
        if (gAppDebugValid) evidence.valid |= NMMP_CHECK_APP_DEBUG;
        if (processValid && traced) evidence.signals |= NMMP_CHECK_TRACER;
        if (javaValid && javaDebugged) evidence.signals |= NMMP_CHECK_JAVA_DEBUG;
        if (gAppDebugValid && gAppDebuggable) evidence.signals |= NMMP_CHECK_APP_DEBUG;
        NmmpCheckStatus idaPort;
        {
            NMMP_CHECK_TIMER("ProcNetTcp23946");
            idaPort = nmmpCheckProcNetTcpPort(23946);
        }
        recordCheck(&evidence, NMMP_CHECK_IDA_PORT, idaPort);
        NmmpCheckStatus timingStatus = static_cast<NmmpCheckStatus>(
                __atomic_load_n(&gTimingRatioStatus, __ATOMIC_ACQUIRE));
        if (isBackgroundWorker) {
            const bool tightened = noNewPrivs
                    || __atomic_load_n(&gNoNewPrivsActive, __ATOMIC_ACQUIRE) != 0
                    || auxvTriggered;
            const bool newlyTightened = tightened
                    && __atomic_exchange_n(&gTimingEscalated, 1u, __ATOMIC_ACQ_REL) == 0u;
            const uint64_t cooldown = tightened ? UINT64_C(30000000000) : UINT64_C(60000000000);
            const uint64_t lastTiming = __atomic_load_n(&gLastTimingCheckNanos, __ATOMIC_ACQUIRE);
            const uint32_t hits = __atomic_load_n(&gTimingConsecutiveHits, __ATOMIC_ACQUIRE);
            const bool due = lastTiming == 0
                    || newlyTightened
                    || hits == 1u
                    || (nowNanos >= lastTiming && nowNanos - lastTiming >= cooldown);
            if (due) {
                NMMP_CHECK_TIMER("SyscallTimingRatio");
                const NmmpCheckStatus rawTiming = probeSyscallTimingRatio(tightened);
                if (rawTiming == NMMP_CHECK_SIGNAL) {
                    const uint32_t nextHits = hits + 1u;
                    __atomic_store_n(&gTimingConsecutiveHits, nextHits, __ATOMIC_RELEASE);
                    timingStatus = nextHits >= 2u ? NMMP_CHECK_SIGNAL : NMMP_CHECK_PASS;
                } else if (rawTiming == NMMP_CHECK_PASS) {
                    __atomic_store_n(&gTimingConsecutiveHits, 0u, __ATOMIC_RELEASE);
                    timingStatus = NMMP_CHECK_PASS;
                } else {
                    __atomic_store_n(&gTimingConsecutiveHits, 0u, __ATOMIC_RELEASE);
                    timingStatus = NMMP_CHECK_NOT_APPLICABLE;
                }
                __atomic_store_n(&gTimingRatioStatus, timingStatus, __ATOMIC_RELEASE);
                __atomic_store_n(&gLastTimingCheckNanos, nowNanos ? nowNanos : UINT64_C(1), __ATOMIC_RELEASE);
            }
        }
        recordCheck(&evidence, NMMP_CHECK_TIMING_RATIO, timingStatus);
        NMMP_CHECK_LOG("debug tracer_valid=%d tracer=%d nonewprivs=%d auxv=%d java_valid=%d java=%d app_valid=%d app=%d ida=%d timing=%d",
                       processValid, traced, noNewPrivs, auxvTriggered, javaValid, javaDebugged, gAppDebugValid, gAppDebuggable, (int)idaPort, (int)timingStatus);
    }

    // Share one /proc/self/maps and one dl_iterate_phdr snapshot across the entire round.
    // Ephemeral mmap/munmap avoids holding ~426 KB of Private Dirty RAM permanently between scans.
    NmmpMapsSnapshot *sharedMaps = nullptr;
    NmmpLoadedModules sharedModules = {};
    bool mapsReady = false;
    bool modulesReady = false;
    if (flags & NMMP_POLICY_CHECK_MAPS) {
        bool injected = false;
        NmmpCheckStatus origins = NMMP_CHECK_UNKNOWN;
        {
            NMMP_CHECK_TIMER("MapsTotal");
            void *mapsMem = mmap(nullptr, sizeof(NmmpMapsSnapshot),
                                 PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            sharedMaps = (mapsMem != MAP_FAILED) ? static_cast<NmmpMapsSnapshot *>(mapsMem) : nullptr;
            if (sharedMaps) {
                {
                    NMMP_CHECK_TIMER("ProcessMaps");
                    nmmpReadProcessMaps(sharedMaps);
                }
                if (sharedMaps->status == NMMP_MAPS_COMPLETE) {
                    mapsReady = true;
                    uintptr_t anchor = 0;
#if defined(NMMP_PRIVATE_LINKER)
                    anchor = reinterpret_cast<uintptr_t>(nmmp_private_failure_state);
#endif
                    nmmpReadLoadedModules(&sharedModules, anchor);
                    modulesReady = sharedModules.complete;
                    {
                        NMMP_CHECK_TIMER("ModuleOrigins");
                        origins = nmmpCheckModuleOriginsWithModules(
                                sharedMaps, modulesReady ? &sharedModules : nullptr);
                    }
                    {
                        NMMP_CHECK_TIMER("InjectedMaps");
                        scanInjectedMaps(sharedMaps, &injected);
                    }
                }
            }
        }
        if (mapsReady) {
            evidence.valid |= NMMP_CHECK_MAPS;
            if (injected) evidence.signals |= NMMP_CHECK_MAPS;
        }
        recordCheck(&evidence, NMMP_CHECK_MODULE_ORIGINS, origins);
        NMMP_CHECK_LOG("maps valid=%d injected=%d", (evidence.valid & NMMP_CHECK_MAPS) != 0, injected);
    }
    if (flags & NMMP_POLICY_CHECK_DEBUG) {
        NmmpCheckStatus artDbg;
        {
            NMMP_CHECK_TIMER("ArtDebuggerActive");
            artDbg = nmmpCheckArtDebuggerActiveWithMaps(mapsReady ? sharedMaps : nullptr);
        }
        recordCheck(&evidence, NMMP_CHECK_ART_DEBUGGER, artDbg);
    }
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
    logEvidence(evidence, flags, !__atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE));
#endif
    const int callerStack = __atomic_load_n(&gCallerStackStatus, __ATOMIC_ACQUIRE);
    NMMP_CHECK_LOG("point=CallerStack status=%d (0=PASS 1=SIGNAL 2=UNKNOWN 3=NOT_APPLICABLE)", callerStack);
    NmmpProtectionDecision result = nmmpProtectionClassify(flags, evidence);
    ArtRuntimeReport artRuntime;
    {
        NMMP_CHECK_TIMER("ArtRuntime");
        artRuntime = nmmpCheckArtRuntimeIntegrityWithMaps(mapsReady ? sharedMaps : nullptr);
    }
    NMMP_CHECK_LOG("art_runtime result=%d checked=%u modified=%u external_targets=%u",
                   static_cast<int>(artRuntime.result), artRuntime.checked,
                   artRuntime.modified, artRuntime.externalTargets);
    if (artRuntime.result == ArtIntegrityResult::MODIFIED) {
        result.state = NMMP_PROTECTION_SUSPICIOUS;
        result.reasons |= NMMP_REASON_ART_RUNTIME_MODIFIED;
    } else if (artRuntime.result == ArtIntegrityResult::UNSUPPORTED) {
        result.reasons |= NMMP_REASON_ART_RUNTIME_UNAVAILABLE;
        if (result.state == NMMP_PROTECTION_CLEAN) result.state = NMMP_PROTECTION_UNKNOWN;
    }
    if (callerStack == NMMP_CHECK_SIGNAL) {
        result.state = NMMP_PROTECTION_SUSPICIOUS;
        result.reasons |= NMMP_REASON_CALLER_STACK;
    }
    const NmmpCheckStatus jniTable = nmmpCheckJniTableIntegrity(
            env, mapsReady ? sharedMaps : nullptr, modulesReady ? &sharedModules : nullptr);
    NMMP_CHECK_LOG("point=JniTable status=%d (0=PASS 1=SIGNAL 2=UNKNOWN 3=NOT_APPLICABLE)", (int)jniTable);
    if (jniTable == NMMP_CHECK_SIGNAL) {
        result.state = NMMP_PROTECTION_SUSPICIOUS;
        result.reasons |= NMMP_REASON_ART_ENTRY;
    } else if (jniTable == NMMP_CHECK_UNKNOWN) {
        result.reasons |= NMMP_REASON_ART_UNAVAILABLE;
        if (result.state == NMMP_PROTECTION_CLEAN) result.state = NMMP_PROTECTION_UNKNOWN;
    }
    applyArtEvidence(&result, mapsReady ? sharedMaps : nullptr, modulesReady ? &sharedModules : nullptr);
    nmmpFreeLoadedModules(&sharedModules);
    if (sharedMaps) {
        munmap(sharedMaps, sizeof(NmmpMapsSnapshot));
        sharedMaps = nullptr;
    }
    // In ENFORCE mode, permanently blacklist on debug, Frida/Xposed injection, or code/ART tampering.
    static const uint32_t kBlacklistReasons =
            NMMP_REASON_DEBUG
            | NMMP_REASON_INJECTION
            | NMMP_REASON_CALLER_STACK
            | NMMP_REASON_INTEGRITY
            | NMMP_REASON_ART_ENTRY
            | NMMP_REASON_ART_RUNTIME_MODIFIED;
    if ((flags & NMMP_POLICY_ENFORCE) && (result.reasons & kBlacklistReasons)) {
        nmmpProtectionMarkerPersist();
    }
    const bool initialized = __atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE) != 0;
    const bool escalated = noNewPrivs
            || __atomic_load_n(&gNoNewPrivsActive, __ATOMIC_ACQUIRE) != 0
            || auxvTriggered;
    bool periodicFull = false;
    if (initialized && escalated) {
        const bool newlyNoNewPrivs = (noNewPrivs || __atomic_load_n(&gNoNewPrivsActive, __ATOMIC_ACQUIRE) != 0)
                && __atomic_exchange_n(&gNoNewPrivsEscalated, 1u, __ATOMIC_ACQ_REL) == 0u;
        const bool newlyAuxv = auxvTriggered
                && __atomic_exchange_n(&gAuxvEscalated, 1u, __ATOMIC_ACQ_REL) == 0u;
        if (newlyNoNewPrivs || newlyAuxv) {
            periodicFull = true;
        } else {
            periodicFull = (__atomic_add_fetch(&gEscalatedNativeTick, 1u, __ATOMIC_RELAXED) % 4u) == 0u;
        }
    }
    const bool fullNative = !initialized
            || periodicFull
            || (result.reasons & (NMMP_REASON_ART_ENTRY | NMMP_REASON_ART_RUNTIME_MODIFIED)) != 0;
    NmmpNativeIntegrityResult native;
    {
        NMMP_CHECK_TIMER("NativeImagesTotal");
        native = verifyImages(fullNative, skipStartupPrivate, skipStartupOuter);
    }
    NMMP_CHECK_LOG("native=%d", static_cast<int>(native));
    __atomic_store_n(&gNativeIntegrity, native, __ATOMIC_RELEASE);
    if (native == NMMP_NATIVE_MISMATCH) {
        nmmpProtectionMarkIntegrityFailure();
        NMMP_CHECK_LOG("round=%llu END state=INTEGRITY_FAILURE allowed=0", (unsigned long long)gDiagnosticRound);
        return;
    }
    if (native == NMMP_NATIVE_UNAVAILABLE) {
        result.state = NMMP_PROTECTION_UNKNOWN;
        result.reasons |= NMMP_REASON_NATIVE_UNAVAILABLE;
    }
    publish(result);
    NMMP_CHECK_LOG("round=%llu END state=%d reasons=0x%x (state 0=CLEAN 1=SUSPICIOUS 2=UNKNOWN 3=INTEGRITY_FAILURE)",
                   (unsigned long long)gDiagnosticRound, (int)nmmpProtectionLastState(), nmmpProtectionLastReasons());
    NMMP_CHECK_LOG("sample valid=0x%x signals=0x%x notApplicable=0x%x state=%d reasons=0x%x",
                   evidence.valid, evidence.signals, evidence.notApplicable,
                   static_cast<int>(nmmpProtectionLastState()), nmmpProtectionLastReasons());
}

static bool decision() {
    if (__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE)) {
        markIntegrityFailureState();
        return false;
    }
    if (!integrityLatchReady()) return false;
    if (__atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE)) return false;
    const uint32_t flags = nmmpProtectionPolicyFlags();
    const int nativeIntegrity = __atomic_load_n(&gNativeIntegrity, __ATOMIC_ACQUIRE);
    if (nativeIntegrity != NMMP_NATIVE_MATCH) {
        if (!(nativeIntegrity == NMMP_NATIVE_UNAVAILABLE && !(flags & NMMP_POLICY_ENFORCE))) {
            return false;
        }
    }
    if ((flags & NMMP_POLICY_ENFORCE)
            && __atomic_load_n(&gCallerStackStatus, __ATOMIC_ACQUIRE) == NMMP_CHECK_SIGNAL) return false;
    NmmpProtectionState state;
    uint32_t reasons;
    if (!loadDecision(&state, &reasons)) return false;
    return integrityLatchReady() && nmmpProtectionAllowState(flags, state);
}

static void runCheckOnce(JNIEnv *env) {
    NMMP_CHECK_TIMER("AsyncWorkerTotal");
    const uint64_t current = monotonicNanos();
    if (current && nmmpProtectionLastState() != NMMP_PROTECTION_INTEGRITY_FAILURE) {
        if (!__atomic_load_n(&gStartedNanos, __ATOMIC_ACQUIRE))
            __atomic_store_n(&gStartedNanos, current, __ATOMIC_RELEASE);
        NMMP_CHECK_LOG("periodic interval_ms=%llu stack=%d",
                       static_cast<unsigned long long>(intervalNanos(current) / 1000000),
                       __atomic_load_n(&gCallerStackStatus, __ATOMIC_ACQUIRE));
        // Native integrity is checked in every background round. The caller
        // never waits for scans, JNI checks or diagnostic file writes.
        sample(env, nullptr, false, false, true, current);
        const uint64_t finished = monotonicNanos();
        if (finished) __atomic_store_n(&gLastCheckNanos, finished, __ATOMIC_RELEASE);
        const uint32_t prevClockUnavail = __atomic_exchange_n(&gClockUnavailable, finished == 0, __ATOMIC_ACQ_REL);
        if (prevClockUnavail != static_cast<uint32_t>(finished == 0)) refreshEncodedPoison();
        NMMP_CHECK_LOG("periodic allowed=%d clock_valid=%d", decision(), finished != 0);
    } else if (!current) {
        if (__atomic_exchange_n(&gClockUnavailable, 1, __ATOMIC_ACQ_REL) == 0) refreshEncodedPoison();
    }
    if (env && env->ExceptionCheck()) env->ExceptionClear();
}

static void *runCheck(void *) {
    JNIEnv *env = nullptr;
    bool attached = false;
    if (gJavaVm) {
#if defined(__ANDROID__)
        attached = gJavaVm->AttachCurrentThreadAsDaemon(&env, nullptr) == JNI_OK;
#else
        attached = gJavaVm->AttachCurrentThreadAsDaemon(reinterpret_cast<void **>(&env), nullptr) == JNI_OK;
#endif
        if (!attached) {
            NMMP_CHECK_LOG("worker attach failed; retaining previous decision");
            pthread_mutex_lock(&gWorkerMutex);
            gWorkerRunning = false;
            gWorkerPending = false;
            pthread_detach(pthread_self());
            pthread_mutex_unlock(&gWorkerMutex);
            __atomic_store_n(&gRetryNanos, monotonicNanos(), __ATOMIC_RELEASE);
            __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
            return nullptr;
        }
    }
    for (;;) {
        pthread_mutex_lock(&gWorkerMutex);
        while (!gWorkerPending && !gWorkerStop) {
            pthread_cond_wait(&gWorkerCond, &gWorkerMutex);
        }
        const bool pending = gWorkerPending;
        const bool stop = gWorkerStop;
        gWorkerPending = false;
        pthread_mutex_unlock(&gWorkerMutex);
        if (pending) {
            runCheckOnce(env);
            __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
        }
        if (stop) break;
    }
    if (attached) {
        if (env && env->ExceptionCheck()) env->ExceptionClear();
        gJavaVm->DetachCurrentThread();
    }
    return nullptr;
}

static bool requestCheck(JNIEnv *env, bool sensitive, uint64_t nowHint) {
    const uint64_t now = nowHint ? nowHint : monotonicNanos();
    if (__builtin_expect(!now, 0)) {
        if (__atomic_exchange_n(&gClockUnavailable, 1, __ATOMIC_ACQ_REL) == 0) refreshEncodedPoison();
        return true;
    }
    bool touched = false;
    // Stack evidence must come from the business thread, not the worker, and
    // uses its own cadence so non-sensitive traffic cannot starve it.
    if (sensitive) {
        const uint64_t lastStack = __atomic_load_n(&gLastStackCheckNanos, __ATOMIC_ACQUIRE);
        uint32_t stackExpected = 0;
        if ((!lastStack || now < lastStack || now - lastStack >= intervalNanos(now))
                && __atomic_compare_exchange_n(&gStackChecking, &stackExpected, 1, false,
                                               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            const uint64_t rechecked = __atomic_load_n(&gLastStackCheckNanos, __ATOMIC_ACQUIRE);
            if (!rechecked || now < rechecked || now - rechecked >= intervalNanos(now)) {
                touched = true;
                NMMP_CHECK_TIMER("CallerStack");
                const NmmpCheckStatus stack = nmmpCheckFrameworkStack(env);
                if (env && env->ExceptionCheck()) {
                    env->ExceptionClear();
                }
                if (stack == NMMP_CHECK_PASS || stack == NMMP_CHECK_SIGNAL) {
                    const int prevStack = __atomic_exchange_n(&gCallerStackStatus, stack, __ATOMIC_ACQ_REL);
                    if (prevStack != stack) refreshEncodedPoison();
                }
                __atomic_store_n(&gLastStackCheckNanos, now, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&gStackChecking, 0, __ATOMIC_RELEASE);
        }
    }
    const uint64_t previous = __atomic_load_n(&gLastCheckNanos, __ATOMIC_ACQUIRE);
    const uint64_t retry = __atomic_load_n(&gRetryNanos, __ATOMIC_ACQUIRE);
    const uint64_t interval = intervalNanos(now);
    if (retry && now >= retry && now - retry < interval) return touched;
    if (__builtin_expect(!__atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE)
            && now >= previous && now - previous < interval, 1)) return touched;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gSampling, &expected, 1, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return touched;
    touched = true;
    const uint64_t completed = __atomic_load_n(&gLastCheckNanos, __ATOMIC_ACQUIRE);
    const uint64_t current = monotonicNanos();
    if (!current || (!__atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE)
            && current >= completed && current - completed < intervalNanos(current))) {
        if (!current && __atomic_exchange_n(&gClockUnavailable, 1, __ATOMIC_ACQ_REL) == 0) {
            refreshEncodedPoison();
        }
        __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
        return true;
    }
    if (env && env->ExceptionCheck()) {
        __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
        return true;
    }
    __atomic_store_n(&gRetryNanos, 0, __ATOMIC_RELEASE);
    pthread_mutex_lock(&gWorkerMutex);
    if (gWorkerStopping) {
        pthread_mutex_unlock(&gWorkerMutex);
        __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
        return true;
    }
    gWorkerPending = true;
    if (!gWorkerRunning) {
        gWorkerStop = false;
        pthread_attr_t attributes;
        int error = pthread_attr_init(&attributes);
        if (!error) {
            (void)pthread_attr_setstacksize(&attributes, 256u * 1024u);
            error = pthread_create(&gWorkerThread, &attributes, runCheck, nullptr);
            pthread_attr_destroy(&attributes);
        }
        if (!error) {
            gWorkerRunning = true;
        } else {
            gWorkerPending = false;
            pthread_mutex_unlock(&gWorkerMutex);
            __atomic_store_n(&gRetryNanos, current, __ATOMIC_RELEASE);
            __atomic_store_n(&gSampling, 0, __ATOMIC_RELEASE);
            // No synchronous fallback on a business thread.
            return true;
        }
    } else {
        pthread_cond_signal(&gWorkerCond);
    }
    pthread_mutex_unlock(&gWorkerMutex);
    return true;
}

static bool allowCallImpl(JNIEnv *env, bool sensitive, uint64_t nowNanos) {
    if (__builtin_expect(env && env->ExceptionCheck(), 0)) return false;
    if (__builtin_expect(!__atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE), 0)) return false;
    if (__builtin_expect(__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE) != 0, 0)) {
        markIntegrityFailureState();
        return false;
    }
    NmmpProtectionState state;
    uint32_t reasons;
    if (__builtin_expect(!loadDecision(&state, &reasons), 0)) return false;
    if (__builtin_expect(state == NMMP_PROTECTION_INTEGRITY_FAILURE, 0)) return false;
    if (__builtin_expect(requestCheck(env, sensitive, nowNanos), 0)) {
        return (!env || !env->ExceptionCheck()) && decision();
    }
    if (__builtin_expect(__atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE) != 0, 0)) return false;
    const uint32_t flags = nmmpProtectionPolicyFlags();
    const int nativeIntegrity = __atomic_load_n(&gNativeIntegrity, __ATOMIC_ACQUIRE);
    if (__builtin_expect(nativeIntegrity != NMMP_NATIVE_MATCH, 0)) {
        if (!(nativeIntegrity == NMMP_NATIVE_UNAVAILABLE && !(flags & NMMP_POLICY_ENFORCE))) {
            return false;
        }
    }
    if (__builtin_expect((flags & NMMP_POLICY_ENFORCE)
            && __atomic_load_n(&gCallerStackStatus, __ATOMIC_ACQUIRE) == NMMP_CHECK_SIGNAL, 0)) return false;
    return integrityLatchReady() && nmmpProtectionAllowState(flags, state);
}

}  // namespace

extern "C" bool nmmpProtectionPolicyInitialize(JNIEnv *env, jobject context) {
#if defined(__ANDROID__) && defined(__aarch64__)
    {
        uint64_t freq = 0;
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq >= UINT64_C(1000) && freq <= UINT64_C(10000000000)) {
            const uint64_t mult = static_cast<uint64_t>(
                    (static_cast<unsigned __int128>(UINT64_C(1000000000)) << 32u) / freq);
            if (mult != 0) {
                __atomic_store_n(&nmmpProtectionEntryGuard.nsPerTickQ32, mult, __ATOMIC_RELEASE);
            }
        }
    }
#endif
    NMMP_CHECK_TIMER("StartupInitialize");
    if (env && env->ExceptionCheck()) return false;
    if (nmmpProtectionRecheckMillis() == 0) return false;
    if ((nmmpProtectionPolicyFlags() & NMMP_POLICY_ENFORCE) && nmmpProtectionMarkerPresent()) return false;
    if (__atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE)) {
        return (!env || !env->ExceptionCheck()) && decision();
    }
    if (env && env->GetJavaVM(&gJavaVm) != JNI_OK) return false;
    // Capture before trusted image verification; publish only after it passes.
    const uintptr_t entries[NMMP_ENTRY_GUARD_COUNT] = {
        reinterpret_cast<uintptr_t>(nmmpProtectionAllowCall),
        reinterpret_cast<uintptr_t>(nmmpProtectionAllowCallAt),
        reinterpret_cast<uintptr_t>(nmmpProtectionVerifySensitiveCall),
        reinterpret_cast<uintptr_t>(nmmpProtectionVerifySensitiveCallAt),
        reinterpret_cast<uintptr_t>(requestCheck), reinterpret_cast<uintptr_t>(runCheck),
        reinterpret_cast<uintptr_t>(sample), reinterpret_cast<uintptr_t>(decision),
        reinterpret_cast<uintptr_t>(nmmpProtectionMarkIntegrityFailure),
        reinterpret_cast<uintptr_t>(nmmpVerifyPrivateImage),
        reinterpret_cast<uintptr_t>(nmmpVerifyOuterImage),
        reinterpret_cast<uintptr_t>(vmExecuteToken),
        reinterpret_cast<uintptr_t>(vmInterpretReader),
        reinterpret_cast<uintptr_t>(vmCodecGetSeed),
        reinterpret_cast<uintptr_t>(nmmpProtectionPoisonMask),
        reinterpret_cast<uintptr_t>(nmmpNativeRunWithHosts)
    };
    uintptr_t protectedEntries[NMMP_ENTRY_GUARD_COUNT];
    for (size_t i = 0; i < NMMP_ENTRY_GUARD_COUNT; ++i) {
        uintptr_t address = entries[i];
#if defined(__arm__)
        address &= ~uintptr_t(1);
#endif
#if defined(NMMP_PRIVATE_LINKER)
        bool readable = false;
        if (!nmmp_private_segments || nmmp_private_segment_count > NMMP_PRIVATE_MAX_SEGMENTS) return false;
        for (size_t s = 0; s < nmmp_private_segment_count; ++s) {
            const NmmpImageSegment &segment = nmmp_private_segments[s];
            if ((segment.flags & (NMMP_IMAGE_READ | NMMP_IMAGE_EXEC)) == (NMMP_IMAGE_READ | NMMP_IMAGE_EXEC)
                    && address >= segment.start && segment.file_size >= NMMP_ENTRY_GUARD_BYTES
                    && address - segment.start <= segment.file_size - NMMP_ENTRY_GUARD_BYTES) readable = true;
        }
        if (!readable) return false;
#endif
        protectedEntries[i] = address;
    }
    void *baselineMapping = mmap(nullptr, sizeof(NmmpProtectionEntryBaseline),
                                 PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (baselineMapping == MAP_FAILED) return false;
    NmmpProtectionEntryBaseline *baseline =
            static_cast<NmmpProtectionEntryBaseline *>(baselineMapping);
    for (size_t i = 0; i < NMMP_ENTRY_GUARD_COUNT; ++i) {
        baseline->addresses[i] = protectedEntries[i];
        memcpy(baseline->expected[i], reinterpret_cast<const void *>(protectedEntries[i]),
               NMMP_ENTRY_GUARD_BYTES);
    }
    if (mprotect(baseline, sizeof(*baseline), PROT_READ) != 0) {
        munmap(baseline, sizeof(*baseline));
        return false;
    }
#if defined(NMMP_PRIVATE_LINKER)
    if (nmmpVerifyPrivateImage() != NMMP_NATIVE_MATCH) {
        munmap(baseline, sizeof(*baseline));
        return false;
    }
#if NMMP_VM_SIGNATURE_BINDING
    const bool skipStartupOuter = nmmpConsumeOuterStartupVerified();
    sample(env, context, true, skipStartupOuter);
#else
    sample(env, context, true, false);
#endif
#else
    sample(env, context, false, false);
#endif
    const uint64_t completed = monotonicNanos();
    __atomic_store_n(&gStartedNanos, completed, __ATOMIC_RELEASE);
    __atomic_store_n(&gLastCheckNanos, completed, __ATOMIC_RELEASE);
    __atomic_store_n(&gClockUnavailable, completed == 0, __ATOMIC_RELEASE);
    __atomic_store_n(&nmmpProtectionEntryGuard.completed, completed, __ATOMIC_RELEASE);
    __atomic_store_n(&nmmpProtectionEntryGuard.baseline, baseline, __ATOMIC_RELEASE);
    refreshEncodedPoison(completed);
    const bool allowed = (!env || !env->ExceptionCheck()) && decision();
    if (allowed && env) {
        // Freeze the private shuffled JNI vtable before publishing readiness.
        (void)getJNIWrapper(env);
    }
    __atomic_store_n(&gInitialized, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&nmmpProtectionEntryGuard.ready, 1, __ATOMIC_RELEASE);
    if (allowed && (nmmpProtectionPolicyFlags() & NMMP_POLICY_ENFORCE)) {
        nmmpStartProcMemWatcher(nmmpProtectionMarkIntegrityFailure, &gAuxvAccessDetected);
    }
    NMMP_CHECK_LOG("startup interval_ms=5000 allowed=%d", allowed);
    return allowed;
}

extern "C" bool nmmpProtectionAllowCall(JNIEnv *env) {
    return allowCallImpl(env, false, 0);
}

extern "C" bool nmmpProtectionAllowCallAt(JNIEnv *env, uint64_t nowNanos) {
    return allowCallImpl(env, false, nowNanos);
}

extern "C" bool nmmpProtectionVerifySensitiveCall(JNIEnv *env) {
    return allowCallImpl(env, true, 0);
}

extern "C" bool nmmpProtectionVerifySensitiveCallAt(JNIEnv *env, uint64_t nowNanos) {
    return allowCallImpl(env, true, nowNanos);
}

extern "C" void nmmpProtectionMarkIntegrityFailure(void) {
    markIntegrityFailureState();
    NMMP_CHECK_LOG("integrity_failure allowed=0");
}

extern "C" void nmmpProtectionPolicyShutdown(void) {
    nmmpStopProcMemWatcher();
    pthread_mutex_lock(&gWorkerMutex);
    if (gWorkerStopping) {
        pthread_mutex_unlock(&gWorkerMutex);
        return;
    }
    if (!gWorkerRunning) {
        pthread_mutex_unlock(&gWorkerMutex);
        return;
    }
    gWorkerStop = true;
    gWorkerStopping = true;
    pthread_cond_signal(&gWorkerCond);
    pthread_t thread = gWorkerThread;
    pthread_mutex_unlock(&gWorkerMutex);
    pthread_join(thread, nullptr);
    pthread_mutex_lock(&gWorkerMutex);
    gWorkerRunning = false;
    gWorkerPending = false;
    gWorkerStop = false;
    gWorkerStopping = false;
    pthread_mutex_unlock(&gWorkerMutex);
}

extern "C" NmmpProtectionState nmmpProtectionLastState(void) {
    if (__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE)) {
        markIntegrityFailureState();
        return NMMP_PROTECTION_INTEGRITY_FAILURE;
    }
    NmmpProtectionState state;
    uint32_t reasons;
    if (!loadDecision(&state, &reasons)) return NMMP_PROTECTION_INTEGRITY_FAILURE;
    if (state != NMMP_PROTECTION_INTEGRITY_FAILURE
            && __atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE)) return NMMP_PROTECTION_UNKNOWN;
    return state;
}

extern "C" uint32_t nmmpProtectionLastReasons(void) {
    if (__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE)) {
        markIntegrityFailureState();
        return NMMP_REASON_INTEGRITY;
    }
    NmmpProtectionState state;
    uint32_t reasons;
    if (!loadDecision(&state, &reasons)) return NMMP_REASON_INTEGRITY;
    const uint32_t clockReason = state != NMMP_PROTECTION_INTEGRITY_FAILURE
            && __atomic_load_n(&gClockUnavailable, __ATOMIC_ACQUIRE) ? NMMP_REASON_CLOCK_UNAVAILABLE : 0;
    return reasons | clockReason;
}

extern "C" uint64_t nmmpProtectionPoisonMask(void) {
    if (!__atomic_load_n(&gInitialized, __ATOMIC_ACQUIRE)) return 0;
    if (__atomic_load_n(&nmmpProtectionEntryGuard.failed, __ATOMIC_ACQUIRE) || !integrityLatchReady()) {
        return UINT64_C(0x9e3779b97f4a7c15);
    }
    const uint64_t pad = __atomic_load_n(&gPoisonPad, __ATOMIC_ACQUIRE);
    const uint64_t encoded = __atomic_load_n(&gEncodedPoison, __ATOMIC_ACQUIRE);
    if (!pad) return UINT64_C(0x517cc1b727220a95);
    return encoded ^ pad;
}
