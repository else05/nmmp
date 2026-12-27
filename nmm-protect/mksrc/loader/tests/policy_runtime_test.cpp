#include <ctime>
#include <cstring>
#include <cstdlib>
#include <string>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <cstdio>
#include <type_traits>
#include <atomic>
#include <pthread.h>

static bool createFails;
static unsigned workerCreations;
static int createWorker(pthread_t *thread, const pthread_attr_t *attributes,
                        void *(*entry)(void *), void *argument) {
    ++workerCreations;
    if (createFails) return EAGAIN;
    return pthread_create(thread, attributes, entry, argument);
}

static uint64_t testNow = UINT64_C(1000000000);
static bool clockFails;
static unsigned failClockAt;
static std::atomic<unsigned> clockCalls{0};
static int testClock(clockid_t, struct timespec *value) {
    if (++clockCalls == failClockAt || clockFails) return -1;
    value->tv_sec = testNow / UINT64_C(1000000000);
    value->tv_nsec = testNow % UINT64_C(1000000000);
    return 0;
}
#define clock_gettime testClock
#define pthread_create createWorker
#include "ProtectionPolicy.cpp"
#undef clock_gettime
#undef pthread_create

static std::string contents = "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n";
static size_t position;
static unsigned opens;
static bool getpidEnabled = false;
static unsigned getpidCalls = 0;
static uint64_t statusOpenStepNanos = 0;
static uint64_t getpidStepNanos = 0;
static bool pauseRead, reading, resumeRead;
static std::mutex mutex;
static std::condition_variable changed;
long nmmpRawOpenAt(int, const char *path, int, unsigned int) {
    position = 0;
    ++opens;
    if (statusOpenStepNanos && !std::strcmp(path, "/proc/self/status")) {
        testNow += statusOpenStepNanos;
    }
    return !std::strcmp(path, "/proc/self/status") ? 43 : 42;
}
long nmmpRawGetpid(void) {
    if (!getpidEnabled) return -ENOSYS;
    ++getpidCalls;
    testNow += getpidStepNanos;
    return 1234;
}
static std::string statusText = "TracerPid: 0\n";
long nmmpRawRead(int fd, void *buffer, size_t size) {
    if (pauseRead) {
        std::unique_lock<std::mutex> lock(mutex);
        reading = true;
        changed.notify_all();
        changed.wait(lock, [] { return resumeRead; });
    }
    const std::string &source = fd == 43 ? statusText : contents;
    const size_t count = source.size() - position < size ? source.size() - position : size;
    std::memcpy(buffer, source.data() + position, count);
    position += count;
    return static_cast<long>(count);
}
static bool spoofStatusMmap = false;
long nmmpRawMmap(void *, size_t, int, int, int fd, int64_t) {
    return (fd == 43 && spoofStatusMmap) ? 0x10000L : -ENODEV;
}
long nmmpRawMunmap(void *, size_t) { return 0; }
long nmmpRawClose(int) { return 0; }
extern "C" const JNIWrapper *getJNIWrapper(JNIEnv *) { return nullptr; }
static uint32_t policyFlags = NMMP_POLICY_CHECK_MAPS;
static NmmpNativeIntegrityResult nativeResult = NMMP_NATIVE_MATCH;
static unsigned nativeChecks;
static uint32_t nativeShards[NMMP_EXECUTABLE_SHARD_COUNT];
static unsigned nativeShardChecks;
static bool markerPresent;
bool nmmpProtectionMarkerPresent() { return markerPresent; }
bool nmmpProtectionMarkerPersist() { markerPresent = true; return true; }
NmmpNativeIntegrityResult nmmpVerifyPrivateImage() { ++nativeChecks; return nativeResult; }
NmmpNativeIntegrityResult nmmpVerifyPrivateImageShard(uint32_t shard) {
    ++nativeChecks;
    if (nativeShardChecks < NMMP_EXECUTABLE_SHARD_COUNT) nativeShards[nativeShardChecks] = shard;
    ++nativeShardChecks;
    return nativeResult;
}
bool nmmpConsumeOuterStartupVerified() { return false; }
NmmpNativeIntegrityResult nmmpVerifyOuterImage() { return NMMP_NATIVE_NOT_APPLICABLE; }
NmmpNativeIntegrityResult nmmpVerifyOuterImageShard(uint32_t) { return NMMP_NATIVE_NOT_APPLICABLE; }
static NmmpNativeIntegrityResult artResult = NMMP_NATIVE_NOT_APPLICABLE;
static ArtIntegrityResult artRuntimeResult = ArtIntegrityResult::NORMAL;
static NmmpCheckStatus jniTableResult = NMMP_CHECK_NOT_APPLICABLE;
static NmmpCheckStatus artDebuggerResult = NMMP_CHECK_NOT_APPLICABLE;
static NmmpCheckStatus idaPortResult = NMMP_CHECK_NOT_APPLICABLE;
static NmmpCheckStatus appEnvResult = NMMP_CHECK_NOT_APPLICABLE;
ArtRuntimeReport nmmpCheckArtRuntimeIntegrity() { return {artRuntimeResult, 3, 0, 0}; }
ArtRuntimeReport nmmpCheckArtRuntimeIntegrityWithMaps(const NmmpMapsSnapshot *) {
    return nmmpCheckArtRuntimeIntegrity();
}
NmmpCheckStatus nmmpCheckArtDebuggerActiveWithMaps(const NmmpMapsSnapshot *) {
    return artDebuggerResult;
}
NmmpCheckStatus nmmpCheckJniTableIntegrity(JNIEnv *, const NmmpMapsSnapshot *, const NmmpLoadedModules *) {
    return jniTableResult;
}
extern "C" void vmExecuteToken(void) {}
extern "C" void vmInterpretReader(void) {}
extern "C" bool vmCodecGetSeed(uint64_t *) {
    return false;
}
NmmpNativeIntegrityResult nmmpVerifyArtMethods(NmmpCheckStatus *owners) {
    *owners = artResult == NMMP_NATIVE_NOT_APPLICABLE ? NMMP_CHECK_NOT_APPLICABLE : NMMP_CHECK_UNKNOWN;
    return artResult;
}
NmmpNativeIntegrityResult nmmpVerifyArtMethodsWithSnapshots(NmmpCheckStatus *owners,
        const NmmpMapsSnapshot *, const NmmpLoadedModules *) {
    return nmmpVerifyArtMethods(owners);
}
void nmmpReadLoadedModules(NmmpLoadedModules *modules, uintptr_t outerAnchor) {
    if (!modules) return;
    modules->complete = true;
    modules->count = 0;
    modules->capacity = 0;
    modules->outerAnchor = outerAnchor;
    modules->modules = nullptr;
}
void nmmpFreeLoadedModules(NmmpLoadedModules *modules) {
    if (!modules) return;
    modules->complete = false;
    modules->count = 0;
    modules->capacity = 0;
    modules->modules = nullptr;
}
static unsigned environmentChecks;
static unsigned stackChecks;
static NmmpCheckStatus stackResult = NMMP_CHECK_NOT_APPLICABLE;
NmmpCheckStatus nmmpCheckFrameworkClasses(JNIEnv *, jobject) { return NMMP_CHECK_NOT_APPLICABLE; }
NmmpCheckStatus nmmpCheckPackageCreator(JNIEnv *) { return NMMP_CHECK_NOT_APPLICABLE; }
NmmpCheckStatus nmmpCheckAppEnvironment(JNIEnv *, jobject, const char *) { return appEnvResult; }
NmmpCheckStatus nmmpCheckFrameworkStack(JNIEnv *) { ++stackChecks; return stackResult; }
NmmpCheckStatus nmmpCheckModuleOrigins(const NmmpMapsSnapshot *) { return NMMP_CHECK_NOT_APPLICABLE; }
NmmpCheckStatus nmmpCheckModuleOriginsWithModules(const NmmpMapsSnapshot *maps, const NmmpLoadedModules *) {
    return nmmpCheckModuleOrigins(maps);
}
static NmmpCheckStatus threadNamesResult = NMMP_CHECK_SIGNAL;
NmmpCheckStatus nmmpCheckThreadNames() { ++environmentChecks; return threadNamesResult; }
NmmpCheckStatus nmmpProbeLoopbackPort(uint16_t port) {
    ++environmentChecks;
    if (port != 27042 && port != 27043) std::abort();
    return NMMP_CHECK_NOT_APPLICABLE;
}
NmmpCheckStatus nmmpCheckProcNetTcpPort(uint16_t port) {
    if (port != 23946) std::abort();
    return idaPortResult;
}
static volatile uint32_t *capturedAuxvFlag = nullptr;
void nmmpStartProcMemWatcher(void (*)(void), volatile uint32_t *auxvFlag) {
    capturedAuxvFlag = auxvFlag;
}
void nmmpStopProcMemWatcher(void) {}
extern "C" uint32_t nmmpProtectionPolicyFlags(void) { return policyFlags; }
extern "C" uint32_t nmmpProtectionRecheckMillis(void) { return 5000; }
static void check(bool value) { if (!value) std::abort(); }
static void waitSamplingDone() {
    while (__atomic_load_n(&gSampling, __ATOMIC_ACQUIRE)) std::this_thread::yield();
}
static bool allowCallWait(JNIEnv *env) {
    nmmpProtectionAllowCall(env);
    waitSamplingDone();
    return nmmpProtectionAllowCall(env);
}
static bool pendingException, failMethod, failCall;
static unsigned methodCalls, booleanCalls, deletedRefs, appReads;
static jboolean JNICALL exceptionCheck(JNIEnv *) { return pendingException; }
static jclass JNICALL findClass(JNIEnv *, const char *) { return reinterpret_cast<jclass>(1); }
static jmethodID JNICALL staticMethod(JNIEnv *, jclass, const char *, const char *) {
    ++methodCalls;
    if (failMethod) { pendingException = true; return nullptr; }
    return reinterpret_cast<jmethodID>(1);
}
static jboolean JNICALL booleanMethod(JNIEnv *, jclass, jmethodID, va_list) {
    ++booleanCalls;
    if (failCall) pendingException = true;
    return false;
}
static void JNICALL deleteRef(JNIEnv *, jobject) { ++deletedRefs; }
static jclass JNICALL objectClass(JNIEnv *, jobject) { return reinterpret_cast<jclass>(1); }
static jmethodID JNICALL method(JNIEnv *, jclass, const char *, const char *) { return reinterpret_cast<jmethodID>(1); }
static jobject JNICALL objectMethod(JNIEnv *, jobject, jmethodID, va_list) { return reinterpret_cast<jobject>(1); }
static jfieldID JNICALL field(JNIEnv *, jclass, const char *, const char *) { return reinterpret_cast<jfieldID>(1); }
static jint JNICALL intField(JNIEnv *, jobject, jfieldID) { ++appReads; return 2; }
static jint JNICALL javaVm(JNIEnv *, JavaVM **vm) { *vm = nullptr; return JNI_OK; }

int main(int argc, char **argv) {
    check(argc == 2);
    JNIEnv environment = {};
    std::remove_const<std::remove_pointer<decltype(environment.functions)>::type>::type functions = {};
    functions.ExceptionCheck = exceptionCheck;
    functions.FindClass = findClass;
    functions.GetStaticMethodID = staticMethod;
    functions.CallStaticBooleanMethodV = booleanMethod;
    functions.DeleteLocalRef = deleteRef;
    functions.GetObjectClass = objectClass;
    functions.GetMethodID = method;
    functions.CallObjectMethodV = objectMethod;
    functions.GetFieldID = field;
    functions.GetIntField = intField;
    functions.GetJavaVM = javaVm;
    environment.functions = &functions;
    if (!std::strcmp(argv[1], "truncation")) {
        contents.assign(128, 'a');
        char buffer[16];
        size_t size;
        check(!readProc("fixture", buffer, sizeof(buffer), &size));
        contents.assign(15, 'a');
        check(readProc("fixture", buffer, sizeof(buffer), &size) && size == 15);
    } else if (!std::strcmp(argv[1], "integrity-race")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        testNow += UINT64_C(20000000000);
        pauseRead = true;
        check(nmmpProtectionAllowCall(nullptr));
        {
            std::unique_lock<std::mutex> lock(mutex);
            changed.wait(lock, [] { return reading; });
        }
        nmmpProtectionMarkIntegrityFailure();
        {
            std::lock_guard<std::mutex> lock(mutex);
            resumeRead = true;
        }
        changed.notify_all();
        waitSamplingDone();
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
        check(nmmpProtectionLastReasons() == NMMP_REASON_INTEGRITY);
        check(!nmmpProtectionAllowCall(nullptr));
    } else if (!std::strcmp(argv[1], "decision-zero")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        __atomic_store_n(&gDecision, UINT64_C(0), __ATOMIC_RELEASE);
        check(!nmmpProtectionAllowCall(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
        check(__atomic_load_n(&gIntegrityLatch, __ATOMIC_ACQUIRE) == kIntegrityLatchFailed);
    } else if (!std::strcmp(argv[1], "decision-complement")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        const uint64_t decisionWord = __atomic_load_n(&gDecision, __ATOMIC_ACQUIRE);
        __atomic_store_n(&gDecision, decisionWord ^ (UINT64_C(1) << 32U), __ATOMIC_RELEASE);
        check(!nmmpProtectionAllowCall(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
    } else if (!std::strcmp(argv[1], "integrity-latch")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        nmmpProtectionMarkIntegrityFailure();
        __atomic_store_n(&gDecision,
                         nmmpProtectionEncodeDecision(NMMP_PROTECTION_CLEAN, 0),
                         __ATOMIC_RELEASE);
        check(!nmmpProtectionAllowCall(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
    } else if (!std::strcmp(argv[1], "native-required")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        __atomic_store_n(&gNativeIntegrity, NMMP_NATIVE_NOT_APPLICABLE, __ATOMIC_RELEASE);
        check(!nmmpProtectionAllowCall(nullptr));
    } else if (!std::strcmp(argv[1], "native-shards")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nativeChecks == 1 && nativeShardChecks == 0);
        for (uint32_t shard = 0; shard < NMMP_EXECUTABLE_SHARD_COUNT; ++shard) {
            testNow += UINT64_C(5000000000);
            check(allowCallWait(nullptr));
            check(nativeShardChecks == shard + 1 && nativeShards[shard] == shard);
        }
        // Persistent worker is spawned once and reused across all 16 rounds.
        check(workerCreations == 1);
    } else if (!std::strcmp(argv[1], "interval")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        unsigned previous = opens;
        testNow += UINT64_C(4999999999);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous);
        ++testNow;
        check(allowCallWait(nullptr) && opens == previous + 1);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous + 1);
    } else if (!std::strcmp(argv[1], "clock-startup")
            || !std::strcmp(argv[1], "clock-periodic")
            || !std::strcmp(argv[1], "clock-acquired")
            || !std::strcmp(argv[1], "clock-completion")) {
        const bool startup = !std::strcmp(argv[1], "clock-startup");
        clockFails = startup;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr) == !startup);
        const unsigned previous = opens;
        if (!startup) {
            testNow += UINT64_C(20000000000);
            const unsigned offset = !std::strcmp(argv[1], "clock-periodic") ? 1
                    : !std::strcmp(argv[1], "clock-acquired") ? 2 : 4;
            failClockAt = clockCalls + offset;
            if (offset == 4) {
                nmmpProtectionAllowCall(nullptr);
                waitSamplingDone();
                check(!nmmpProtectionAllowCall(nullptr));
            } else {
                check(!nmmpProtectionAllowCall(nullptr));
            }
            check(opens == previous + (offset == 4 ? 1 : 0));
        }
        check(nmmpProtectionLastState() == NMMP_PROTECTION_UNKNOWN);
        check(nmmpProtectionLastReasons() & NMMP_REASON_CLOCK_UNAVAILABLE);
        clockFails = true;
        const unsigned beforeRecovery = opens;
        for (unsigned i = 0; i < 100; ++i) check(!nmmpProtectionAllowCall(nullptr));
        check(opens == beforeRecovery);
        clockFails = false;
        check(allowCallWait(nullptr));
        check(opens == beforeRecovery + 1);
        check(nmmpProtectionLastState() == NMMP_PROTECTION_CLEAN);
        check(!(nmmpProtectionLastReasons() & NMMP_REASON_CLOCK_UNAVAILABLE));
        check(nmmpProtectionAllowCall(nullptr) && opens == beforeRecovery + 1);
        nmmpProtectionMarkIntegrityFailure();
        clockFails = true;
        check(!nmmpProtectionAllowCall(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
        check(nmmpProtectionLastReasons() == NMMP_REASON_INTEGRITY);
    } else if (!std::strcmp(argv[1], "single-sampler")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        const unsigned previous = opens;
        testNow += UINT64_C(20000000000);
        pauseRead = true;
        check(nmmpProtectionAllowCall(nullptr));
        {
            std::unique_lock<std::mutex> lock(mutex);
            changed.wait(lock, [] { return reading; });
        }
        // Even a long sample spanning another interval must remain the sole
        // reader. The completion time, not its start, begins the next interval.
        testNow += UINT64_C(20000000000);
        for (unsigned i = 0; i < 100; ++i) check(nmmpProtectionAllowCall(nullptr));
        check(opens == previous + 1);
        {
            std::lock_guard<std::mutex> lock(mutex);
            resumeRead = true;
        }
        changed.notify_all();
        waitSamplingDone();
        pauseRead = false;
        testNow += UINT64_C(4999999999);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous + 1);
        ++testNow;
        check(allowCallWait(nullptr) && opens == previous + 2);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous + 2);
    } else if (!std::strcmp(argv[1], "stages")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        const uint64_t start = testNow;
        check(intervalNanos(start + UINT64_C(179999999999)) == UINT64_C(5000000000));
        check(intervalNanos(start + UINT64_C(180000000000)) == UINT64_C(10000000000));
        check(intervalNanos(start + UINT64_C(299999999999)) == UINT64_C(10000000000));
        check(intervalNanos(start + UINT64_C(300000000000)) == UINT64_C(30000000000));
        testNow = start + UINT64_C(175000000000);
        check(allowCallWait(nullptr));
        unsigned previous = opens;
        testNow = start + UINT64_C(180000000000);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous);
        testNow = start + UINT64_C(185000000000);
        check(allowCallWait(nullptr) && opens == ++previous);
        testNow = start + UINT64_C(295000000000);
        check(allowCallWait(nullptr) && opens == ++previous);
        testNow = start + UINT64_C(300000000000);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous);
        testNow = start + UINT64_C(324999999999);
        check(nmmpProtectionAllowCall(nullptr) && opens == previous);
        ++testNow;
        check(allowCallWait(nullptr) && opens == previous + 1);
    } else if (!std::strcmp(argv[1], "art-runtime-policy")) {
        policyFlags |= NMMP_POLICY_ENFORCE;
        artRuntimeResult = ArtIntegrityResult::MODIFIED;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_ART_RUNTIME_MODIFIED);
        policyFlags &= ~NMMP_POLICY_ENFORCE;
        check(nmmpProtectionAllowCall(nullptr));
        artRuntimeResult = ArtIntegrityResult::UNSUPPORTED;
        policyFlags |= NMMP_POLICY_ENFORCE;
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_ART_RUNTIME_UNAVAILABLE);
    } else if (!std::strcmp(argv[1], "worker-create-failure")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        const unsigned previous = opens;
        testNow += UINT64_C(5000000000);
        createFails = true;
        check(nmmpProtectionAllowCall(nullptr));
        check(workerCreations == 1 && opens == previous);
        for (unsigned i = 0; i < 100; ++i) check(nmmpProtectionVerifySensitiveCall(nullptr));
        check(workerCreations == 1 && opens == previous);
        createFails = false;
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(workerCreations == 2 && opens == previous + 1);
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(workerCreations == 2 && opens == previous + 2);
    } else if (!std::strcmp(argv[1], "async-single-worker")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        const unsigned previous = opens;
        testNow += UINT64_C(5000000000);
        pauseRead = true;
        // This returns before the worker is permitted to finish its first read.
        check(nmmpProtectionAllowCall(nullptr));
        {
            std::unique_lock<std::mutex> lock(mutex);
            changed.wait(lock, [] { return reading; });
        }
        for (unsigned i = 0; i < 100; ++i) {
            check(nmmpProtectionAllowCall(nullptr));
            check(nmmpProtectionVerifySensitiveCall(nullptr));
        }
        check(opens == previous + 1);
        contents = "1000-2000 r-xp 0 00:00 0 /fixture/frida.so\n";
        nativeResult = NMMP_NATIVE_MISMATCH;
        {
            std::lock_guard<std::mutex> lock(mutex);
            resumeRead = true;
        }
        changed.notify_all();
        waitSamplingDone();
        check(opens == previous + 1 && nativeChecks == 2);
        check(!nmmpProtectionAllowCall(nullptr));
        check(!nmmpProtectionVerifySensitiveCall(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
    } else if (!std::strcmp(argv[1], "maps-tail")) {
        contents.clear();
        for (unsigned i = 1; i < 2000; ++i) {
            char line[160];
            std::snprintf(line, sizeof(line), "%x-%x r-xp 00000000 00:00 0 /system/lib64/%s\n",
                          i * 4096, (i + 1) * 4096, i == 1999 ? "FrIdA-agent.so" : "libfixture.so");
            contents += line;
        }
        check(contents.size() > 65536);
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() == NMMP_REASON_INJECTION);
    } else if (!std::strcmp(argv[1], "maps-false-positive")) {
        // Non-executable mappings and words like "exposed" must not false-positive.
        contents = "1000-2000 r--p 00000000 00:00 0 /data/app/pkg/assets/frida_readme.txt\n"
                   "2000-3000 r-xp 00000000 00:00 0 /data/app/pkg/lib/arm64/libexposed_helper.so\n";
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_CLEAN);
        check(nmmpProtectionLastReasons() == 0);
        // Real executable edxposed library must still be flagged.
        contents = "2000-3000 r-xp 00000000 00:00 0 /data/app/pkg/lib/arm64/libedxposed.so\n";
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(nmmpProtectionLastReasons() == NMMP_REASON_INJECTION);
    } else if (!std::strcmp(argv[1], "maps-invalid")) {
        contents = "not a maps record\n";
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_UNKNOWN);
    } else if (!std::strcmp(argv[1], "jni-pending")) {
        pendingException = true;
        bool debugged = false;
        check(!javaDebugState(&environment, &debugged));
        check(!nmmpProtectionPolicyInitialize(&environment, nullptr));
        check(!nmmpProtectionAllowCall(&environment));
        check(pendingException && methodCalls == 0 && booleanCalls == 0 && opens == 0);
    } else if (!std::strcmp(argv[1], "jni-method-error")) {
        failMethod = true;
        bool debugged = false;
        check(!javaDebugState(&environment, &debugged));
        check(pendingException && methodCalls == 1 && booleanCalls == 0 && deletedRefs == 1);
    } else if (!std::strcmp(argv[1], "jni-call-error")) {
        failCall = true;
        bool debugged = false;
        check(!javaDebugState(&environment, &debugged));
        check(pendingException && methodCalls == 2 && booleanCalls == 1 && deletedRefs == 1);
    } else if (!std::strcmp(argv[1], "app-debug-retained")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG;
        check(nmmpProtectionPolicyInitialize(&environment, reinterpret_cast<jobject>(1)));
        check(nmmpProtectionLastReasons() == NMMP_REASON_DEBUG && appReads == 1);
        testNow += UINT64_C(20000000000);
        check(allowCallWait(&environment));
        check(nmmpProtectionLastReasons() == NMMP_REASON_DEBUG && appReads == 1);
    } else if (!std::strcmp(argv[1], "environment-startup")) {
        policyFlags = NMMP_POLICY_CHECK_ENVIRONMENT | NMMP_POLICY_ENFORCE;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() == NMMP_REASON_INJECTION && environmentChecks == 3);
        check(markerPresent);
        check(nativeChecks == 1);
        testNow += UINT64_C(20000000000);
        check(!allowCallWait(nullptr));
        check(environmentChecks == 6 && nativeChecks == 2);
    } else if (!std::strcmp(argv[1], "app-env-no-brick")) {
        threadNamesResult = NMMP_CHECK_PASS;
        appEnvResult = NMMP_CHECK_SIGNAL;
        policyFlags = NMMP_POLICY_CHECK_ENVIRONMENT | NMMP_POLICY_ENFORCE;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() == NMMP_REASON_ENVIRONMENT);
        check(!markerPresent);
    } else if (!std::strcmp(argv[1], "art-diagnostic")) {
        artResult = NMMP_NATIVE_MISMATCH;
        policyFlags |= NMMP_POLICY_ENFORCE;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_SUSPICIOUS);
        check(nmmpProtectionLastReasons() & NMMP_REASON_ART_ENTRY);
        check(!nmmpProtectionVerifySensitiveCall(nullptr));
        artResult = NMMP_NATIVE_UNAVAILABLE;
        testNow += UINT64_C(20000000000);
        check(allowCallWait(nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_ART_UNAVAILABLE);
    } else if (!std::strcmp(argv[1], "caller-stack")) {
        policyFlags |= NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        stackResult = NMMP_CHECK_SIGNAL;
        testNow += UINT64_C(5000000000);
        pauseRead = true;
        check(!nmmpProtectionVerifySensitiveCall(nullptr));
        {
            std::unique_lock<std::mutex> lock(mutex);
            changed.wait(lock, [] { return reading; });
        }
        check(!nmmpProtectionVerifySensitiveCall(nullptr));
        {
            std::lock_guard<std::mutex> lock(mutex);
            resumeRead = true;
        }
        changed.notify_all();
        waitSamplingDone();
        check(nmmpProtectionLastState() == NMMP_PROTECTION_SUSPICIOUS);
        check(nmmpProtectionLastReasons() & NMMP_REASON_CALLER_STACK);
    } else if (!std::strcmp(argv[1], "stack-not-starved")) {
        policyFlags |= NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        // Non-sensitive call consumes the periodic round first.
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(stackChecks == 0);
        // Immediate sensitive call within the same interval must still check stack.
        stackResult = NMMP_CHECK_SIGNAL;
        check(!nmmpProtectionVerifySensitiveCall(nullptr));
        check(stackChecks == 1);
    } else if (!std::strcmp(argv[1], "observe-marker-allowed")) {
        markerPresent = true;
        // Observe mode must not be blocked by a previously persisted debug marker.
        policyFlags = NMMP_POLICY_CHECK_MAPS;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionAllowCall(nullptr));
    } else if (!std::strcmp(argv[1], "art-debug-preserved")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        artResult = NMMP_NATIVE_UNAVAILABLE;
        check(!nmmpProtectionPolicyInitialize(&environment, reinterpret_cast<jobject>(1)));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_SUSPICIOUS);
        check((nmmpProtectionLastReasons() & (NMMP_REASON_DEBUG | NMMP_REASON_ART_UNAVAILABLE))
                == (NMMP_REASON_DEBUG | NMMP_REASON_ART_UNAVAILABLE));
        check(!nmmpProtectionAllowCall(&environment));
    } else if (!std::strcmp(argv[1], "native-mismatch")) {
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nativeChecks == 1);
        nativeResult = NMMP_NATIVE_MISMATCH;
        contents = "1000-2000 r-xp 0 00:00 0 /fixture/frida.so\n";
        testNow += UINT64_C(20000000000);
        check(!allowCallWait(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE && nativeChecks == 2);
        nativeResult = NMMP_NATIVE_MATCH;
        check(!nmmpProtectionAllowCall(nullptr) && nativeChecks == 2);
    } else if (!std::strcmp(argv[1], "native-unavailable")) {
        nativeResult = NMMP_NATIVE_UNAVAILABLE;
        // In observe mode, transient UNAVAILABLE records UNKNOWN but still allows execution.
        policyFlags = NMMP_POLICY_CHECK_MAPS;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_UNKNOWN);
        check(nmmpProtectionLastReasons() & NMMP_REASON_NATIVE_UNAVAILABLE);
        check(nmmpProtectionAllowCall(nullptr));
        // In enforce mode, UNAVAILABLE fails closed.
        policyFlags = NMMP_POLICY_CHECK_MAPS | NMMP_POLICY_ENFORCE;
        check(!nmmpProtectionAllowCall(nullptr));
    } else if (!std::strcmp(argv[1], "blacklist-injection")) {
        policyFlags = NMMP_POLICY_CHECK_MAPS | NMMP_POLICY_ENFORCE;
        contents = "2000-3000 r-xp 00000000 00:00 0 /data/app/pkg/lib/arm64/libfrida-agent.so\n";
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_INJECTION);
        check(markerPresent);
    } else if (!std::strcmp(argv[1], "blacklist-integrity")) {
        policyFlags = NMMP_POLICY_CHECK_MAPS | NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(!markerPresent);
        nativeResult = NMMP_NATIVE_MISMATCH;
        testNow += UINT64_C(5000000000);
        check(!allowCallWait(nullptr));
        check(nmmpProtectionLastState() == NMMP_PROTECTION_INTEGRITY_FAILURE);
        check(markerPresent);
    } else if (!std::strcmp(argv[1], "blacklist-jni-table")) {
        policyFlags = NMMP_POLICY_CHECK_MAPS | NMMP_POLICY_ENFORCE;
        jniTableResult = NMMP_CHECK_SIGNAL;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_ART_ENTRY);
        check(markerPresent);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "status-mmap-spoof")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        spoofStatusMmap = true;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_DEBUG);
        check(markerPresent);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "ida-port-blacklist")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        idaPortResult = NMMP_CHECK_SIGNAL;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_DEBUG);
        check(markerPresent);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "art-debugger-blacklist")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        artDebuggerResult = NMMP_CHECK_SIGNAL;
        check(!nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionLastReasons() & NMMP_REASON_DEBUG);
        check(markerPresent);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "poison-zero-tamper")) {
        policyFlags = NMMP_POLICY_CHECK_MAPS | NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(nmmpProtectionPoisonMask() == 0);
        // Zeroing gEncodedPoison in RAM must fail-closed into a non-zero scramble mask.
        __atomic_store_n(&gEncodedPoison, UINT64_C(0), __ATOMIC_RELEASE);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "auxv-watch-signal")) {
        threadNamesResult = NMMP_CHECK_PASS;
        policyFlags = NMMP_POLICY_CHECK_ENVIRONMENT | NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(nullptr, nullptr));
        check(capturedAuxvFlag != nullptr);
        check(nmmpProtectionPoisonMask() == 0);
        __atomic_store_n(capturedAuxvFlag, 1u, __ATOMIC_RELEASE);
        testNow += UINT64_C(5000000000);
        // Standalone auxv access must escalate to immediate full native check without
        // false-positive blocking, poisoning, or blacklisting (legacy SDK compatibility).
        check(allowCallWait(nullptr));
        check(nmmpProtectionLastState() != NMMP_PROTECTION_SUSPICIOUS);
        check(nativeShardChecks == 0 && nativeChecks == 2);
        check(!markerPresent);
        check(nmmpProtectionPoisonMask() == 0);
        // Subsequent 3 rounds return to sharded checks, then 4th runs full native again.
        for (unsigned r = 0; r < 3u; ++r) {
            testNow += UINT64_C(5000000000);
            check(allowCallWait(nullptr));
        }
        check(nativeShardChecks == 3 && nativeChecks == 5);
        testNow += UINT64_C(5000000000);
        check(allowCallWait(nullptr));
        check(nativeShardChecks == 3 && nativeChecks == 6);
    } else if (!std::strcmp(argv[1], "nonewprivs-escalates-full-native")) {
        statusText = "TracerPid:\t0\nNoNewPrivs:\t1\n";
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        check(nmmpProtectionPolicyInitialize(&environment, nullptr));
        // Standalone NoNewPrivs: 1 must not false-positive block, signal DEBUG, or blacklist.
        check(nmmpProtectionLastState() != NMMP_PROTECTION_SUSPICIOUS);
        check((nmmpProtectionLastReasons() & NMMP_REASON_DEBUG) == 0);
        check(!markerPresent);
        check(nmmpProtectionPoisonMask() == 0);
        // First periodic round escalates immediately to full native check; next 3 are sharded.
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check(nativeShardChecks == 0 && nativeChecks == 2);
        for (unsigned r = 0; r < 3u; ++r) {
            testNow += UINT64_C(5000000000);
            check(allowCallWait(&environment));
        }
        check(nativeShardChecks == 3 && nativeChecks == 5);
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check(nativeShardChecks == 3 && nativeChecks == 6);
        check(!markerPresent);
    } else if (!std::strcmp(argv[1], "timing-ratio-debounce")) {
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        getpidEnabled = true;
        statusOpenStepNanos = 50000; /* 50us/open vs 0.5us/getpid -> 100x */
        getpidStepNanos = 500;
        check(nmmpProtectionPolicyInitialize(&environment, nullptr));
        check(getpidCalls == 0);
        // First spike must be debounced (no false-positive block or blacklist).
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check(getpidCalls > 0);
        check((nmmpProtectionLastReasons() & NMMP_REASON_DEBUG) == 0);
        check(!markerPresent);
        check(nmmpProtectionPoisonMask() == 0);
        // Next round recovers to clean timing -> clears consecutive hit counter.
        statusOpenStepNanos = 5000; /* 10x clean */
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check((nmmpProtectionLastReasons() & NMMP_REASON_DEBUG) == 0);
        check(!markerPresent);
        // Heavy 50ms/open interception triggers early batch cap (done=1) without escaping:
        // round 1 after 60s cooldown records hit 1, round 2 (5s later) confirms SIGNAL + blacklist.
        statusOpenStepNanos = UINT64_C(50000000);
        const unsigned opensBeforeHeavy = opens;
        testNow += UINT64_C(65000000000);
        check(allowCallWait(&environment));
        check(!markerPresent);
        // Early cap ensures only 1 status open per batch (+ 1 tracerPid read = 4 total).
        check(opens - opensBeforeHeavy <= 6u);
        testNow += UINT64_C(5000000000);
        check(!allowCallWait(&environment));
        check(nmmpProtectionLastReasons() & NMMP_REASON_DEBUG);
        check(markerPresent);
        check(nmmpProtectionPoisonMask() != 0);
    } else if (!std::strcmp(argv[1], "timing-ratio-cooldown")) {
        statusText = "TracerPid:\t0\nNoNewPrivs:\t1\n";
        policyFlags = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_ENFORCE;
        getpidEnabled = true;
        statusOpenStepNanos = 5000;
        getpidStepNanos = 500;
        check(nmmpProtectionPolicyInitialize(&environment, nullptr));
        check(getpidCalls == 0);
        // First background round runs tightened probe once.
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        const unsigned afterFirst = getpidCalls;
        check(afterFirst == 1u + 3u * NMMP_TIMING_BATCH_ITERS);
        // Subsequent 5s rounds within 30s cooldown must NOT re-run timing probe.
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check(getpidCalls == afterFirst);
        testNow += UINT64_C(5000000000);
        check(allowCallWait(&environment));
        check(getpidCalls == afterFirst);
        // Once >= 30s elapsed, tightened probe runs again.
        testNow += UINT64_C(25000000000);
        check(allowCallWait(&environment));
        check(getpidCalls == afterFirst * 2u);
        check(!markerPresent);
    } else {
        return 2;
    }
    nmmpProtectionPolicyShutdown();
    return 0;
}
