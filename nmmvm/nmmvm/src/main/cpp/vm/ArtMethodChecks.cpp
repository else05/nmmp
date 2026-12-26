#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ArtMethodChecks.h"
#include "ModuleOrigins.h"
#include "ProcessMemory.h"
#include <sys/uio.h>
#include <sys/mman.h>
#include <unistd.h>
#include <pthread.h>
#include <cstring>
#include <cstdlib>
#include <cerrno>
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS
#include "CheckLog.h"
#define NMMP_ART_LOG(...) nmmpCheckLog("RuntimeArt", __VA_ARGS__)
#else
#define NMMP_ART_LOG(...) ((void)0)
#endif

namespace {
#define NMMP_ART_MAX_ENTRIES 64u
struct Frame {
    JNIEnv *env;
    bool ready;
    explicit Frame(JNIEnv *value) : env(value), ready(value && !value->ExceptionCheck()
            && value->PushLocalFrame(12) == 0) {}
    ~Frame() { if (ready) env->PopLocalFrame(nullptr); }
};
struct MethodState { uint32_t flags; uintptr_t native, quick; };
struct Entry { uintptr_t method, expected; uint32_t flags; jobject holder; };
static jfieldID artField;
static pthread_mutex_t registryLock = PTHREAD_MUTEX_INITIALIZER;
// All registered method records share a single read-only page-aligned mapping
// to avoid allocating one VMA per protected sensitive method.
static Entry *entryTable;
static size_t entryTableSize;
static size_t entryCount;
static uint32_t requested, incomplete, observedMismatch;

bool readState(uintptr_t address, MethodState &state) {
    // AOSP O/O-MR1, ARM64: flags=4, data_=32, quick entry=40, size=48.
    // Read through the kernel; stale/unmapped metadata must not crash the VM.
    uint8_t bytes[48];
    if (!address || (address & 7) || address > UINTPTR_MAX - sizeof(bytes)) return false;
    iovec local = {bytes, sizeof(bytes)};
    iovec remote = {reinterpret_cast<void *>(address), sizeof(bytes)};
    ssize_t result; unsigned interruptions = 0;
    do { result = nmmpReadSelfMemory(&local, &remote); }
    while (result < 0 && errno == EINTR && ++interruptions <= 64);
    if (result != sizeof(bytes)) return false;
    std::memcpy(&state.flags, bytes + 4, sizeof(state.flags));
    std::memcpy(&state.native, bytes + 32, sizeof(state.native));
    std::memcpy(&state.quick, bytes + 40, sizeof(state.quick));
    return true;
}
bool stableState(uintptr_t address, MethodState &state) {
    MethodState second;
    return readState(address, state) && readState(address, second)
            && state.flags == second.flags && state.native == second.native && state.quick == second.quick;
}
jobject reflected(JNIEnv *env, jclass clazz, const JNINativeMethod *method, bool isStatic) {
    if (!clazz || !method || !method->name || !method->signature || !method->fnPtr) return nullptr;
    jmethodID id = isStatic ? env->GetStaticMethodID(clazz, method->name, method->signature)
                           : env->GetMethodID(clazz, method->name, method->signature);
    return id && !env->ExceptionCheck() ? env->ToReflectedMethod(clazz, id, isStatic) : nullptr;
}
NmmpNativeIntegrityResult unavailable() {
    __atomic_store_n(&incomplete, 1, __ATOMIC_RELEASE);
    NMMP_ART_LOG("registration result=unavailable");
    return NMMP_NATIVE_UNAVAILABLE;
}
NmmpNativeIntegrityResult mismatch() {
    __atomic_store_n(&observedMismatch, 1, __ATOMIC_RELEASE);
    NMMP_ART_LOG("registration result=mismatch");
    return NMMP_NATIVE_MISMATCH;
}
}

void nmmpArtCalibrate(JNIEnv *env, jclass clazz, const JNINativeMethod *helper) {
    if (__atomic_load_n(&artField, __ATOMIC_ACQUIRE)) return;
    Frame frame(env);
    if (!frame.ready || sizeof(uintptr_t) != 8) return;
    jclass build = env->FindClass("android/os/Build$VERSION");
    if (!build || env->ExceptionCheck()) return;
    jfieldID sdkField = env->GetStaticFieldID(build, "SDK_INT", "I");
    if (!sdkField || env->ExceptionCheck()) return;
    const jint sdk = env->GetStaticIntField(build, sdkField);
    if (env->ExceptionCheck() || (sdk != 26 && sdk != 27)) return;
    jclass executable = env->FindClass("java/lang/reflect/Executable");
    jclass missingField = env->ExceptionCheck() ? nullptr : env->FindClass("java/lang/NoSuchFieldError");
    if (!executable || !missingField || env->ExceptionCheck()) return;
    jfieldID field = env->GetFieldID(executable, "artMethod", "J");
    if (env->ExceptionCheck()) {
        jthrowable exception = env->ExceptionOccurred();
        env->ExceptionClear();
        if (exception && !env->IsInstanceOf(exception, missingField)) env->Throw(exception);
        return;
    }
    if (!field) return;
    jobject method = reflected(env, clazz, helper, true);
    if (!method || env->ExceptionCheck()) return;
    const uintptr_t address = static_cast<uintptr_t>(env->GetLongField(method, field));
    MethodState state;
    if (env->ExceptionCheck() || !stableState(address, state) || (state.flags & 0x108u) != 0x108u
            || state.native != reinterpret_cast<uintptr_t>(helper->fnPtr) || !state.quick) return;
    jfieldID expected = nullptr;
    if (__atomic_compare_exchange_n(&artField, &expected, field, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        NMMP_ART_LOG("calibration result=match sdk=%d", sdk);
}

NmmpNativeIntegrityResult nmmpArtRegister(JNIEnv *env, jclass clazz,
        const JNINativeMethod *method, bool isStatic) {
    __atomic_store_n(&requested, 1, __ATOMIC_RELEASE);
    const jfieldID field = __atomic_load_n(&artField, __ATOMIC_ACQUIRE);
    Frame frame(env);
    if (!frame.ready || !field) return unavailable();
    jobject object = reflected(env, clazz, method, isStatic);
    if (!object || env->ExceptionCheck()) return unavailable();
    const uintptr_t address = static_cast<uintptr_t>(env->GetLongField(object, field));
    MethodState state;
    if (env->ExceptionCheck() || !stableState(address, state)) return unavailable();
    const uintptr_t target = reinterpret_cast<uintptr_t>(method->fnPtr);
    const uint32_t flags = isStatic ? 0x108u : 0x100u;
    if ((state.flags & 0x108u) != flags || state.native != target) return mismatch();
    jobject holder = env->NewGlobalRef(object);
    if (!holder || env->ExceptionCheck()) return unavailable();
    // Pin the reflected Method (and its declaring class) so ART cannot unload
    // metadata while a snapshot is read. No JNI calls while holding the lock.
    bool stored = false;
    pthread_mutex_lock(&registryLock);
    for (size_t i = 0; i < entryCount; ++i) {
        const Entry &entry = entryTable[i];
        if (entry.method == address) {
            const bool same = entry.expected == target && entry.flags == flags;
            pthread_mutex_unlock(&registryLock);
            env->DeleteGlobalRef(holder);
            return same ? NMMP_NATIVE_MATCH : mismatch();
        }
    }
    if (entryCount < NMMP_ART_MAX_ENTRIES) {
        if (!entryTable) {
            long page = sysconf(_SC_PAGESIZE);
            const size_t pageSize = (page > 0 && (page & (page - 1)) == 0)
                    ? static_cast<size_t>(page) : 4096u;
            const size_t rawSize = NMMP_ART_MAX_ENTRIES * sizeof(Entry);
            const size_t allocSize = (rawSize + pageSize - 1) & ~(pageSize - 1);
            void *memory = mmap(nullptr, allocSize, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (memory != MAP_FAILED) {
                const Entry entry = {address, target, flags, holder};
                static_cast<Entry *>(memory)[0] = entry;
                if (mprotect(memory, allocSize, PROT_READ) == 0) {
                    entryTable = static_cast<Entry *>(memory);
                    entryTableSize = allocSize;
                    entryCount = 1;
                    stored = true;
                    NMMP_ART_LOG("registration result=match count=%zu", entryCount);
                } else {
                    munmap(memory, allocSize);
                }
            }
        } else {
            if (mprotect(entryTable, entryTableSize, PROT_READ | PROT_WRITE) == 0) {
                const Entry entry = {address, target, flags, holder};
                entryTable[entryCount] = entry;
                if (mprotect(entryTable, entryTableSize, PROT_READ) == 0) {
                    ++entryCount;
                    stored = true;
                    NMMP_ART_LOG("registration result=match count=%zu", entryCount);
                } else {
                    std::memset(&entryTable[entryCount], 0, sizeof(Entry));
                }
            }
        }
    }
    pthread_mutex_unlock(&registryLock);
    if (!stored) { env->DeleteGlobalRef(holder); return unavailable(); }
    return NMMP_NATIVE_MATCH;
}

NmmpNativeIntegrityResult nmmpVerifyArtMethodsWithSnapshots(NmmpCheckStatus *entryOwners,
        const NmmpMapsSnapshot *callerMaps, const NmmpLoadedModules *callerModules) {
    if (!entryOwners) return NMMP_NATIVE_UNAVAILABLE;
    *entryOwners = NMMP_CHECK_NOT_APPLICABLE;
    if (!__atomic_load_n(&requested, __ATOMIC_ACQUIRE)) return NMMP_NATIVE_NOT_APPLICABLE;
    *entryOwners = NMMP_CHECK_UNKNOWN;
    if (__atomic_load_n(&observedMismatch, __ATOMIC_ACQUIRE)) return NMMP_NATIVE_MISMATCH;
    if (!__atomic_load_n(&artField, __ATOMIC_ACQUIRE)) return NMMP_NATIVE_UNAVAILABLE;
    Entry snapshot[NMMP_ART_MAX_ENTRIES];
    size_t count;
    pthread_mutex_lock(&registryLock);
    count = entryCount;
    if (count && entryTable) {
        std::memcpy(snapshot, entryTable, count * sizeof(Entry));
    } else {
        count = 0;
    }
    pthread_mutex_unlock(&registryLock);
    if (!count) return NMMP_NATIVE_UNAVAILABLE;
    uintptr_t quick[NMMP_ART_MAX_ENTRIES] = {};
    bool quickValid[NMMP_ART_MAX_ENTRIES] = {};
    NmmpNativeIntegrityResult result = __atomic_load_n(&incomplete, __ATOMIC_ACQUIRE)
            ? NMMP_NATIVE_UNAVAILABLE : NMMP_NATIVE_MATCH;
    for (size_t i = 0; i < count; ++i) {
        MethodState state;
        if (!stableState(snapshot[i].method, state)) {
            NMMP_ART_LOG("method_index=%zu status=UNAVAILABLE", i);
            result = NMMP_NATIVE_UNAVAILABLE;
            continue;
        }
        NMMP_ART_LOG("method_index=%zu flags_status=%s jni_status=%s", i,
                     (state.flags & 0x108u) == snapshot[i].flags ? "PASS" : "MISMATCH",
                     state.native == snapshot[i].expected ? "PASS" : "MISMATCH");
        if ((state.flags & 0x108u) != snapshot[i].flags || state.native != snapshot[i].expected)
            return NMMP_NATIVE_MISMATCH;
        quick[i] = state.quick;
        quickValid[i] = true;
    }
    NmmpMapsSnapshot *ownedMaps = nullptr;
    NmmpLoadedModules ownedModules = {};
    const NmmpMapsSnapshot *maps = (callerMaps && callerMaps->status == NMMP_MAPS_COMPLETE)
            ? callerMaps : nullptr;
    const NmmpLoadedModules *modules = (callerModules && callerModules->complete)
            ? callerModules : nullptr;
    if (!maps) {
        ownedMaps = static_cast<NmmpMapsSnapshot *>(std::malloc(sizeof(NmmpMapsSnapshot)));
        if (ownedMaps) {
            nmmpReadProcessMaps(ownedMaps);
            if (ownedMaps->status == NMMP_MAPS_COMPLETE) maps = ownedMaps;
        }
    }
    if (!modules && maps) {
        nmmpReadLoadedModules(&ownedModules, 0);
        if (ownedModules.complete) modules = &ownedModules;
    }
    if (maps && modules) {
        *entryOwners = NMMP_CHECK_PASS;
        for (size_t i = 0; i < count; ++i) {
            if (!quickValid[i]) {
                if (*entryOwners != NMMP_CHECK_SIGNAL) *entryOwners = NMMP_CHECK_UNKNOWN;
                continue;
            }
            const auto owner = nmmpInspectAddress(maps, modules, nullptr, 0, quick[i]);
            NMMP_ART_LOG("method_index=%zu quick_owner=%d permissions=0x%x", i, (int)owner.owner, owner.permissions);
            if (!(owner.permissions & NMMP_MAP_EXEC) || owner.owner == NMMP_OWNER_UNKNOWN) {
                if (*entryOwners != NMMP_CHECK_SIGNAL) *entryOwners = NMMP_CHECK_UNKNOWN;
            } else if (owner.owner != NMMP_OWNER_ART && owner.owner != NMMP_OWNER_OAT
                    && owner.owner != NMMP_OWNER_JIT) {
                *entryOwners = NMMP_CHECK_SIGNAL;
            }
        }
    }
    std::free(ownedMaps);
    nmmpFreeLoadedModules(&ownedModules);
    NMMP_ART_LOG("verification result=%d owners=%d count=%zu", result, *entryOwners, count);
    return result;
}

NmmpNativeIntegrityResult nmmpVerifyArtMethods(NmmpCheckStatus *entryOwners) {
    return nmmpVerifyArtMethodsWithSnapshots(entryOwners, nullptr, nullptr);
}

NmmpCheckStatus nmmpVerifyJniFunctionPointers(const uintptr_t *ptrs, size_t count,
        const NmmpMapsSnapshot *maps, const NmmpLoadedModules *modules) {
    if (!ptrs || !count) return NMMP_CHECK_NOT_APPLICABLE;
    if (!maps || maps->status != NMMP_MAPS_COMPLETE
            || !modules || !modules->complete || modules->count > NMMP_MAX_LOADED_MODULES
            || (modules->count && !modules->modules)) {
        return NMMP_CHECK_UNKNOWN;
    }
    const NmmpLoadedModule *artModule = nullptr;
    for (size_t i = 0; i < modules->count; ++i) {
        const auto &m = modules->modules[i];
        if (m.count > 16) return NMMP_CHECK_UNKNOWN;
        const bool sys = !std::strncmp(m.name, "/system/", 8)
                || !std::strncmp(m.name, "/vendor/", 8)
                || !std::strncmp(m.name, "/apex/", 6);
        if (!sys) continue;
        const char *base = std::strrchr(m.name, '/');
        base = base ? base + 1 : m.name;
        if (!std::strcmp(base, "libart.so")) {
            if (artModule) return NMMP_CHECK_UNKNOWN;
            artModule = &m;
        }
    }
    if (!artModule) return NMMP_CHECK_UNKNOWN;
    const size_t artNameLen = std::strlen(artModule->name);
    for (size_t i = 0; i < count; ++i) {
        const uintptr_t ptr = ptrs[i];
        if (!ptr) return NMMP_CHECK_SIGNAL;
        bool inArtLoad = false;
        for (size_t s = 0; s < artModule->count; ++s) {
            if (ptr >= artModule->loads[s].start && ptr < artModule->loads[s].end) {
                inArtLoad = true;
                break;
            }
        }
        if (!inArtLoad) return NMMP_CHECK_SIGNAL;
        const NmmpMapEntry *mapping = nmmpFindMapping(maps, ptr);
        if (!mapping || !(mapping->permissions & NMMP_MAP_EXEC)) return NMMP_CHECK_SIGNAL;
        const char *mapName = nmmpMappingName(maps, mapping);
        if (!mapName || std::strlen(mapName) != artNameLen
                || std::memcmp(mapName, artModule->name, artNameLen) != 0) {
            return NMMP_CHECK_SIGNAL;
        }
    }
    return NMMP_CHECK_PASS;
}

NmmpCheckStatus nmmpCheckJniTableIntegrity(JNIEnv *env,
        const NmmpMapsSnapshot *maps, const NmmpLoadedModules *modules) {
#if !defined(__ANDROID__) || !defined(__aarch64__)
    (void)env;
    (void)maps;
    (void)modules;
    return NMMP_CHECK_NOT_APPLICABLE;
#else
    if (!env || !env->functions) return NMMP_CHECK_NOT_APPLICABLE;
    const JNINativeInterface *fn = env->functions;
    const uintptr_t ptrs[] = {
        reinterpret_cast<uintptr_t>(fn->FindClass),
        reinterpret_cast<uintptr_t>(fn->RegisterNatives),
        reinterpret_cast<uintptr_t>(fn->GetMethodID),
        reinterpret_cast<uintptr_t>(fn->GetStaticMethodID),
        reinterpret_cast<uintptr_t>(fn->GetFieldID),
        reinterpret_cast<uintptr_t>(fn->GetStaticFieldID),
        reinterpret_cast<uintptr_t>(fn->AllocObject),
        reinterpret_cast<uintptr_t>(fn->NewObjectA),
        reinterpret_cast<uintptr_t>(fn->NewStringUTF),
        reinterpret_cast<uintptr_t>(fn->GetStringUTFChars),
        reinterpret_cast<uintptr_t>(fn->CallObjectMethodA),
        reinterpret_cast<uintptr_t>(fn->CallIntMethodA),
        reinterpret_cast<uintptr_t>(fn->CallLongMethodA),
        reinterpret_cast<uintptr_t>(fn->CallVoidMethodA),
        reinterpret_cast<uintptr_t>(fn->CallNonvirtualObjectMethodA),
        reinterpret_cast<uintptr_t>(fn->CallNonvirtualVoidMethodA),
        reinterpret_cast<uintptr_t>(fn->CallStaticObjectMethodA),
        reinterpret_cast<uintptr_t>(fn->CallStaticIntMethodA),
        reinterpret_cast<uintptr_t>(fn->CallStaticVoidMethodA),
        reinterpret_cast<uintptr_t>(fn->GetObjectField),
        reinterpret_cast<uintptr_t>(fn->SetObjectField),
        reinterpret_cast<uintptr_t>(fn->Throw),
        reinterpret_cast<uintptr_t>(fn->ExceptionCheck)
    };
    return nmmpVerifyJniFunctionPointers(ptrs, sizeof(ptrs) / sizeof(ptrs[0]), maps, modules);
#endif
}
