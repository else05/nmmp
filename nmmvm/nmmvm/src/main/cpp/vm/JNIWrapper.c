//
// Shuffled private JNI vtable populated directly from the runtime JNINativeInterface.
// Eliminates static 1:1 C forwarding stubs in .text and seals the table PROT_READ.
//
#include "JNIWrapper.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__ANDROID__)
typedef struct JNINativeInterface NmmpJniNativeTable;
#else
typedef struct JNINativeInterface_ NmmpJniNativeTable;
#endif

typedef struct {
    uint16_t dstMasked;
    uint16_t srcMasked;
} NmmpJniSlotMap;

#define NMMP_JNI_SLOT_ENTRY(name, idx) \
    { \
        (uint16_t)((offsetof(JNIWrapper, name) / sizeof(void *)) \
            ^ (uint16_t)(NMMP_JNI_SLOT_MASK ^ ((uint16_t)((idx) + 1u) * UINT16_C(0x9e37)))), \
        (uint16_t)((offsetof(NmmpJniNativeTable, name) / sizeof(void *)) \
            ^ (uint16_t)(NMMP_JNI_SLOT_MASK ^ ((uint16_t)((idx) + 1u) * UINT16_C(0x6b2d)))) \
    },

static const NmmpJniSlotMap kJniSlotMap[] = {
    NMMP_JNI_WRAPPER_SLOTS(NMMP_JNI_SLOT_ENTRY)
};

#undef NMMP_JNI_SLOT_ENTRY

_Static_assert(sizeof(JNIWrapper) % sizeof(void *) == 0, "JNIWrapper alignment");
_Static_assert(sizeof(kJniSlotMap) / sizeof(kJniSlotMap[0]) == sizeof(JNIWrapper) / sizeof(void *),
               "JNIWrapper slot map mismatch");

static pthread_mutex_t gWrapperLock = PTHREAD_MUTEX_INITIALIZER;
static const JNIWrapper *gShuffledWrapper = NULL;
static const void *gShuffledSource = NULL;

static void fillShuffledWrapper(JNIWrapper *dst, const void *const *src) {
    void **out = (void **)dst;
    const size_t count = sizeof(kJniSlotMap) / sizeof(kJniSlotMap[0]);
    const size_t srcLimit = sizeof(NmmpJniNativeTable) / sizeof(void *);
    for (size_t i = 0; i < count; ++i) {
        const uint16_t dMask = (uint16_t)(NMMP_JNI_SLOT_MASK ^ ((uint16_t)(i + 1u) * UINT16_C(0x9e37)));
        const uint16_t sMask = (uint16_t)(NMMP_JNI_SLOT_MASK ^ ((uint16_t)(i + 1u) * UINT16_C(0x6b2d)));
        const size_t dstSlot = (size_t)(kJniSlotMap[i].dstMasked ^ dMask);
        const size_t srcSlot = (size_t)(kJniSlotMap[i].srcMasked ^ sMask);
        if (dstSlot < count && srcSlot < srcLimit) {
            out[dstSlot] = (void *)src[srcSlot];
        }
    }
}

static size_t pageBytes(void) {
    long size = sysconf(_SC_PAGESIZE);
    if (size <= 0 || (size_t)size < sizeof(JNIWrapper)) {
        return ((sizeof(JNIWrapper) + 4095u) & ~(size_t)4095u);
    }
    return ((sizeof(JNIWrapper) + (size_t)size - 1u) / (size_t)size) * (size_t)size;
}

const JNIWrapper *getJNIWrapper(JNIEnv *env) {
    if (!env || !*env) return NULL;
    const void *source = (const void *)(*env);
    const JNIWrapper *cached = __atomic_load_n(&gShuffledWrapper, __ATOMIC_ACQUIRE);
#if defined(__ANDROID__)
    if (cached != NULL) {
        return cached;
    }
#else
    if (cached != NULL && __atomic_load_n(&gShuffledSource, __ATOMIC_ACQUIRE) == source) {
        return cached;
    }
    if (cached != NULL) {
        static _Thread_local JNIWrapper tlsWrapper;
        fillShuffledWrapper(&tlsWrapper, (const void *const *)source);
        return &tlsWrapper;
    }
#endif
    pthread_mutex_lock(&gWrapperLock);
    cached = __atomic_load_n(&gShuffledWrapper, __ATOMIC_ACQUIRE);
    if (cached == NULL) {
        const size_t bytes = pageBytes();
        void *page = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page != MAP_FAILED) {
            JNIWrapper *table = (JNIWrapper *)page;
            fillShuffledWrapper(table, (const void *const *)source);
            if (mprotect(page, bytes, PROT_READ) == 0) {
                __atomic_store_n(&gShuffledSource, source, __ATOMIC_RELEASE);
                __atomic_store_n(&gShuffledWrapper, table, __ATOMIC_RELEASE);
                cached = table;
            } else {
                memset(page, 0, bytes);
                munmap(page, bytes);
            }
        }
#if defined(__ANDROID__)
        if (cached == NULL) {
            static JNIWrapper gFallbackWrapper;
            fillShuffledWrapper(&gFallbackWrapper, (const void *const *)source);
            __atomic_store_n(&gShuffledSource, source, __ATOMIC_RELEASE);
            __atomic_store_n(&gShuffledWrapper, &gFallbackWrapper, __ATOMIC_RELEASE);
            cached = &gFallbackWrapper;
        }
#endif
    }
    pthread_mutex_unlock(&gWrapperLock);
#if defined(__ANDROID__)
    return cached;
#else
    if (cached != NULL) {
        if (__atomic_load_n(&gShuffledSource, __ATOMIC_ACQUIRE) != source) {
            static _Thread_local JNIWrapper tlsWrapper;
            fillShuffledWrapper(&tlsWrapper, (const void *const *)source);
            return &tlsWrapper;
        }
        return cached;
    }
    static _Thread_local JNIWrapper fallbackWrapper;
    fillShuffledWrapper(&fallbackWrapper, (const void *const *)source);
    return &fallbackWrapper;
#endif
}
