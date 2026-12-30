#ifndef NMMP_PROTECTION_ENTRY_GUARD_H
#define NMMP_PROTECTION_ENTRY_GUARD_H
#include <stdint.h>
#include <time.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <asm/unistd.h>
#endif
#include "CheckLog.h"

static inline uint64_t nmmpMonotonicNanosHw(void) {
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
    struct timespec ts = {0, 0};
    return clock_gettime(CLOCK_MONOTONIC, &ts) == 0
            ? (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec
            : 0;
#endif
}

#define NMMP_ENTRY_GUARD_COUNT 16
#define NMMP_ENTRY_GUARD_BYTES 32
typedef struct {
    uintptr_t addresses[NMMP_ENTRY_GUARD_COUNT];
    uint8_t expected[NMMP_ENTRY_GUARD_COUNT][NMMP_ENTRY_GUARD_BYTES];
} NmmpProtectionEntryBaseline;
typedef struct {
    const NmmpProtectionEntryBaseline *baseline;
    uint64_t completed;
    uint64_t nsPerTickQ32;
    uint32_t ready, busy, failed;
} NmmpProtectionEntryGuard;
#ifdef __cplusplus
extern "C" {
#endif
extern NmmpProtectionEntryGuard nmmpProtectionEntryGuard;
#if defined(__ANDROID__) && defined(__aarch64__)
uint64_t nmmpMonotonicNanosHwSlow(void);
uint64_t nmmpMonotonicNanosEntrySlow(void);
#endif
#ifdef __cplusplus
}
#endif

static inline uint64_t nmmpMonotonicNanosFast(const NmmpProtectionEntryGuard *guard) {
#if defined(__ANDROID__) && defined(__aarch64__)
    const uint64_t mult = __atomic_load_n(&guard->nsPerTickQ32, __ATOMIC_RELAXED);
    if (__builtin_expect(mult != 0, 1)) {
        uint64_t cnt = 0;
        __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
        const uint64_t ns = (uint64_t)(((unsigned __int128)cnt * mult) >> 32u);
        return ns ? ns : UINT64_C(1);
    }
    return nmmpMonotonicNanosHwSlow();
#else
    (void)guard;
    return nmmpMonotonicNanosHw();
#endif
}

#if defined(__clang__)
#define NMMP_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define NMMP_NO_UNROLL
#endif

#if defined(__ANDROID__) && defined(__aarch64__)
#define NMMP_ENTRY_GUARD_CLOCK_SLOW(guard_) nmmpMonotonicNanosEntrySlow()
#else
#define NMMP_ENTRY_GUARD_CLOCK_SLOW(guard_) nmmpMonotonicNanosFast(guard_)
#endif

// Expanded in each VMP wrapper, not a callable checking function.
// Concurrent losers proceed; confirmed failure is terminal.
// Captures the monotonic timestamp into outNow so the wrapper can reuse it.
#define NMMP_CHECK_PROTECTION_ENTRIES_NOW(allowed, outNow) do { \
    NmmpProtectionEntryGuard *nmmpGuard = &nmmpProtectionEntryGuard; \
    const NmmpProtectionEntryBaseline *nmmpBaseline = \
            __atomic_load_n(&nmmpGuard->baseline, __ATOMIC_ACQUIRE); \
    (outNow) = 0; \
    (allowed) = __atomic_load_n(&nmmpGuard->ready, __ATOMIC_ACQUIRE) \
            && nmmpBaseline \
            && !__atomic_load_n(&nmmpGuard->failed, __ATOMIC_ACQUIRE); \
    if (__builtin_expect((allowed) != 0, 1)) { \
        uint64_t nmmpNow = nmmpMonotonicNanosFast(nmmpGuard); \
        if (__builtin_expect(nmmpNow != 0, 1)) { \
            uint64_t nmmpLast = __atomic_load_n(&nmmpGuard->completed, __ATOMIC_ACQUIRE); \
            uint32_t nmmpIdle = 0; \
            if (__builtin_expect(!nmmpLast || nmmpNow < nmmpLast || nmmpNow - nmmpLast >= UINT64_C(5000000000), 0) \
                    && __atomic_compare_exchange_n(&nmmpGuard->busy, &nmmpIdle, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { \
                nmmpLast = __atomic_load_n(&nmmpGuard->completed, __ATOMIC_ACQUIRE); \
                if (!nmmpLast || nmmpNow < nmmpLast || nmmpNow - nmmpLast >= UINT64_C(5000000000)) { \
                    unsigned nmmpChanged = 0; \
                    NMMP_NO_UNROLL \
                    for (unsigned nmmpI = 0; nmmpI < NMMP_ENTRY_GUARD_COUNT; ++nmmpI) { \
                        const volatile uint8_t *nmmpCode = (const volatile uint8_t *)nmmpBaseline->addresses[nmmpI]; \
                        unsigned nmmpDifference = 0; \
                        NMMP_NO_UNROLL \
                        for (unsigned nmmpB = 0; nmmpB < NMMP_ENTRY_GUARD_BYTES; ++nmmpB) \
                            nmmpDifference |= nmmpCode[nmmpB] ^ nmmpBaseline->expected[nmmpI][nmmpB]; \
                        nmmpChanged |= nmmpDifference; \
                        NMMP_CHECK_LOG("entry_guard point=%u status=%s", nmmpI, nmmpDifference ? "MODIFIED" : "PASS"); \
                    } \
                    if (nmmpChanged) __atomic_store_n(&nmmpGuard->failed, 1, __ATOMIC_RELEASE); \
                    const uint64_t nmmpAfter = NMMP_ENTRY_GUARD_CLOCK_SLOW(nmmpGuard); \
                    if (nmmpAfter != 0) nmmpNow = nmmpAfter; \
                    __atomic_store_n(&nmmpGuard->completed, nmmpNow, __ATOMIC_RELEASE); \
                } \
                __atomic_store_n(&nmmpGuard->busy, 0, __ATOMIC_RELEASE); \
            } \
            (outNow) = nmmpNow; \
        } else (allowed) = 0; \
        if (__builtin_expect(__atomic_load_n(&nmmpGuard->failed, __ATOMIC_ACQUIRE) != 0, 0)) (allowed) = 0; \
    } \
} while (0)

#define NMMP_CHECK_PROTECTION_ENTRIES(allowed) do { \
    uint64_t nmmpUnusedNow_ = 0; \
    NMMP_CHECK_PROTECTION_ENTRIES_NOW((allowed), nmmpUnusedNow_); \
    (void)nmmpUnusedNow_; \
} while (0)
#endif
