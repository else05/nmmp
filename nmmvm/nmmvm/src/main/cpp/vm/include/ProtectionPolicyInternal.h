#ifndef NMMP_PROTECTION_POLICY_INTERNAL_H
#define NMMP_PROTECTION_POLICY_INTERNAL_H

#include "ProtectionPolicyTypes.h"
#include <stdbool.h>

#define NMMP_CHECK_TRACER UINT32_C(1)
#define NMMP_CHECK_JAVA_DEBUG UINT32_C(2)
#define NMMP_CHECK_APP_DEBUG UINT32_C(4)
#define NMMP_CHECK_MAPS UINT32_C(8)
#define NMMP_CHECK_THREADS UINT32_C(16)
#define NMMP_CHECK_PORT_PRIMARY UINT32_C(32)
#define NMMP_CHECK_PORT_SECONDARY UINT32_C(64)
#define NMMP_CHECK_FRAMEWORK_CLASSES UINT32_C(128)
#define NMMP_CHECK_PACKAGE_CREATOR UINT32_C(256)
#define NMMP_CHECK_MODULE_ORIGINS UINT32_C(512)
#define NMMP_CHECK_IDA_PORT UINT32_C(1024)
#define NMMP_CHECK_ART_DEBUGGER UINT32_C(2048)
#define NMMP_CHECK_APP_ENV UINT32_C(4096)
#define NMMP_CHECK_TIMING_RATIO UINT32_C(8192)
#define NMMP_CHECK_INJECTION_ENV (NMMP_CHECK_THREADS | NMMP_CHECK_PORT_PRIMARY | NMMP_CHECK_PORT_SECONDARY | NMMP_CHECK_FRAMEWORK_CLASSES)
#define NMMP_CHECK_GENERAL_ENV (NMMP_CHECK_PACKAGE_CREATOR | NMMP_CHECK_APP_ENV)
#define NMMP_CHECK_ENVIRONMENT_ALL (NMMP_CHECK_INJECTION_ENV | NMMP_CHECK_GENERAL_ENV)
#define NMMP_CHECK_DEBUG_ALL (NMMP_CHECK_TRACER | NMMP_CHECK_JAVA_DEBUG | NMMP_CHECK_APP_DEBUG | NMMP_CHECK_IDA_PORT | NMMP_CHECK_ART_DEBUGGER | NMMP_CHECK_TIMING_RATIO)

typedef struct {
    uint32_t valid;
    uint32_t signals;
    uint32_t notApplicable;
} NmmpProtectionEvidence;

typedef struct {
    NmmpProtectionState state;
    uint32_t reasons;
} NmmpProtectionDecision;

// The public state values remain stable. Only the in-memory decision word is
// encoded so no valid decision is all-zero and either 32-bit half validates
// the other before it is trusted.
#define NMMP_DECISION_VALUE_COOKIE UINT32_C(0x6d4d4d50)
#define NMMP_DECISION_CHECK_COOKIE UINT32_C(0xa3c59ac3)
#define NMMP_DECISION_PAYLOAD(state, reasons) \
    ((((uint32_t)(reasons)) << 2U) | (uint32_t)(state))
#define NMMP_ENCODED_DECISION(state, reasons) \
    (((uint64_t)((~NMMP_DECISION_PAYLOAD((state), (reasons))) \
                 ^ NMMP_DECISION_CHECK_COOKIE) << 32U) \
     | (uint64_t)(NMMP_DECISION_PAYLOAD((state), (reasons)) \
                  ^ NMMP_DECISION_VALUE_COOKIE))

static inline uint64_t nmmpProtectionEncodeDecision(NmmpProtectionState state,
                                                     uint32_t reasons) {
    return NMMP_ENCODED_DECISION(state, reasons);
}

static inline bool nmmpProtectionDecodeDecision(uint64_t encoded,
                                                 NmmpProtectionState *state,
                                                 uint32_t *reasons) {
    const uint32_t payload = (uint32_t)encoded ^ NMMP_DECISION_VALUE_COOKIE;
    const uint32_t inverse = (uint32_t)(encoded >> 32U) ^ NMMP_DECISION_CHECK_COOKIE;
    const uint32_t decodedState = payload & 3U;
    const uint32_t decodedReasons = payload >> 2U;
    if (inverse != ~payload
            || (decodedReasons & ~NMMP_REASON_ALL)
            || (decodedState == NMMP_PROTECTION_CLEAN && decodedReasons)
            || (decodedState == NMMP_PROTECTION_SUSPICIOUS && !decodedReasons)
            || (decodedState == NMMP_PROTECTION_INTEGRITY_FAILURE
                && !(decodedReasons & NMMP_REASON_INTEGRITY))) return false;
    *state = (NmmpProtectionState)decodedState;
    *reasons = decodedReasons;
    return true;
}

static inline NmmpProtectionDecision nmmpProtectionClassify(
        uint32_t policyFlags,
        NmmpProtectionEvidence evidence) {
    NmmpProtectionDecision result = {NMMP_PROTECTION_UNKNOWN, 0};
    const uint32_t required = ((policyFlags & NMMP_POLICY_CHECK_DEBUG) ? NMMP_CHECK_DEBUG_ALL : 0)
                              | ((policyFlags & NMMP_POLICY_CHECK_MAPS) ? (NMMP_CHECK_MAPS | NMMP_CHECK_MODULE_ORIGINS) : 0)
                              | ((policyFlags & NMMP_POLICY_CHECK_ENVIRONMENT) ? NMMP_CHECK_ENVIRONMENT_ALL : 0);
    const uint32_t applicable = required & ~evidence.notApplicable;
    const uint32_t signals = evidence.signals & evidence.valid & applicable;
    if (signals & NMMP_CHECK_DEBUG_ALL) result.reasons |= NMMP_REASON_DEBUG;
    if (signals & (NMMP_CHECK_MAPS | NMMP_CHECK_INJECTION_ENV)) result.reasons |= NMMP_REASON_INJECTION;
    if (signals & (NMMP_CHECK_GENERAL_ENV | NMMP_CHECK_MODULE_ORIGINS)) result.reasons |= NMMP_REASON_ENVIRONMENT;
    result.state = result.reasons ? NMMP_PROTECTION_SUSPICIOUS
                                  : (applicable && (evidence.valid & applicable) == applicable
                                             ? NMMP_PROTECTION_CLEAN : NMMP_PROTECTION_UNKNOWN);
    return result;
}

static inline bool nmmpProtectionAllowState(uint32_t policyFlags,
                                            NmmpProtectionState state) {
    if (state == NMMP_PROTECTION_INTEGRITY_FAILURE) return false;
    return !(policyFlags & NMMP_POLICY_ENFORCE)
           || state != NMMP_PROTECTION_SUSPICIOUS;
}

// Evaluates 3 interleaved timing batches comparing openat("/proc/self/status")+close
// against raw getpid() (non-openat syscall baseline that seccomp-BPF openat filters do not trap).
// statusIters[i] is the completed status open/close count (1..NMMP_TIMING_BATCH_ITERS);
// baseNanos[i] measures NMMP_TIMING_BATCH_ITERS raw getpid() calls.
// Returns 0=PASS, 1=SIGNAL, 3=NOT_APPLICABLE (matching NmmpCheckStatus).
#define NMMP_TIMING_BATCH_ITERS 64u
static inline unsigned nmmpEvaluateSyscallTimingRatio(
        const uint64_t statusNanos[3],
        const uint64_t baseNanos[3],
        const uint32_t statusIters[3],
        bool tightened) {
    if (!statusNanos || !baseNanos || !statusIters) return 3u;
    const uint64_t perIterFloor = tightened ? UINT64_C(24000) : UINT64_C(32000);
    const uint64_t ratioThreshold = tightened ? UINT64_C(40) : UINT64_C(64);
    uint64_t minRatio = UINT64_MAX;
    uint64_t minPerIter = UINT64_MAX;
    for (unsigned i = 0; i < 3u; ++i) {
        if (statusNanos[i] == 0 || baseNanos[i] == 0 || statusIters[i] == 0) return 3u;
        if (baseNanos[i] > UINT64_MAX / statusIters[i]
                || statusNanos[i] > UINT64_MAX / NMMP_TIMING_BATCH_ITERS) return 3u;
        const uint64_t ratio = (statusNanos[i] * NMMP_TIMING_BATCH_ITERS)
                / (baseNanos[i] * (uint64_t)statusIters[i]);
        const uint64_t perIter = statusNanos[i] / statusIters[i];
        if (ratio < minRatio) minRatio = ratio;
        if (perIter < minPerIter) minPerIter = perIter;
    }
    return (minRatio >= ratioThreshold && minPerIter >= perIterFloor) ? 1u : 0u;
}

#endif
