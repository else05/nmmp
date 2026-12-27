#include "ProtectionPolicyInternal.h"
#include <stdlib.h>

static void check(int condition) { if (!condition) abort(); }
static bool allowed(uint32_t flags, NmmpProtectionDecision decision) {
    return nmmpProtectionAllowState(flags, decision.state);
}

int main(void) {
    NmmpProtectionState decodedState;
    uint32_t decodedReasons;
    const uint64_t encodedClean = nmmpProtectionEncodeDecision(NMMP_PROTECTION_CLEAN, 0);
    check(encodedClean != 0);
    check(nmmpProtectionDecodeDecision(encodedClean, &decodedState, &decodedReasons));
    check(decodedState == NMMP_PROTECTION_CLEAN && decodedReasons == 0);
    check(!nmmpProtectionDecodeDecision(0, &decodedState, &decodedReasons));
    check(!nmmpProtectionDecodeDecision(encodedClean ^ (UINT64_C(1) << 32U),
                                        &decodedState, &decodedReasons));
    check(!nmmpProtectionDecodeDecision(
            nmmpProtectionEncodeDecision(NMMP_PROTECTION_CLEAN, NMMP_REASON_DEBUG),
            &decodedState, &decodedReasons));

    const uint32_t observe = NMMP_POLICY_CHECK_DEBUG | NMMP_POLICY_CHECK_MAPS;
    const uint32_t enforce = observe | NMMP_POLICY_ENFORCE;
    NmmpProtectionEvidence evidence = {0, 0, 0};
    NmmpProtectionDecision decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_UNKNOWN && allowed(enforce, decision));

    evidence.valid = NMMP_CHECK_TRACER;
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_UNKNOWN && allowed(enforce, decision));
    evidence.valid = NMMP_CHECK_DEBUG_ALL | NMMP_CHECK_MAPS | NMMP_CHECK_MODULE_ORIGINS;
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_CLEAN && allowed(enforce, decision));

    evidence.signals = NMMP_CHECK_TRACER;
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_SUSPICIOUS
          && decision.reasons == NMMP_REASON_DEBUG && !allowed(enforce, decision));

    evidence.signals |= NMMP_CHECK_MAPS;
    decision = nmmpProtectionClassify(observe, evidence);
    check(decision.state == NMMP_PROTECTION_SUSPICIOUS && allowed(observe, decision));
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_SUSPICIOUS && !allowed(enforce, decision));

    evidence.valid = NMMP_CHECK_MAPS;
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.reasons == NMMP_REASON_INJECTION && !allowed(enforce, decision));

    evidence.signals = NMMP_CHECK_TRACER; /* Invalid sources cannot assert a signal. */
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_UNKNOWN && decision.reasons == 0);
    evidence.notApplicable = NMMP_CHECK_DEBUG_ALL | NMMP_CHECK_MODULE_ORIGINS;
    decision = nmmpProtectionClassify(enforce, evidence);
    check(decision.state == NMMP_PROTECTION_CLEAN);

    check(!nmmpProtectionAllowState(observe, NMMP_PROTECTION_INTEGRITY_FAILURE));
    evidence = (NmmpProtectionEvidence){NMMP_CHECK_ENVIRONMENT_ALL, NMMP_CHECK_THREADS | NMMP_CHECK_PORT_PRIMARY, 0};
    decision = nmmpProtectionClassify(NMMP_POLICY_ENFORCE | NMMP_POLICY_CHECK_ENVIRONMENT, evidence);
    check(decision.state == NMMP_PROTECTION_SUSPICIOUS && !allowed(NMMP_POLICY_ENFORCE, decision)
          && decision.reasons == NMMP_REASON_INJECTION);
    evidence = (NmmpProtectionEvidence){NMMP_CHECK_ENVIRONMENT_ALL, NMMP_CHECK_APP_ENV, 0};
    decision = nmmpProtectionClassify(NMMP_POLICY_ENFORCE | NMMP_POLICY_CHECK_ENVIRONMENT, evidence);
    check(decision.state == NMMP_PROTECTION_SUSPICIOUS && !allowed(NMMP_POLICY_ENFORCE, decision)
          && decision.reasons == NMMP_REASON_ENVIRONMENT);
    check(!nmmpProtectionAllowState(NMMP_POLICY_ENFORCE, decision.state));
    check(!nmmpProtectionAllowState(NMMP_POLICY_ENFORCE, NMMP_PROTECTION_SUSPICIOUS));

    /* Relative syscall timing ratio evaluator: openat(status)+close vs raw getpid(). */
    const uint32_t fullIters[3] = {NMMP_TIMING_BATCH_ITERS, NMMP_TIMING_BATCH_ITERS, NMMP_TIMING_BATCH_ITERS};
    const uint64_t cleanStatus[3] = {400000, 480000, 420000}; /* ~6-7us/iter */
    const uint64_t cleanBase[3] = {30000, 32000, 30000};      /* ~0.5us/iter -> ratio ~14x */
    check(nmmpEvaluateSyscallTimingRatio(cleanStatus, cleanBase, fullIters, false) == 0u);
    const uint64_t jitterStatus[3] = {50000000, 480000, 420000};
    check(nmmpEvaluateSyscallTimingRatio(jitterStatus, cleanBase, fullIters, false) == 0u);
    /* Seccomp SIGSYS openat trap (~50us/iter, ratio ~100x >= 64x, perIter >= 32us). */
    const uint64_t hookedStatus[3] = {3200000, 3500000, 3100000};
    check(nmmpEvaluateSyscallTimingRatio(hookedStatus, cleanBase, fullIters, false) == 1u);
    /* Mid-level interception (~25us/iter, ratio ~50x): PASS normally, SIGNAL when tightened. */
    const uint64_t midStatus[3] = {1600000, 1650000, 1600000};
    check(nmmpEvaluateSyscallTimingRatio(midStatus, cleanBase, fullIters, false) == 0u);
    check(nmmpEvaluateSyscallTimingRatio(midStatus, cleanBase, fullIters, true) == 1u);
    /* Heavy interception hitting 40ms batch cap early (fewer iters completed) still flags SIGNAL. */
    const uint32_t earlyIters[3] = {1, 8, 16};
    const uint64_t heavyStatus[3] = {50000000, 42000000, 41000000};
    check(nmmpEvaluateSyscallTimingRatio(heavyStatus, cleanBase, earlyIters, false) == 1u);
    /* Zero clock or zero iter count -> NOT_APPLICABLE (3). */
    const uint64_t zeroClock[3] = {0, 0, 0};
    const uint32_t zeroIters[3] = {0, 64, 64};
    check(nmmpEvaluateSyscallTimingRatio(zeroClock, cleanBase, fullIters, false) == 3u);
    check(nmmpEvaluateSyscallTimingRatio(hookedStatus, zeroClock, fullIters, false) == 3u);
    check(nmmpEvaluateSyscallTimingRatio(hookedStatus, cleanBase, zeroIters, false) == 3u);
    return 0;
}
