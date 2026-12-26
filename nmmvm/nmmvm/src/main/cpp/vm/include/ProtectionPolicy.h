#ifndef NMMP_PROTECTION_POLICY_H
#define NMMP_PROTECTION_POLICY_H

#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
#include "ProtectionPolicyTypes.h"

#ifdef __cplusplus
extern "C" {
#endif
bool nmmpProtectionPolicyInitialize(JNIEnv *env, jobject context);
bool nmmpProtectionAllowCall(JNIEnv *env);
bool nmmpProtectionAllowCallAt(JNIEnv *env, uint64_t nowNanos);
// Returns the latest decision and requests a single background round when due.
// Busy does not reject a call. The winning sensitive requester captures bounded
// caller-stack evidence; heavy checks run on the worker, at the periodic cadence.
bool nmmpProtectionVerifySensitiveCall(JNIEnv *env);
bool nmmpProtectionVerifySensitiveCallAt(JNIEnv *env, uint64_t nowNanos);
void nmmpProtectionMarkIntegrityFailure(void);
void nmmpProtectionPolicyShutdown(void);
NmmpProtectionState nmmpProtectionLastState(void);
uint32_t nmmpProtectionLastReasons(void);
// Returns 0 when execution is permitted, or a non-zero scramble mask if an
// attacker bypassed caller-side entry guards after tamper/debug detection.
uint64_t nmmpProtectionPoisonMask(void);
#ifdef __cplusplus
}
#endif

#endif
