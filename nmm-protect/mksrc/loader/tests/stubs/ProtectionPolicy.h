#ifndef NMMP_TEST_PROTECTION_POLICY_H
#define NMMP_TEST_PROTECTION_POLICY_H
#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
bool nmmpProtectionPolicyInitialize(JNIEnv *env, jobject context);
bool nmmpProtectionAllowCall(JNIEnv *env);
bool nmmpProtectionAllowCallAt(JNIEnv *env, uint64_t nowNanos);
bool nmmpProtectionVerifySensitiveCall(JNIEnv *env);
bool nmmpProtectionVerifySensitiveCallAt(JNIEnv *env, uint64_t nowNanos);
void nmmpProtectionPolicyShutdown(void);
#endif
