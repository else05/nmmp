#ifndef NMMP_JAVA_ENVIRONMENT_CHECKS_H
#define NMMP_JAVA_ENVIRONMENT_CHECKS_H
#include <jni.h>
#include "EnvironmentChecks.h"

// Absence means only that the named classes were not visible to this loader.
NmmpCheckStatus nmmpCheckFrameworkClasses(JNIEnv *env, jobject context);
NmmpCheckStatus nmmpCheckFrameworkStack(JNIEnv *env);
NmmpCheckStatus nmmpCheckPackageCreator(JNIEnv *env);
// Checks ActivityThread.mInstrumentation class/loader and ApplicationInfo.dataDir UID/path consistency.
NmmpCheckStatus nmmpCheckAppEnvironment(JNIEnv *env, jobject context, const char *expectedPackage);
#endif
