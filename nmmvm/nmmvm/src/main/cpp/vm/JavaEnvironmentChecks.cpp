#include "JavaEnvironmentChecks.h"
#include "Arm64Syscall.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstring>

namespace {
// Preserve exceptions present on entry and unexpected failures (including OOM).
// Each diagnostic owns a local frame so every early return releases its refs.
struct Frame {
    JNIEnv *env;
    bool ready;
    explicit Frame(JNIEnv *value) : env(value), ready(value && !value->ExceptionCheck()
            && value->PushLocalFrame(24) == 0) {}
    ~Frame() { if (ready) env->PopLocalFrame(nullptr); }
};
void decodeXor(const volatile uint8_t *encoded, size_t size, char *out) {
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<char>(encoded[i] ^ 0x5a);
    out[size] = '\0';
}
bool startsWithXor(const char *name, const volatile uint8_t *encoded, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        if (!name[i] || (static_cast<uint8_t>(name[i]) ^ 0x5a) != encoded[i]) return false;
    }
    return true;
}
bool frameworkName(const char *name) {
    // XOR 0x5a: "de.robv.android.xposed.", "org.lsposed.", "org.meowcat.edxposed."
    static const volatile uint8_t kXpPrefix[] = {
            0x3e,0x3f,0x74,0x28,0x35,0x38,0x2c,0x74,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x74,
            0x22,0x2a,0x35,0x29,0x3f,0x3e,0x74
    };
    static const volatile uint8_t kLspPrefix[] = {
            0x35,0x28,0x3d,0x74,0x36,0x29,0x2a,0x35,0x29,0x3f,0x3e,0x74
    };
    static const volatile uint8_t kEdPrefix[] = {
            0x35,0x28,0x3d,0x74,0x37,0x3f,0x35,0x2d,0x39,0x3b,0x2e,0x74,0x3f,0x3e,0x22,0x2a,
            0x35,0x29,0x3f,0x3e,0x74
    };
    return startsWithXor(name, kXpPrefix, sizeof(kXpPrefix))
            || startsWithXor(name, kLspPrefix, sizeof(kLspPrefix))
            || startsWithXor(name, kEdPrefix, sizeof(kEdPrefix));
}
}

NmmpCheckStatus nmmpCheckFrameworkClasses(JNIEnv *env, jobject context) {
    Frame frame(env);
    if (!frame.ready || !context) return NMMP_CHECK_UNKNOWN;
    static const volatile uint8_t kGetLoader[] = {
            0x3d,0x3f,0x2e,0x19,0x36,0x3b,0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28
    };
    static const volatile uint8_t kGetLoaderSig[] = {
            0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,
            0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28,0x61
    };
    static const volatile uint8_t kClassCls[] = {
            0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,0x29,0x29
    };
    static const volatile uint8_t kForName[] = {0x3c,0x35,0x28,0x14,0x3b,0x37,0x3f};
    static const volatile uint8_t kForNameSig[] = {
            0x72,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,0x28,0x33,
            0x34,0x3d,0x61,0x00,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,
            0x36,0x3b,0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28,0x61,0x73,0x16,0x30,0x3b,0x2c,
            0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,0x29,0x29,0x61
    };
    static const volatile uint8_t kCnfExCls[] = {
            0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,0x29,0x29,0x14,
            0x35,0x2e,0x1c,0x35,0x2f,0x34,0x3e,0x1f,0x22,0x39,0x3f,0x2a,0x2e,0x33,0x35,0x34
    };
    char nameBuf[40];
    char sigBuf[72];
    jclass contextClass = env->GetObjectClass(context);
    if (!contextClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kGetLoader, sizeof(kGetLoader), nameBuf);
    decodeXor(kGetLoaderSig, sizeof(kGetLoaderSig), sigBuf);
    jmethodID getLoader = env->GetMethodID(contextClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!getLoader || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jobject loader = env->CallObjectMethod(context, getLoader);
    if (!loader || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kClassCls, sizeof(kClassCls), nameBuf);
    jclass classClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!classClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kForName, sizeof(kForName), nameBuf);
    decodeXor(kForNameSig, sizeof(kForNameSig), sigBuf);
    jmethodID forName = env->GetStaticMethodID(classClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!forName || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kCnfExCls, sizeof(kCnfExCls), nameBuf);
    jclass missingClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!missingClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    // XOR 0x5a: XposedBridge, LSPosed Main, LSPosed HookBridge
    static const volatile uint8_t kXpBridge[] = {
            0x3e,0x3f,0x74,0x28,0x35,0x38,0x2c,0x74,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x74,
            0x22,0x2a,0x35,0x29,0x3f,0x3e,0x74,0x02,0x2a,0x35,0x29,0x3f,0x3e,0x18,0x28,0x33,
            0x3e,0x3d,0x3f
    };
    static const volatile uint8_t kLspMain[] = {
            0x35,0x28,0x3d,0x74,0x36,0x29,0x2a,0x35,0x29,0x3f,0x3e,0x74,0x36,0x29,0x2a,0x3e,
            0x74,0x39,0x35,0x28,0x3f,0x74,0x17,0x3b,0x33,0x34
    };
    static const volatile uint8_t kLspHook[] = {
            0x35,0x28,0x3d,0x74,0x36,0x29,0x2a,0x35,0x29,0x3f,0x3e,0x74,0x36,0x29,0x2a,0x3e,
            0x74,0x34,0x3b,0x2e,0x33,0x2c,0x3f,0x38,0x28,0x33,0x3e,0x3d,0x3f,0x74,0x12,0x35,
            0x35,0x31,0x18,0x28,0x33,0x3e,0x3d,0x3f
    };
    struct EncodedName { const volatile uint8_t *bytes; size_t size; };
    static const EncodedName targets[] = {
            {kXpBridge, sizeof(kXpBridge)},
            {kLspMain, sizeof(kLspMain)},
            {kLspHook, sizeof(kLspHook)}
    };
    char decoded[64];
    for (const auto &target : targets) {
        decodeXor(target.bytes, target.size, decoded);
        jstring text = env->NewStringUTF(decoded);
        std::memset(decoded, 0, sizeof(decoded));
        if (!text || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
        jobject found = env->CallStaticObjectMethod(classClass, forName, text, JNI_FALSE, loader);
        env->DeleteLocalRef(text);
        if (env->ExceptionCheck()) {
            jthrowable failure = env->ExceptionOccurred();
            env->ExceptionClear();
            const bool missing = failure && env->IsInstanceOf(failure, missingClass);
            if (!missing) {
                if (failure) env->Throw(failure);
                return NMMP_CHECK_UNKNOWN;
            }
            env->DeleteLocalRef(failure);
        } else {
            if (!found) return NMMP_CHECK_UNKNOWN;
            return NMMP_CHECK_SIGNAL;
        }
    }
    return NMMP_CHECK_PASS;
}

NmmpCheckStatus nmmpCheckFrameworkStack(JNIEnv *env) {
    Frame frame(env);
    if (!frame.ready) return NMMP_CHECK_UNKNOWN;
    static const volatile uint8_t kThreadCls[] = {
            0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x0e,0x32,0x28,0x3f,0x3b,0x3e
    };
    static const volatile uint8_t kCurThread[] = {
            0x39,0x2f,0x28,0x28,0x3f,0x34,0x2e,0x0e,0x32,0x28,0x3f,0x3b,0x3e
    };
    static const volatile uint8_t kCurThreadSig[] = {
            0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x0e,0x32,0x28,
            0x3f,0x3b,0x3e,0x61
    };
    static const volatile uint8_t kGetStackTrace[] = {
            0x3d,0x3f,0x2e,0x09,0x2e,0x3b,0x39,0x31,0x0e,0x28,0x3b,0x39,0x3f
    };
    static const volatile uint8_t kGetStackTraceSig[] = {
            0x72,0x73,0x01,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,
            0x3b,0x39,0x31,0x0e,0x28,0x3b,0x39,0x3f,0x1f,0x36,0x3f,0x37,0x3f,0x34,0x2e,0x61
    };
    static const volatile uint8_t kStackElemCls[] = {
            0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,0x3b,0x39,0x31,0x0e,
            0x28,0x3b,0x39,0x3f,0x1f,0x36,0x3f,0x37,0x3f,0x34,0x2e
    };
    static const volatile uint8_t kGetClsName[] = {
            0x3d,0x3f,0x2e,0x19,0x36,0x3b,0x29,0x29,0x14,0x3b,0x37,0x3f
    };
    static const volatile uint8_t kRetStrSig[] = {
            0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,0x28,
            0x33,0x34,0x3d,0x61
    };
    char nameBuf[36];
    char sigBuf[40];
    decodeXor(kThreadCls, sizeof(kThreadCls), nameBuf);
    jclass threadClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!threadClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kCurThread, sizeof(kCurThread), nameBuf);
    decodeXor(kCurThreadSig, sizeof(kCurThreadSig), sigBuf);
    jmethodID current = env->GetStaticMethodID(threadClass, nameBuf, sigBuf);
    decodeXor(kGetStackTrace, sizeof(kGetStackTrace), nameBuf);
    decodeXor(kGetStackTraceSig, sizeof(kGetStackTraceSig), sigBuf);
    jmethodID getStack = current && !env->ExceptionCheck()
            ? env->GetMethodID(threadClass, nameBuf, sigBuf) : nullptr;
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!current || !getStack || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kStackElemCls, sizeof(kStackElemCls), nameBuf);
    jclass elementClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!elementClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kGetClsName, sizeof(kGetClsName), nameBuf);
    decodeXor(kRetStrSig, sizeof(kRetStrSig), sigBuf);
    jmethodID getName = env->GetMethodID(elementClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!getName || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jobject thread = env->CallStaticObjectMethod(threadClass, current);
    if (!thread || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    auto stack = static_cast<jobjectArray>(env->CallObjectMethod(thread, getStack));
    if (!stack || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    const jsize count = env->GetArrayLength(stack);
    if (env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    for (jsize i = 0; i < count && i < 64; ++i) {
        jobject element = env->GetObjectArrayElement(stack, i);
        if (!element || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
        auto name = static_cast<jstring>(env->CallObjectMethod(element, getName));
        env->DeleteLocalRef(element);
        if (!name || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
        if (env->GetStringLength(name) > 1024) return NMMP_CHECK_UNKNOWN;
        const char *text = env->GetStringUTFChars(name, nullptr);
        if (!text || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
        const bool found = frameworkName(text);
        env->ReleaseStringUTFChars(name, text);
        env->DeleteLocalRef(name);
        if (found) return NMMP_CHECK_SIGNAL;
    }
    return count > 64 ? NMMP_CHECK_UNKNOWN : NMMP_CHECK_PASS;
}

NmmpCheckStatus nmmpCheckPackageCreator(JNIEnv *env) {
    Frame frame(env);
    if (!frame.ready) return NMMP_CHECK_UNKNOWN;
    static const volatile uint8_t kPkgInfoCls[] = {
            0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x39,0x35,0x34,0x2e,0x3f,0x34,0x2e,0x75,
            0x2a,0x37,0x75,0x0a,0x3b,0x39,0x31,0x3b,0x3d,0x3f,0x13,0x34,0x3c,0x35
    };
    static const volatile uint8_t kCreatorField[] = {0x19,0x08,0x1f,0x1b,0x0e,0x15,0x08};
    static const volatile uint8_t kCreatorSig[] = {
            0x16,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x35,0x29,0x75,0x0a,0x3b,0x28,0x39,
            0x3f,0x36,0x3b,0x38,0x36,0x3f,0x7e,0x19,0x28,0x3f,0x3b,0x2e,0x35,0x28,0x61
    };
    static const volatile uint8_t kClassCls[] = {
            0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,0x29,0x29
    };
    static const volatile uint8_t kGetLoader[] = {
            0x3d,0x3f,0x2e,0x19,0x36,0x3b,0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28
    };
    static const volatile uint8_t kGetLoaderSig[] = {
            0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,
            0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28,0x61
    };
    char nameBuf[40];
    char sigBuf[40];
    decodeXor(kPkgInfoCls, sizeof(kPkgInfoCls), nameBuf);
    jclass packageClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!packageClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kCreatorField, sizeof(kCreatorField), nameBuf);
    decodeXor(kCreatorSig, sizeof(kCreatorSig), sigBuf);
    jfieldID field = env->GetStaticFieldID(packageClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!field || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jobject creator = env->GetStaticObjectField(packageClass, field);
    if (!creator || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jclass creatorClass = env->GetObjectClass(creator);
    if (!creatorClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kClassCls, sizeof(kClassCls), nameBuf);
    jclass classClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (!classClass || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    decodeXor(kGetLoader, sizeof(kGetLoader), nameBuf);
    decodeXor(kGetLoaderSig, sizeof(kGetLoaderSig), sigBuf);
    jmethodID getLoader = env->GetMethodID(classClass, nameBuf, sigBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    std::memset(sigBuf, 0, sizeof(sigBuf));
    if (!getLoader || env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jobject expected = env->CallObjectMethod(packageClass, getLoader);
    if (env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    jobject actual = env->CallObjectMethod(creatorClass, getLoader);
    if (env->ExceptionCheck()) return NMMP_CHECK_UNKNOWN;
    // A shared bootstrap loader is normal, including implementations using null.
    // Different loaders are diagnostic evidence, not proof of signature bypass.
    return env->IsSameObject(expected, actual) ? NMMP_CHECK_PASS : NMMP_CHECK_SIGNAL;
}

NmmpCheckStatus nmmpCheckAppEnvironment(JNIEnv *env, jobject context, const char *expectedPackage) {
    Frame frame(env);
    if (!frame.ready) return NMMP_CHECK_UNKNOWN;

    bool checkedAny = false;

    // 1. Check ActivityThread.mInstrumentation for injected/virtualized instrumentation.
    // XOR 0x5a: "android/app/ActivityThread", "currentActivityThread", "()Landroid/app/ActivityThread;",
    //           "mInstrumentation", "Landroid/app/Instrumentation;"
    static const volatile uint8_t kActThreadCls[] = {
            0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x3b,0x2a,0x2a,0x75,0x1b,0x39,0x2e,0x33,
            0x2c,0x33,0x2e,0x23,0x0e,0x32,0x28,0x3f,0x3b,0x3e
    };
    static const volatile uint8_t kCurActThread[] = {
            0x39,0x2f,0x28,0x28,0x3f,0x34,0x2e,0x1b,0x39,0x2e,0x33,0x2c,0x33,0x2e,0x23,0x0e,
            0x32,0x28,0x3f,0x3b,0x3e
    };
    static const volatile uint8_t kCurActThreadSig[] = {
            0x72,0x73,0x16,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x3b,0x2a,0x2a,0x75,0x1b,
            0x39,0x2e,0x33,0x2c,0x33,0x2e,0x23,0x0e,0x32,0x28,0x3f,0x3b,0x3e,0x61
    };
    static const volatile uint8_t kInstrField[] = {
            0x37,0x13,0x34,0x29,0x2e,0x28,0x2f,0x37,0x3f,0x34,0x2e,0x3b,0x2e,0x33,0x35,0x34
    };
    static const volatile uint8_t kInstrSig[] = {
            0x16,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x3b,0x2a,0x2a,0x75,0x13,0x34,0x29,
            0x2e,0x28,0x2f,0x37,0x3f,0x34,0x2e,0x3b,0x2e,0x33,0x35,0x34,0x61
    };
    static const volatile uint8_t kAndroidPrefix[] = {
            0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x74
    };
    static const volatile uint8_t kComAndroidPrefix[] = {
            0x39,0x35,0x37,0x74,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x74
    };

    char nameBuf[48];
    char sigBuf[48];
    decodeXor(kActThreadCls, sizeof(kActThreadCls), nameBuf);
    jclass atClass = env->FindClass(nameBuf);
    std::memset(nameBuf, 0, sizeof(nameBuf));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        atClass = nullptr;
    }
    if (atClass) {
        decodeXor(kCurActThread, sizeof(kCurActThread), nameBuf);
        decodeXor(kCurActThreadSig, sizeof(kCurActThreadSig), sigBuf);
        jmethodID curMethod = env->GetStaticMethodID(atClass, nameBuf, sigBuf);
        std::memset(nameBuf, 0, sizeof(nameBuf));
        std::memset(sigBuf, 0, sizeof(sigBuf));
        if (env->ExceptionCheck()) { env->ExceptionClear(); curMethod = nullptr; }
        jobject atObj = curMethod ? env->CallStaticObjectMethod(atClass, curMethod) : nullptr;
        if (env->ExceptionCheck()) { env->ExceptionClear(); atObj = nullptr; }
        if (atObj) {
            decodeXor(kInstrField, sizeof(kInstrField), nameBuf);
            decodeXor(kInstrSig, sizeof(kInstrSig), sigBuf);
            jfieldID instrField = env->GetFieldID(atClass, nameBuf, sigBuf);
            std::memset(nameBuf, 0, sizeof(nameBuf));
            std::memset(sigBuf, 0, sizeof(sigBuf));
            if (env->ExceptionCheck()) { env->ExceptionClear(); instrField = nullptr; }
            jobject instr = instrField ? env->GetObjectField(atObj, instrField) : nullptr;
            if (env->ExceptionCheck()) { env->ExceptionClear(); instr = nullptr; }
            if (instr) {
                checkedAny = true;
                static const volatile uint8_t kClassCls[] = {
                        0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,0x29,0x29
                };
                static const volatile uint8_t kGetLoader[] = {
                        0x3d,0x3f,0x2e,0x19,0x36,0x3b,0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28
                };
                static const volatile uint8_t kGetLoaderSig[] = {
                        0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x19,0x36,0x3b,
                        0x29,0x29,0x16,0x35,0x3b,0x3e,0x3f,0x28,0x61
                };
                static const volatile uint8_t kGetName[] = {
                        0x3d,0x3f,0x2e,0x14,0x3b,0x37,0x3f
                };
                static const volatile uint8_t kGetNameSig[] = {
                        0x72,0x73,0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,0x28,
                        0x33,0x34,0x3d,0x61
                };
                jclass instrClass = env->GetObjectClass(instr);
                decodeXor(kClassCls, sizeof(kClassCls), nameBuf);
                jclass classClass = env->FindClass(nameBuf);
                std::memset(nameBuf, 0, sizeof(nameBuf));
                decodeXor(kGetLoader, sizeof(kGetLoader), nameBuf);
                decodeXor(kGetLoaderSig, sizeof(kGetLoaderSig), sigBuf);
                jmethodID getLoader = classClass ? env->GetMethodID(classClass, nameBuf, sigBuf) : nullptr;
                decodeXor(kGetName, sizeof(kGetName), nameBuf);
                decodeXor(kGetNameSig, sizeof(kGetNameSig), sigBuf);
                jmethodID getName = classClass ? env->GetMethodID(classClass, nameBuf, sigBuf) : nullptr;
                std::memset(nameBuf, 0, sizeof(nameBuf));
                std::memset(sigBuf, 0, sizeof(sigBuf));
                if (instrClass && getLoader && getName && !env->ExceptionCheck()) {
                    jobject expectedLoader = env->CallObjectMethod(atClass, getLoader);
                    jobject actualLoader = !env->ExceptionCheck()
                            ? env->CallObjectMethod(instrClass, getLoader) : nullptr;
                    if (!env->ExceptionCheck() && !env->IsSameObject(expectedLoader, actualLoader)) {
                        return NMMP_CHECK_SIGNAL;
                    }
                    auto clsName = static_cast<jstring>(env->CallObjectMethod(instrClass, getName));
                    if (clsName && !env->ExceptionCheck()) {
                        const char *utf = env->GetStringUTFChars(clsName, nullptr);
                        if (utf) {
                            const bool systemClass =
                                    startsWithXor(utf, kAndroidPrefix, sizeof(kAndroidPrefix))
                                    || startsWithXor(utf, kComAndroidPrefix, sizeof(kComAndroidPrefix));
                            env->ReleaseStringUTFChars(clsName, utf);
                            if (!systemClass) return NMMP_CHECK_SIGNAL;
                        }
                    }
                }
                if (env->ExceptionCheck()) env->ExceptionClear();
            }
        }
    }

    // 2. Check ApplicationInfo.dataDir matches /data/data/<pkg>, /data/user/<id>/<pkg>,
    //    or Direct Boot /data/user_de/<id>/<pkg>, and UID == current uid.
    if (context && expectedPackage && expectedPackage[0]) {
        static const volatile uint8_t kGetAppInfo[] = {
                0x3d,0x3f,0x2e,0x1b,0x2a,0x2a,0x36,0x33,0x39,0x3b,0x2e,0x33,0x35,0x34,0x13,0x34,0x3c,0x35
        };
        static const volatile uint8_t kGetAppInfoSig[] = {
                0x72,0x73,0x16,0x3b,0x34,0x3e,0x28,0x35,0x33,0x3e,0x75,0x39,0x35,0x34,0x2e,0x3f,
                0x34,0x2e,0x75,0x2a,0x37,0x75,0x1b,0x2a,0x2a,0x36,0x33,0x39,0x3b,0x2e,0x33,0x35,
                0x34,0x13,0x34,0x3c,0x35,0x61
        };
        static const volatile uint8_t kDataDirField[] = {
                0x3e,0x3b,0x2e,0x3b,0x1e,0x33,0x28
        };
        static const volatile uint8_t kStrSig[] = {
                0x16,0x30,0x3b,0x2c,0x3b,0x75,0x36,0x3b,0x34,0x3d,0x75,0x09,0x2e,0x28,0x33,0x34,0x3d,0x61
        };
        jclass ctxClass = env->GetObjectClass(context);
        decodeXor(kGetAppInfo, sizeof(kGetAppInfo), nameBuf);
        decodeXor(kGetAppInfoSig, sizeof(kGetAppInfoSig), sigBuf);
        jmethodID getAppInfo = ctxClass ? env->GetMethodID(ctxClass, nameBuf, sigBuf) : nullptr;
        std::memset(nameBuf, 0, sizeof(nameBuf));
        std::memset(sigBuf, 0, sizeof(sigBuf));
        if (env->ExceptionCheck()) { env->ExceptionClear(); getAppInfo = nullptr; }
        jobject appInfo = getAppInfo ? env->CallObjectMethod(context, getAppInfo) : nullptr;
        if (env->ExceptionCheck()) { env->ExceptionClear(); appInfo = nullptr; }
        if (appInfo) {
            jclass infoClass = env->GetObjectClass(appInfo);
            decodeXor(kDataDirField, sizeof(kDataDirField), nameBuf);
            decodeXor(kStrSig, sizeof(kStrSig), sigBuf);
            jfieldID dirField = infoClass ? env->GetFieldID(infoClass, nameBuf, sigBuf) : nullptr;
            std::memset(nameBuf, 0, sizeof(nameBuf));
            std::memset(sigBuf, 0, sizeof(sigBuf));
            if (env->ExceptionCheck()) { env->ExceptionClear(); dirField = nullptr; }
            auto dirObj = dirField ? static_cast<jstring>(env->GetObjectField(appInfo, dirField)) : nullptr;
            if (env->ExceptionCheck()) { env->ExceptionClear(); dirObj = nullptr; }
            if (dirObj) {
                const char *dir = env->GetStringUTFChars(dirObj, nullptr);
                if (dir) {
                    checkedAny = true;
                    static const volatile uint8_t kDataData[] = {
                            0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x3e,0x3b,0x2e,0x3b,0x75
                    };
                    static const volatile uint8_t kDataUser[] = {
                            0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x2f,0x29,0x3f,0x28,0x75
                    };
                    static const volatile uint8_t kDataUserDe[] = {
                            0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x2f,0x29,0x3f,0x28,0x05,0x3e,0x3f,0x75
                    };
                    bool pathOk = false;
                    if (startsWithXor(dir, kDataData, sizeof(kDataData))) {
                        pathOk = std::strcmp(dir + sizeof(kDataData), expectedPackage) == 0;
                    } else if (startsWithXor(dir, kDataUser, sizeof(kDataUser))) {
                        const char *p = dir + sizeof(kDataUser);
                        const char *digitsStart = p;
                        while (*p >= '0' && *p <= '9') ++p;
                        if (p > digitsStart && *p == '/') {
                            pathOk = std::strcmp(p + 1, expectedPackage) == 0;
                        }
                    } else if (startsWithXor(dir, kDataUserDe, sizeof(kDataUserDe))) {
                        const char *p = dir + sizeof(kDataUserDe);
                        const char *digitsStart = p;
                        while (*p >= '0' && *p <= '9') ++p;
                        if (p > digitsStart && *p == '/') {
                            pathOk = std::strcmp(p + 1, expectedPackage) == 0;
                        }
                    }
                    bool uidOk = true;
                    if (pathOk) {
                        struct stat st = {};
#if defined(__aarch64__)
                        const long dirFd = nmmpRawOpenAt(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                        if (dirFd >= 0) {
                            const long stOk = nmmpRawFstat(static_cast<int>(dirFd), &st);
                            nmmpRawClose(static_cast<int>(dirFd));
                            const long curUid = nmmpRawGetuid();
                            if (stOk == 0 && curUid >= 0 && st.st_uid != static_cast<uid_t>(curUid)) {
                                uidOk = false;
                            }
                        }
#else
                        if (stat(dir, &st) == 0 && st.st_uid != getuid()) {
                            uidOk = false;
                        }
#endif
                    }
                    env->ReleaseStringUTFChars(dirObj, dir);
                    if (!pathOk || !uidOk) return NMMP_CHECK_SIGNAL;
                }
            }
        }
    }

    return checkedAny ? NMMP_CHECK_PASS : NMMP_CHECK_NOT_APPLICABLE;
}
