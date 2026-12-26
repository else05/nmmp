//
// Created by mao on 20-9-11.
//

#include "ScopedLocalRef.h"
#include "GlobalCache.h"
#include "vm.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif
//基本类型class
static jclass primitiveBooleanClass;
static jclass primitiveByteClass;
static jclass primitiveCharClass;
static jclass primitiveShortClass;
static jclass primitiveIntClass;
static jclass primitiveFloatClass;
static jclass primitiveLongClass;
static jclass primitiveDoubleClass;
static jclass primitiveVoidClass;

static pthread_mutex_t gCacheMutex = PTHREAD_MUTEX_INITIALIZER;
static uint32_t gCacheInitialized = 0;

//得到基本类型的class
static jclass getPrimitiveTypeClass(JNIEnv *env, const char *classname) {
    if (!env || env->ExceptionCheck()) return NULL;
    ScopedLocalRef<jclass> clazz(env, env->FindClass(classname));
    if (clazz.get() == NULL || env->ExceptionCheck()) return NULL;
    jfieldID fieldId = env->GetStaticFieldID(clazz.get(), "TYPE", "Ljava/lang/Class;");
    if (fieldId == NULL || env->ExceptionCheck()) return NULL;
    ScopedLocalRef<jobject> obj(env, env->GetStaticObjectField(clazz.get(), fieldId));
    if (obj.get() == NULL || env->ExceptionCheck()) return NULL;
    return (jclass) env->NewGlobalRef(obj.get());
}

static jclass cacheClassRef(JNIEnv *env, const char *classname) {
    if (!env || env->ExceptionCheck()) return NULL;
    ScopedLocalRef<jclass> clazz(env, env->FindClass(classname));
    if (clazz.get() == NULL || env->ExceptionCheck()) return NULL;
    return (jclass) env->NewGlobalRef(clazz.get());
}

//全局异常与常用class
vmGlobals gVm;

//缓存一些常用的class对象,比如基本类型class对象
void cacheInitial(JNIEnv *env) {
    if (!env || env->ExceptionCheck()) return;
    if (__atomic_load_n(&gCacheInitialized, __ATOMIC_ACQUIRE)) return;

    pthread_mutex_lock(&gCacheMutex);
    if (__atomic_load_n(&gCacheInitialized, __ATOMIC_RELAXED)) {
        pthread_mutex_unlock(&gCacheMutex);
        return;
    }

    jclass tmpBoolean = getPrimitiveTypeClass(env, "java/lang/Boolean");
    jclass tmpByte = tmpBoolean ? getPrimitiveTypeClass(env, "java/lang/Byte") : NULL;
    jclass tmpChar = tmpByte ? getPrimitiveTypeClass(env, "java/lang/Character") : NULL;
    jclass tmpShort = tmpChar ? getPrimitiveTypeClass(env, "java/lang/Short") : NULL;
    jclass tmpInt = tmpShort ? getPrimitiveTypeClass(env, "java/lang/Integer") : NULL;
    jclass tmpFloat = tmpInt ? getPrimitiveTypeClass(env, "java/lang/Float") : NULL;
    jclass tmpLong = tmpFloat ? getPrimitiveTypeClass(env, "java/lang/Long") : NULL;
    jclass tmpDouble = tmpLong ? getPrimitiveTypeClass(env, "java/lang/Double") : NULL;
    jclass tmpVoid = tmpDouble ? getPrimitiveTypeClass(env, "java/lang/Void") : NULL;

    vmGlobals tmp = {};
    if (tmpVoid) {
        tmp.exNoClassDefFoundError = cacheClassRef(env, "java/lang/NoClassDefFoundError");
        if (tmp.exNoClassDefFoundError) tmp.exNoSuchFieldError = cacheClassRef(env, "java/lang/NoSuchFieldError");
        if (tmp.exNoSuchFieldError) tmp.exNoSuchFieldException = cacheClassRef(env, "java/lang/NoSuchFieldException");
        if (tmp.exNoSuchFieldException) tmp.exNoSuchMethodError = cacheClassRef(env, "java/lang/NoSuchMethodError");
        if (tmp.exNoSuchMethodError) tmp.exNullPointerException = cacheClassRef(env, "java/lang/NullPointerException");
        if (tmp.exNullPointerException) tmp.exArithmeticException = cacheClassRef(env, "java/lang/ArithmeticException");
        if (tmp.exArithmeticException) tmp.exInternalError = cacheClassRef(env, "java/lang/InternalError");
        if (tmp.exInternalError) tmp.exNegativeArraySizeException = cacheClassRef(env, "java/lang/NegativeArraySizeException");
        if (tmp.exNegativeArraySizeException) tmp.exArrayIndexOutOfBoundsException = cacheClassRef(env, "java/lang/ArrayIndexOutOfBoundsException");
        if (tmp.exArrayIndexOutOfBoundsException) tmp.exClassCastException = cacheClassRef(env, "java/lang/ClassCastException");
        if (tmp.exClassCastException) tmp.exClassNotFoundException = cacheClassRef(env, "java/lang/ClassNotFoundException");
        if (tmp.exClassNotFoundException) tmp.exRuntimeException = cacheClassRef(env, "java/lang/RuntimeException");
        if (tmp.exRuntimeException) tmp.clsObject = cacheClassRef(env, "java/lang/Object");
        if (tmp.clsObject) tmp.clsString = cacheClassRef(env, "java/lang/String");
        if (tmp.clsString && !env->ExceptionCheck()) {
            tmp.stringInternMethod = env->GetMethodID(tmp.clsString, "intern", "()Ljava/lang/String;");
        }
        if (tmp.stringInternMethod && !env->ExceptionCheck()) tmp.arrBooleanClass = cacheClassRef(env, "[Z");
        if (tmp.arrBooleanClass) tmp.arrByteClass = cacheClassRef(env, "[B");
        if (tmp.arrByteClass) tmp.arrCharClass = cacheClassRef(env, "[C");
        if (tmp.arrCharClass) tmp.arrShortClass = cacheClassRef(env, "[S");
        if (tmp.arrShortClass) tmp.arrIntClass = cacheClassRef(env, "[I");
        if (tmp.arrIntClass) tmp.arrFloatClass = cacheClassRef(env, "[F");
        if (tmp.arrFloatClass) tmp.arrLongClass = cacheClassRef(env, "[J");
        if (tmp.arrLongClass) tmp.arrDoubleClass = cacheClassRef(env, "[D");
    }

    if (tmp.arrDoubleClass != NULL && !env->ExceptionCheck()) {
        primitiveBooleanClass = tmpBoolean;
        primitiveByteClass = tmpByte;
        primitiveCharClass = tmpChar;
        primitiveShortClass = tmpShort;
        primitiveIntClass = tmpInt;
        primitiveFloatClass = tmpFloat;
        primitiveLongClass = tmpLong;
        primitiveDoubleClass = tmpDouble;
        primitiveVoidClass = tmpVoid;
        gVm = tmp;
        __atomic_store_n(&gCacheInitialized, 1, __ATOMIC_RELEASE);
    } else {
        jclass refs[] = {
                tmpBoolean, tmpByte, tmpChar, tmpShort, tmpInt, tmpFloat, tmpLong, tmpDouble, tmpVoid,
                tmp.exNoClassDefFoundError, tmp.exNoSuchFieldError, tmp.exNoSuchFieldException,
                tmp.exNoSuchMethodError, tmp.exNullPointerException, tmp.exArithmeticException,
                tmp.exInternalError, tmp.exNegativeArraySizeException, tmp.exArrayIndexOutOfBoundsException,
                tmp.exClassCastException, tmp.exClassNotFoundException, tmp.exRuntimeException,
                tmp.clsObject, tmp.clsString,
                tmp.arrBooleanClass, tmp.arrByteClass, tmp.arrCharClass, tmp.arrShortClass,
                tmp.arrIntClass, tmp.arrFloatClass, tmp.arrLongClass, tmp.arrDoubleClass
        };
        for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); ++i) {
            if (refs[i] != NULL) env->DeleteGlobalRef(refs[i]);
        }
    }
    pthread_mutex_unlock(&gCacheMutex);
}

jclass getCacheClass(JNIEnv *env, const char *type) {
    (void) env;
    if (!type || type[0] == '\0' || type[1] != '\0') return NULL;
    switch (*type) {
        case 'Z':
            return primitiveBooleanClass;
        case 'B':
            return primitiveByteClass;
        case 'C':
            return primitiveCharClass;
        case 'S':
            return primitiveShortClass;
        case 'I':
            return primitiveIntClass;
        case 'F':
            return primitiveFloatClass;
        case 'J':
            return primitiveLongClass;
        case 'D':
            return primitiveDoubleClass;
        case 'V':
            return primitiveVoidClass;
        default:
            return NULL;
    }
}

#ifdef __cplusplus
}
#endif
