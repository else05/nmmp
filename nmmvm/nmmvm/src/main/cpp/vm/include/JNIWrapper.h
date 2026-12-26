//
// Created by mao on 2023/8/27.
//

#ifndef DEX_EDITOR_JNIWRAPPER_H
#define DEX_EDITOR_JNIWRAPPER_H
#include <jni.h>


#ifdef __cplusplus
extern "C" {
#endif




typedef struct {
    jint        (*Throw)(JNIEnv*, jthrowable);
    jthrowable  (*ExceptionOccurred)(JNIEnv*);
    void        (*ExceptionClear)(JNIEnv*);

    void        (*DeleteLocalRef)(JNIEnv*, jobject);
    jboolean    (*IsSameObject)(JNIEnv*, jobject, jobject);

    jobject     (*NewLocalRef)(JNIEnv*, jobject);

    jobject     (*AllocObject)(JNIEnv*, jclass);
    jobject     (*NewObjectA)(JNIEnv*, jclass, jmethodID, const jvalue*);

    jboolean    (*IsInstanceOf)(JNIEnv*, jobject, jclass);

    jobject     (*CallObjectMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jboolean    (*CallBooleanMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jbyte       (*CallByteMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jchar       (*CallCharMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jshort      (*CallShortMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jint        (*CallIntMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jlong       (*CallLongMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jfloat      (*CallFloatMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    jdouble     (*CallDoubleMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);
    void        (*CallVoidMethodA)(JNIEnv*, jobject, jmethodID, const jvalue*);

    jobject     (*CallNonvirtualObjectMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jboolean    (*CallNonvirtualBooleanMethodA)(JNIEnv*, jobject, jclass,
                         jmethodID, const jvalue*);
    jbyte       (*CallNonvirtualByteMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jchar       (*CallNonvirtualCharMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jshort      (*CallNonvirtualShortMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jint        (*CallNonvirtualIntMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jlong       (*CallNonvirtualLongMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jfloat      (*CallNonvirtualFloatMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    jdouble     (*CallNonvirtualDoubleMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);
    void        (*CallNonvirtualVoidMethodA)(JNIEnv*, jobject, jclass,
                        jmethodID, const jvalue*);

    jobject     (*GetObjectField)(JNIEnv*, jobject, jfieldID);
    jboolean    (*GetBooleanField)(JNIEnv*, jobject, jfieldID);
    jbyte       (*GetByteField)(JNIEnv*, jobject, jfieldID);
    jchar       (*GetCharField)(JNIEnv*, jobject, jfieldID);
    jshort      (*GetShortField)(JNIEnv*, jobject, jfieldID);
    jint        (*GetIntField)(JNIEnv*, jobject, jfieldID);
    jlong       (*GetLongField)(JNIEnv*, jobject, jfieldID);
    jfloat      (*GetFloatField)(JNIEnv*, jobject, jfieldID);
    jdouble     (*GetDoubleField)(JNIEnv*, jobject, jfieldID);

    void        (*SetObjectField)(JNIEnv*, jobject, jfieldID, jobject);
    void        (*SetBooleanField)(JNIEnv*, jobject, jfieldID, jboolean);
    void        (*SetByteField)(JNIEnv*, jobject, jfieldID, jbyte);
    void        (*SetCharField)(JNIEnv*, jobject, jfieldID, jchar);
    void        (*SetShortField)(JNIEnv*, jobject, jfieldID, jshort);
    void        (*SetIntField)(JNIEnv*, jobject, jfieldID, jint);
    void        (*SetLongField)(JNIEnv*, jobject, jfieldID, jlong);
    void        (*SetFloatField)(JNIEnv*, jobject, jfieldID, jfloat);
    void        (*SetDoubleField)(JNIEnv*, jobject, jfieldID, jdouble);


    jobject     (*CallStaticObjectMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jboolean    (*CallStaticBooleanMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jbyte       (*CallStaticByteMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jchar       (*CallStaticCharMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jshort      (*CallStaticShortMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jint        (*CallStaticIntMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jlong       (*CallStaticLongMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jfloat      (*CallStaticFloatMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    jdouble     (*CallStaticDoubleMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);
    void        (*CallStaticVoidMethodA)(JNIEnv*, jclass, jmethodID, const jvalue*);

    jobject     (*GetStaticObjectField)(JNIEnv*, jclass, jfieldID);
    jboolean    (*GetStaticBooleanField)(JNIEnv*, jclass, jfieldID);
    jbyte       (*GetStaticByteField)(JNIEnv*, jclass, jfieldID);
    jchar       (*GetStaticCharField)(JNIEnv*, jclass, jfieldID);
    jshort      (*GetStaticShortField)(JNIEnv*, jclass, jfieldID);
    jint        (*GetStaticIntField)(JNIEnv*, jclass, jfieldID);
    jlong       (*GetStaticLongField)(JNIEnv*, jclass, jfieldID);
    jfloat      (*GetStaticFloatField)(JNIEnv*, jclass, jfieldID);
    jdouble     (*GetStaticDoubleField)(JNIEnv*, jclass, jfieldID);

    void        (*SetStaticObjectField)(JNIEnv*, jclass, jfieldID, jobject);
    void        (*SetStaticBooleanField)(JNIEnv*, jclass, jfieldID, jboolean);
    void        (*SetStaticByteField)(JNIEnv*, jclass, jfieldID, jbyte);
    void        (*SetStaticCharField)(JNIEnv*, jclass, jfieldID, jchar);
    void        (*SetStaticShortField)(JNIEnv*, jclass, jfieldID, jshort);
    void        (*SetStaticIntField)(JNIEnv*, jclass, jfieldID, jint);
    void        (*SetStaticLongField)(JNIEnv*, jclass, jfieldID, jlong);
    void        (*SetStaticFloatField)(JNIEnv*, jclass, jfieldID, jfloat);
    void        (*SetStaticDoubleField)(JNIEnv*, jclass, jfieldID, jdouble);

    jsize       (*GetArrayLength)(JNIEnv*, jarray);
    jobjectArray (*NewObjectArray)(JNIEnv*, jsize, jclass, jobject);
    jobject     (*GetObjectArrayElement)(JNIEnv*, jobjectArray, jsize);
    void        (*SetObjectArrayElement)(JNIEnv*, jobjectArray, jsize, jobject);

    jbooleanArray (*NewBooleanArray)(JNIEnv*, jsize);
    jbyteArray    (*NewByteArray)(JNIEnv*, jsize);
    jcharArray    (*NewCharArray)(JNIEnv*, jsize);
    jshortArray   (*NewShortArray)(JNIEnv*, jsize);
    jintArray     (*NewIntArray)(JNIEnv*, jsize);
    jlongArray    (*NewLongArray)(JNIEnv*, jsize);
    jfloatArray   (*NewFloatArray)(JNIEnv*, jsize);
    jdoubleArray  (*NewDoubleArray)(JNIEnv*, jsize);

    void        (*GetBooleanArrayRegion)(JNIEnv*, jbooleanArray,
                        jsize, jsize, jboolean*);
    void        (*GetByteArrayRegion)(JNIEnv*, jbyteArray,
                        jsize, jsize, jbyte*);
    void        (*GetCharArrayRegion)(JNIEnv*, jcharArray,
                        jsize, jsize, jchar*);
    void        (*GetShortArrayRegion)(JNIEnv*, jshortArray,
                        jsize, jsize, jshort*);
    void        (*GetIntArrayRegion)(JNIEnv*, jintArray,
                        jsize, jsize, jint*);
    void        (*GetLongArrayRegion)(JNIEnv*, jlongArray,
                        jsize, jsize, jlong*);
    void        (*GetFloatArrayRegion)(JNIEnv*, jfloatArray,
                        jsize, jsize, jfloat*);
    void        (*GetDoubleArrayRegion)(JNIEnv*, jdoubleArray,
                        jsize, jsize, jdouble*);

    void        (*SetBooleanArrayRegion)(JNIEnv*, jbooleanArray,
                        jsize, jsize, const jboolean*);
    void        (*SetByteArrayRegion)(JNIEnv*, jbyteArray,
                        jsize, jsize, const jbyte*);
    void        (*SetCharArrayRegion)(JNIEnv*, jcharArray,
                        jsize, jsize, const jchar*);
    void        (*SetShortArrayRegion)(JNIEnv*, jshortArray,
                        jsize, jsize, const jshort*);
    void        (*SetIntArrayRegion)(JNIEnv*, jintArray,
                        jsize, jsize, const jint*);
    void        (*SetLongArrayRegion)(JNIEnv*, jlongArray,
                        jsize, jsize, const jlong*);
    void        (*SetFloatArrayRegion)(JNIEnv*, jfloatArray,
                        jsize, jsize, const jfloat*);
    void        (*SetDoubleArrayRegion)(JNIEnv*, jdoubleArray,
                        jsize, jsize, const jdouble*);

    jint        (*MonitorEnter)(JNIEnv*, jobject);
    jint        (*MonitorExit)(JNIEnv*, jobject);

    void*       (*GetPrimitiveArrayCritical)(JNIEnv*, jarray, jboolean*);
    void        (*ReleasePrimitiveArrayCritical)(JNIEnv*, jarray, void*, jint);

    jboolean    (*ExceptionCheck)(JNIEnv*);

} JNIWrapper;

#define NMMP_JNI_SLOT_MASK 0x5a73u

#define NMMP_JNI_WRAPPER_SLOTS(X) \
    X(Throw, 0) \
    X(ExceptionOccurred, 1) \
    X(ExceptionClear, 2) \
    X(DeleteLocalRef, 3) \
    X(IsSameObject, 4) \
    X(NewLocalRef, 5) \
    X(AllocObject, 6) \
    X(NewObjectA, 7) \
    X(IsInstanceOf, 8) \
    X(CallObjectMethodA, 9) \
    X(CallBooleanMethodA, 10) \
    X(CallByteMethodA, 11) \
    X(CallCharMethodA, 12) \
    X(CallShortMethodA, 13) \
    X(CallIntMethodA, 14) \
    X(CallLongMethodA, 15) \
    X(CallFloatMethodA, 16) \
    X(CallDoubleMethodA, 17) \
    X(CallVoidMethodA, 18) \
    X(CallNonvirtualObjectMethodA, 19) \
    X(CallNonvirtualBooleanMethodA, 20) \
    X(CallNonvirtualByteMethodA, 21) \
    X(CallNonvirtualCharMethodA, 22) \
    X(CallNonvirtualShortMethodA, 23) \
    X(CallNonvirtualIntMethodA, 24) \
    X(CallNonvirtualLongMethodA, 25) \
    X(CallNonvirtualFloatMethodA, 26) \
    X(CallNonvirtualDoubleMethodA, 27) \
    X(CallNonvirtualVoidMethodA, 28) \
    X(GetObjectField, 29) \
    X(GetBooleanField, 30) \
    X(GetByteField, 31) \
    X(GetCharField, 32) \
    X(GetShortField, 33) \
    X(GetIntField, 34) \
    X(GetLongField, 35) \
    X(GetFloatField, 36) \
    X(GetDoubleField, 37) \
    X(SetObjectField, 38) \
    X(SetBooleanField, 39) \
    X(SetByteField, 40) \
    X(SetCharField, 41) \
    X(SetShortField, 42) \
    X(SetIntField, 43) \
    X(SetLongField, 44) \
    X(SetFloatField, 45) \
    X(SetDoubleField, 46) \
    X(CallStaticObjectMethodA, 47) \
    X(CallStaticBooleanMethodA, 48) \
    X(CallStaticByteMethodA, 49) \
    X(CallStaticCharMethodA, 50) \
    X(CallStaticShortMethodA, 51) \
    X(CallStaticIntMethodA, 52) \
    X(CallStaticLongMethodA, 53) \
    X(CallStaticFloatMethodA, 54) \
    X(CallStaticDoubleMethodA, 55) \
    X(CallStaticVoidMethodA, 56) \
    X(GetStaticObjectField, 57) \
    X(GetStaticBooleanField, 58) \
    X(GetStaticByteField, 59) \
    X(GetStaticCharField, 60) \
    X(GetStaticShortField, 61) \
    X(GetStaticIntField, 62) \
    X(GetStaticLongField, 63) \
    X(GetStaticFloatField, 64) \
    X(GetStaticDoubleField, 65) \
    X(SetStaticObjectField, 66) \
    X(SetStaticBooleanField, 67) \
    X(SetStaticByteField, 68) \
    X(SetStaticCharField, 69) \
    X(SetStaticShortField, 70) \
    X(SetStaticIntField, 71) \
    X(SetStaticLongField, 72) \
    X(SetStaticFloatField, 73) \
    X(SetStaticDoubleField, 74) \
    X(GetArrayLength, 75) \
    X(NewObjectArray, 76) \
    X(GetObjectArrayElement, 77) \
    X(SetObjectArrayElement, 78) \
    X(NewBooleanArray, 79) \
    X(NewByteArray, 80) \
    X(NewCharArray, 81) \
    X(NewShortArray, 82) \
    X(NewIntArray, 83) \
    X(NewLongArray, 84) \
    X(NewFloatArray, 85) \
    X(NewDoubleArray, 86) \
    X(GetBooleanArrayRegion, 87) \
    X(GetByteArrayRegion, 88) \
    X(GetCharArrayRegion, 89) \
    X(GetShortArrayRegion, 90) \
    X(GetIntArrayRegion, 91) \
    X(GetLongArrayRegion, 92) \
    X(GetFloatArrayRegion, 93) \
    X(GetDoubleArrayRegion, 94) \
    X(SetBooleanArrayRegion, 95) \
    X(SetByteArrayRegion, 96) \
    X(SetCharArrayRegion, 97) \
    X(SetShortArrayRegion, 98) \
    X(SetIntArrayRegion, 99) \
    X(SetLongArrayRegion, 100) \
    X(SetFloatArrayRegion, 101) \
    X(SetDoubleArrayRegion, 102) \
    X(MonitorEnter, 103) \
    X(MonitorExit, 104) \
    X(GetPrimitiveArrayCritical, 105) \
    X(ReleasePrimitiveArrayCritical, 106) \
    X(ExceptionCheck, 107)

const JNIWrapper *getJNIWrapper(JNIEnv *env);



#ifdef __cplusplus
}
#endif

#endif //DEX_EDITOR_JNIWRAPPER_H
