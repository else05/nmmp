//
// Created by mao on 20-8-11.
//

#ifndef DEX_EDITOR_VM_H
#define DEX_EDITOR_VM_H

#include <jni.h>
#include "Common.h"
#include "VmInit.h"

#ifdef __cplusplus
class VmReader;
extern "C" {
#else
typedef struct VmReader VmReader;
#endif

typedef struct {
    u2 classIdx;
    char type;
    jfieldID fieldId;
} vmField;

#define VM_METHOD_FLAG_VALID        0x01u
#define VM_METHOD_FLAG_STRING_CLASS 0x02u

typedef struct {
    u2 classIdx;
    u2 argWords;
    u1 flags;
    const char *shorty;  //包含返回类型及参数类型,用于确定使用什么样的方法调用
    jmethodID methodId;
} vmMethod;

typedef struct {
    const u2 *insns;             //指令
    const u4 insnsSize;          //指令大小
    regptr_t *regs;                    //寄存器
    u1 *reg_flags;               //寄存器数据类型标记,主要标记是否为对象
    const u1 *triesHandlers;     //异常表
    u4 triesByteSize;
    VmReader *reader;
    u4 registerCapacity;
} vmCode;

typedef struct {
    const u1 *blob;
    u4 size;
    u4 hash;
    u4 moduleId;
    u8 buildId;
    VmInit init;
    const void *context;
} vmDemandModule;
#define NMMP_DEMAND_MODULE_INIT(blob, size, hash, module, build) \
    {blob, size, hash, module, build, NMMP_VM_INIT, NULL}

typedef struct {

    const vmField *(*dvmResolveField)(JNIEnv *env, u4 idx, bool isStatic);

    const vmMethod *(*dvmResolveMethod)(JNIEnv *env, u4 idx, bool isStatic);

    //从类型常量池取得类型名
    const char *(*dvmResolveTypeUtf)(JNIEnv *env, u4 idx);

    //直接返回jclass对象,本地引用需要释放引用
    jclass (*dvmResolveClass)(JNIEnv *env, u4 idx);

    //根据类型名得到class
    jclass (*dvmFindClass)(JNIEnv *env, const char *type);

    //const_string指令加载的字符串对象
    jstring (*dvmConstantString)(JNIEnv *env, u4 idx);

    // Optional for resolvers returning owned temporary type strings.
    void (*dvmReleaseTypeUtf)(const char *type);

    // Optional fast-path: returns a permanent GlobalRef jclass without creating a local ref.
    jclass (*dvmResolveClassBorrowed)(JNIEnv *env, u4 idx);

    // Optional fast-path: returns 1 if idx is java/lang/String, 0 if not, -1 if unknown.
    int (*dvmIsStringClass)(JNIEnv *env, u4 idx);

} vmResolver;


jvalue vmInterpret(
        JNIEnv *env,
        const vmCode *code,
        const vmResolver *dvmResolver
);

bool vmPrepareDemandModule(JNIEnv *env, vmDemandModule *module);
jvalue vmExecuteToken(JNIEnv *env, const vmDemandModule *module, u4 token,
                      regptr_t *regs, u1 *regFlags, u4 registerCapacity, const vmResolver *resolver);
jvalue vmInterpretReader(JNIEnv *env, const vmCode *code, const vmResolver *resolver, VmReader *reader);

#ifdef __cplusplus
}
#endif

#endif //DEX_EDITOR_VM_H
