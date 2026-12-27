#ifndef NMMP_NATIVE_VM_H
#define NMMP_NATIVE_VM_H
#include <stdint.h>
#include <stdbool.h>
#include "NativeFormats.h"

typedef struct {
    const uint8_t *code;
    uint32_t size;
    uint64_t key;
    uint8_t opcodes[NMMP_NATIVE_OP_COUNT];
    uint32_t hash;
} NmmpNativeProgram;

typedef uint64_t (*NmmpNativeHostFn)(void *ctx, uint64_t a, uint64_t b);

typedef struct {
    const uintptr_t *maskedEntries;
    uint32_t count;
    uint64_t mask;
    void *ctx;
    uintptr_t codeStart;
    uintptr_t codeEnd;
} NmmpNativeHostTable;

static inline uintptr_t nmmpNativeHostSlotMask(uint64_t tableMask, uint32_t slot) {
    uint64_t x = tableMask ^ ((uint64_t)(slot + 1u) * UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (uintptr_t)(x ^ (x >> 31));
}

static inline uintptr_t nmmpNativeMaskHostFn(NmmpNativeHostFn fn, uint64_t tableMask, uint32_t slot) {
    return ((uintptr_t)fn) ^ nmmpNativeHostSlotMask(tableMask, slot);
}

#ifdef __cplusplus
extern "C" {
#endif
bool nmmpNativeRun(const NmmpNativeProgram *program, const uint64_t *inputs,
                   uint32_t inputCount, uint64_t *output);
bool nmmpNativeRunWithHosts(const NmmpNativeProgram *program, const uint64_t *inputs,
                            uint32_t inputCount, const NmmpNativeHostTable *hosts,
                            uint64_t *output);
#ifdef __cplusplus
}
#endif
#endif
