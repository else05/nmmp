#ifdef NDEBUG
#undef NDEBUG
#endif
#include "NativeVm.h"
#include <assert.h>
#include <stdio.h>
#include <vector>
#include <string>

static uint32_t read32(FILE *f) {
    unsigned char b[4]; assert(fread(b, 1, 4, f) == 4);
    return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
}
static uint64_t read64(FILE *f) { uint64_t x = read32(f); return x | uint64_t(read32(f)) << 32; }
static uint64_t testHostEcho(void *ctx, uint64_t a, uint64_t b) {
    uint64_t delta = ctx ? *static_cast<const uint64_t *>(ctx) : 0;
    return a ^ b ^ delta;
}

static uint64_t testHostMix(void *ctx, uint64_t a, uint64_t b) {
    (void)ctx;
    return (a + b) ^ UINT64_C(0x55aa55aa55aa55aa);
}

static void encodeInstruction(std::vector<uint8_t> &buf, uint8_t op, uint8_t dst,
                              uint8_t a, uint8_t b, uint64_t imm, uint16_t target) {
    uint8_t insn[NMMP_NATIVE_INSTRUCTION_BYTES] = {};
    insn[NMMP_NATIVE_OFFSET_OP] = op;
    insn[NMMP_NATIVE_OFFSET_DST] = dst;
    insn[NMMP_NATIVE_OFFSET_A] = a;
    insn[NMMP_NATIVE_OFFSET_B] = b;
    for (unsigned i = 0; i < 8; ++i) insn[NMMP_NATIVE_OFFSET_IMM + i] = uint8_t(imm >> (i * 8));
    insn[NMMP_NATIVE_OFFSET_TARGET] = uint8_t(target & 0xffu);
    insn[NMMP_NATIVE_OFFSET_TARGET + 1] = uint8_t((target >> 8) & 0xffu);
    buf.insert(buf.end(), insn, insn + sizeof(insn));
}

static void transformNativeCode(std::vector<uint8_t> &buf, uint64_t key) {
    for (size_t i = 0; i < buf.size(); ++i) {
        uint64_t x = key ^ (UINT64_C(0xd6e8feb86659fd93) * NMMP_NATIVE_DOMAIN) ^ (i / 8);
        x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
        x ^= x >> 31;
        buf[i] ^= uint8_t(x >> ((i & 7) * 8));
    }
}

static uint32_t fnvHash(const std::vector<uint8_t> &buf) {
    uint32_t h = UINT32_C(0x811c9dc5);
    for (uint8_t b : buf) { h ^= b; h *= UINT32_C(0x01000193); }
    return h;
}

static void testCallHostContracts() {
    std::vector<uint8_t> code;
    encodeInstruction(code, NMMP_NATIVE_LOAD_INPUT, 2, 0, 0, 0, 0);
    encodeInstruction(code, NMMP_NATIVE_LOAD_INPUT, 3, 1, 0, 0, 0);
    encodeInstruction(code, NMMP_NATIVE_CALL_HOST, 4, 2, 3, 0, 0);
    encodeInstruction(code, NMMP_NATIVE_CALL_HOST, 5, 4, 3, 0, 1);
    encodeInstruction(code, NMMP_NATIVE_MOV, 0, 5, 0, 0, 0);
    encodeInstruction(code, NMMP_NATIVE_CONST, 1, 0, 0, NMMP_NATIVE_SUCCESS_STATUS, 0);
    encodeInstruction(code, NMMP_NATIVE_RETURN, 0, 0, 0, 0, 0);
    const uint64_t key = UINT64_C(0x1122334455667788);
    transformNativeCode(code, key);
    NmmpNativeProgram p = {};
    p.code = code.data();
    p.size = uint32_t(code.size());
    p.key = key;
    for (unsigned op = 0; op < NMMP_NATIVE_OP_COUNT; ++op) p.opcodes[op] = uint8_t(op);
    p.hash = fnvHash(code);

    const uint64_t inputs[2] = {UINT64_C(0x0123456789abcdef), UINT64_C(0xfedcba9876543210)};
    uint64_t output = 999;
    // Missing host table must fail closed before execution.
    assert(!nmmpNativeRun(&p, inputs, 2, &output) && output == 0);

    uint64_t delta = UINT64_C(0x1020304050607080);
    const uint64_t mask = UINT64_C(0x9fb21c651e98df25);
    uintptr_t entries[2] = {
        nmmpNativeMaskHostFn(testHostEcho, mask, 0),
        nmmpNativeMaskHostFn(testHostMix, mask, 1),
    };
    NmmpNativeHostTable hosts = {entries, 2, mask, &delta, 0, 0};
    assert(nmmpNativeRunWithHosts(&p, inputs, 2, &hosts, &output));
    const uint64_t expected0 = inputs[0] ^ inputs[1] ^ delta;
    const uint64_t expected1 = (expected0 + inputs[1]) ^ UINT64_C(0x55aa55aa55aa55aa);
    assert(output == expected1);

    // Insufficient hostCount must fail closed.
    hosts.count = 1;
    output = 999;
    assert(!nmmpNativeRunWithHosts(&p, inputs, 2, &hosts, &output) && output == 0);

    // Code range check rejects entries outside [codeStart, codeEnd).
    hosts.count = 2;
    const uintptr_t addr0 = reinterpret_cast<uintptr_t>(testHostEcho);
    const uintptr_t addr1 = reinterpret_cast<uintptr_t>(testHostMix);
    const uintptr_t lo = addr0 < addr1 ? addr0 : addr1;
    const uintptr_t hi = (addr0 > addr1 ? addr0 : addr1) + 1;
    hosts.codeStart = lo;
    hosts.codeEnd = hi;
    assert(nmmpNativeRunWithHosts(&p, inputs, 2, &hosts, &output) && output == expected1);
    hosts.codeStart = hi;
    hosts.codeEnd = hi + 4096;
    assert(!nmmpNativeRunWithHosts(&p, inputs, 2, &hosts, &output) && output == 0);

    // Null unmasked target must fail closed.
    hosts.codeStart = 0;
    hosts.codeEnd = 0;
    entries[0] = nmmpNativeMaskHostFn(nullptr, mask, 0);
    assert(!nmmpNativeRunWithHosts(&p, inputs, 2, &hosts, &output) && output == 0);
}

int main(int argc, char **argv) {
    uint64_t output = 999;
    assert(!nmmpNativeRun(nullptr, nullptr, 0, &output) && !output);
    assert(!nmmpNativeRun(nullptr, nullptr, 0, nullptr));
    testCallHostContracts();
    if (argc != 2) { puts("NativeVmTest requires generated vector binary"); return 2; }
    FILE *f = fopen(argv[1], "rb"); assert(f);
    uint32_t count = read32(f);
    for (uint32_t n = 0; n < count; ++n) {
        std::string name(read32(f), '\0'); assert(fread(&name[0], 1, name.size(), f) == name.size());
        NmmpNativeProgram program = {};
        std::vector<uint8_t> code(read32(f)); assert(fread(code.data(), 1, code.size(), f) == code.size());
        program.code = code.data(); program.size = code.size(); program.key = read64(f);
        assert(fread(program.opcodes, 1, NMMP_NATIVE_OP_COUNT, f) == NMMP_NATIVE_OP_COUNT);
        program.hash = read32(f);
        std::vector<uint64_t> inputs(read32(f)); for (auto &x : inputs) x = read64(f);
        bool expectedSuccess = read32(f) != 0; uint64_t expectedOutput = read64(f);
        output = 999;
        bool result = nmmpNativeRun(&program, inputs.data(), inputs.size(), &output);
        if (result != expectedSuccess || output != expectedOutput) {
            fprintf(stderr, "Native VM vector mismatch: %s (%u)\n", name.c_str(), n); return 1;
        }
    }
    assert(fgetc(f) == EOF); fclose(f);
    printf("PASS: %u independent Java/native program vectors\n", count);
}
