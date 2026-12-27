package com.nmmedit.apkprotect.dex2c;

import java.io.IOException;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;

import static com.nmmedit.apkprotect.dex2c.NativeFormats.*;

/** Build-time generator and Java reference interpreter for the restricted native VM. */
public final class NativeProgram {
    private NativeProgram() {}

    public static final class Program {
        public final byte[] code, opcodes;
        public final long key;
        public final int hash;

        Program(byte[] code, long key, byte[] opcodes, int hash) {
            this.code = code.clone(); this.key = key;
            this.opcodes = opcodes.clone(); this.hash = hash;
        }

        public void writeHeader(Writer writer) throws IOException {
            writer.write("#ifndef NMMP_NATIVE_PROGRAM_CONFIG_H\n#define NMMP_NATIVE_PROGRAM_CONFIG_H\n"
                    + "#include <stdint.h>\n#include \"NativeVm.h\"\n\n");
            writeDefinition(writer, "NMMP_ROOT");
            writer.write("#endif\n");
        }

        void writeDefinition(Writer writer, String prefix) throws IOException {
            writer.write("static const uint8_t " + prefix + "_CODE[] = {\n");
            writer.write(bytes(code));
            writer.write("\n};\nstatic const NmmpNativeProgram " + prefix + "_PROGRAM = {\n");
            writer.write(String.format(Locale.ROOT, "    %s_CODE, %d, UINT64_C(0x%016x),\n    {%s}, UINT32_C(0x%08x)\n};\n",
                    prefix, code.length, key, bytes(opcodes), hash));
        }
    }

    public static void writeConfigHeader(Writer writer, long buildId) throws IOException {
        writer.write("#ifndef NMMP_NATIVE_PROGRAM_CONFIG_H\n#define NMMP_NATIVE_PROGRAM_CONFIG_H\n"
                + "#include <stdint.h>\n#include \"NativeVm.h\"\n\n");
        root(buildId).writeDefinition(writer, "NMMP_ROOT");
        writer.write("\n");
        policy(buildId).writeDefinition(writer, "NMMP_POLICY");
        writer.write("#endif\n");
    }

    public interface HostHandler {
        long call(int slot, long a, long b);
    }

    public static final class Result {
        public final boolean success;
        public final long value;
        private Result(boolean success, long value) { this.success = success; this.value = success ? value : 0; }
    }

    public static final class Instruction {
        final int op, dst, a, b, target;
        final long immediate;
        public Instruction(int op, int dst, int a, int b, long immediate, int target) {
            this.op = op; this.dst = dst; this.a = a; this.b = b;
            this.immediate = immediate; this.target = target;
        }
    }

    public static Program root(long buildId) { return root(buildId, GeneratorRandom.create("native-root", buildId)); }

    public static Program policy(long buildId) { return policy(buildId, GeneratorRandom.create("native-policy", buildId)); }

    /**
     * Polymorphic policy/poison decision program.
     * Inputs: [0]=buildId, [1]=poisonPad, [2]=nonce.
     * Host slots:
     *   slot 0: guard status probe -> (guardDelta ^ salt ^ mix)
     *   slot 1: decision status probe -> (decisionDelta ^ salt ^ mix)
     * Clean output equals poisonPad; any non-zero delta yields a non-zero scramble (value ^ poisonPad != 0).
     */
    static Program policy(long buildId, Random random) {
        byte[] opcodes = randomOpcodes(random);
        int[] registers = randomRegisters(random, 10);
        final int rBuild = registers[0], rExpBuild = registers[1];
        final int rSalt = registers[2], rMix = registers[3];
        final int rRet0 = registers[4], rRet1 = registers[5];
        final int rComb = registers[6], rZero = registers[7];
        final int rPad = registers[8], rTmp = registers[9];
        final int firstSlot = random.nextBoolean() ? 0 : 1;
        final int secondSlot = 1 - firstSlot;
        final long salt0 = random.nextLong(), mix0 = random.nextLong();
        final long salt1 = random.nextLong(), mix1 = random.nextLong();
        final long oddMul = random.nextLong() | 1L;
        long tag = random.nextLong();
        if (tag == 0L) tag = 0x9e3779b97f4a7c15L;
        final long nonZeroTag = tag;
        final boolean reverseBuildLoad = random.nextBoolean();

        int[] order = {0, 1, 2, 3, 4};
        shuffle(order, random);
        // Block sizes: 0=build check(5), 1=host calls+branch(15), 2=clean(3), 3=poison(12), 4=fail(1)
        int[] size = {5, 15, 3, 12, 1};
        int[] offset = new int[5];
        int position = 1;
        for (int block : order) {
            offset[block] = position;
            position += size[block];
        }
        List<Instruction> instructions = new java.util.ArrayList<>();
        instructions.add(new Instruction(JMP, 0, 0, 0, 0, offset[0]));
        for (int block : order) {
            if (block == 0) {
                emitEqualityCheck(instructions, rBuild, rExpBuild, 0, buildId,
                        offset[4], offset[1], reverseBuildLoad);
            } else if (block == 1) {
                instructions.add(new Instruction(CONST, rSalt, 0, 0, salt0, 0));
                instructions.add(new Instruction(CONST, rMix, 0, 0, mix0, 0));
                instructions.add(new Instruction(CALL_HOST, rRet0, rSalt, rMix, 0, firstSlot));
                instructions.add(new Instruction(XOR, rRet0, rRet0, rSalt, 0, 0));
                instructions.add(new Instruction(XOR, rRet0, rRet0, rMix, 0, 0));
                instructions.add(new Instruction(CONST, rSalt, 0, 0, salt1, 0));
                instructions.add(new Instruction(CONST, rMix, 0, 0, mix1, 0));
                instructions.add(new Instruction(CALL_HOST, rRet1, rSalt, rMix, 0, secondSlot));
                instructions.add(new Instruction(XOR, rRet1, rRet1, rSalt, 0, 0));
                instructions.add(new Instruction(XOR, rRet1, rRet1, rMix, 0, 0));
                instructions.add(new Instruction(OR, rComb, rRet0, rRet1, 0, 0));
                instructions.add(new Instruction(CONST, rZero, 0, 0, 0, 0));
                instructions.add(new Instruction(JULT, 0, rZero, rComb, 0, offset[3]));
                instructions.add(new Instruction(JMP, 0, 0, 0, 0, offset[2]));
                instructions.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
            } else if (block == 2) {
                instructions.add(new Instruction(LOAD_INPUT, VALUE_REGISTER, 1, 0, 0, 0));
                instructions.add(new Instruction(CONST, STATUS_REGISTER, 0, 0, SUCCESS_STATUS, 0));
                instructions.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
            } else if (block == 3) {
                final int applyXorPc = offset[3] + 9;
                instructions.add(new Instruction(LOAD_INPUT, rPad, 1, 0, 0, 0));
                instructions.add(new Instruction(LOAD_INPUT, rTmp, 2, 0, 0, 0));
                instructions.add(new Instruction(CONST, rSalt, 0, 0, oddMul, 0));
                instructions.add(new Instruction(MUL, rMix, rComb, rSalt, 0, 0));
                instructions.add(new Instruction(XOR, rTmp, rTmp, rMix, 0, 0));
                instructions.add(new Instruction(CONST, rSalt, 0, 0, nonZeroTag, 0));
                instructions.add(new Instruction(XOR, rTmp, rTmp, rSalt, 0, 0));
                instructions.add(new Instruction(JULT, 0, rZero, rTmp, 0, applyXorPc));
                instructions.add(new Instruction(MOV, rTmp, rSalt, 0, 0, 0));
                instructions.add(new Instruction(XOR, VALUE_REGISTER, rPad, rTmp, 0, 0));
                instructions.add(new Instruction(CONST, STATUS_REGISTER, 0, 0, SUCCESS_STATUS, 0));
                instructions.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
            } else {
                instructions.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
            }
        }
        Program program = assemble(instructions, random.nextLong(), opcodes);
        final long testPad = 0x517cc1b727220a95L;
        final long testNonce = 0x123456789abcdef0L;
        Result clean = run(program, new long[]{buildId, testPad, testNonce}, 2, (slot, a, b) -> a ^ b);
        Result dirty0 = run(program, new long[]{buildId, testPad, testNonce}, 2,
                (slot, a, b) -> (a ^ b) ^ (slot == 0 ? 1L : 0L));
        Result dirty1 = run(program, new long[]{buildId, testPad, testNonce}, 2,
                (slot, a, b) -> (a ^ b) ^ (slot == 1 ? 0x10L : 0L));
        Result patchedZero = run(program, new long[]{buildId, testPad, testNonce}, 2, (slot, a, b) -> 0L);
        if (!clean.success || clean.value != testPad
                || !dirty0.success || (dirty0.value ^ testPad) == 0L
                || !dirty1.success || (dirty1.value ^ testPad) == 0L
                || !patchedZero.success || (patchedZero.value ^ testPad) == 0L
                || run(program, new long[]{buildId ^ 1L, testPad, testNonce}, 2, (slot, a, b) -> a ^ b).success
                || run(program, new long[]{buildId, testPad, testNonce}).success) {
            throw new IllegalStateException("Native policy program failed reference verification");
        }
        return program;
    }

    static Program root(long buildId, Random random) {
        byte[] opcodes = randomOpcodes(random);
        int[] registers = randomRegisters(random, 8);
        int valueTemplate = random.nextInt(3);
        int firstCheck = random.nextBoolean() ? 0 : 1;
        int secondCheck = 1 - firstCheck;
        int[] order = {0, 1, 2, 3};
        shuffle(order, random);
        int[] size = {5, 5, successSize(valueTemplate), 1};
        int[] offset = new int[4];
        int position = 1;
        for (int block : order) {
            offset[block] = position;
            position += size[block];
        }
        List<Instruction> instructions = new java.util.ArrayList<>();
        instructions.add(new Instruction(JMP, 0, 0, 0, 0, offset[firstCheck]));
        for (int block : order) {
            if (block == 0) {
                emitEqualityCheck(instructions, registers[0], registers[1], 0, 1,
                        offset[3], offset[block == firstCheck ? secondCheck : 2], random.nextBoolean());
            } else if (block == 1) {
                emitEqualityCheck(instructions, registers[2], registers[3], 3, buildId,
                        offset[3], offset[block == firstCheck ? secondCheck : 2], random.nextBoolean());
            } else if (block == 2) {
                emitSuccess(instructions, registers, valueTemplate);
            } else {
                instructions.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
            }
        }
        Program program = assemble(instructions, random.nextLong(), opcodes);
        Result check = run(program, new long[]{1, 0x0123456789abcdefL, 0xfedcba9876543210L, buildId});
        if (!check.success || check.value != -1L
                || run(program, new long[]{0, 0, 0, buildId}).success
                || run(program, new long[]{1, 0, 0, buildId ^ 1}).success)
            throw new IllegalStateException("Native root program failed reference verification");
        return program;
    }

    private static int[] randomRegisters(Random random, int count) {
        int[] available = new int[REGISTERS - 2];
        for (int i = 0; i < available.length; ++i) available[i] = i + 2;
        for (int i = available.length - 1; i > 0; --i) {
            int j = random.nextInt(i + 1);
            int value = available[i]; available[i] = available[j]; available[j] = value;
        }
        return Arrays.copyOf(available, count);
    }

    private static void shuffle(int[] values, Random random) {
        for (int i = values.length - 1; i > 0; --i) {
            int j = random.nextInt(i + 1);
            int value = values[i]; values[i] = values[j]; values[j] = value;
        }
    }

    private static void emitEqualityCheck(List<Instruction> output,
                                          int valueRegister,
                                          int expectedRegister,
                                          int input,
                                          long expected,
                                          int failure,
                                          int next,
                                          boolean reverseLoads) {
        Instruction load = new Instruction(LOAD_INPUT, valueRegister, input, 0, 0, 0);
        Instruction constant = new Instruction(CONST, expectedRegister, 0, 0, expected, 0);
        if (reverseLoads) { output.add(constant); output.add(load); }
        else { output.add(load); output.add(constant); }
        output.add(new Instruction(JULT, 0, valueRegister, expectedRegister, 0, failure));
        output.add(new Instruction(JULT, 0, expectedRegister, valueRegister, 0, failure));
        output.add(new Instruction(JMP, 0, 0, 0, 0, next));
    }

    private static int successSize(int template) {
        return template == 0 ? 5 : template == 1 ? 7 : 9;
    }

    private static void emitSuccess(List<Instruction> output, int[] registers, int template) {
        final int left = registers[4], right = registers[5];
        output.add(new Instruction(LOAD_INPUT, left, 1, 0, 0, 0));
        output.add(new Instruction(LOAD_INPUT, right, 2, 0, 0, 0));
        if (template == 0) {
            output.add(new Instruction(XOR, VALUE_REGISTER, left, right, 0, 0));
        } else if (template == 1) {
            output.add(new Instruction(OR, registers[6], left, right, 0, 0));
            output.add(new Instruction(AND, registers[7], left, right, 0, 0));
            output.add(new Instruction(SUB, VALUE_REGISTER, registers[6], registers[7], 0, 0));
        } else {
            output.add(new Instruction(ADD, registers[6], left, right, 0, 0));
            output.add(new Instruction(AND, registers[7], left, right, 0, 0));
            output.add(new Instruction(CONST, left, 0, 0, 1, 0));
            output.add(new Instruction(SHL, registers[7], registers[7], left, 0, 0));
            output.add(new Instruction(SUB, VALUE_REGISTER, registers[6], registers[7], 0, 0));
        }
        output.add(new Instruction(CONST, STATUS_REGISTER, 0, 0, SUCCESS_STATUS, 0));
        output.add(new Instruction(RETURN, 0, 0, 0, 0, 0));
    }

    static byte[] randomOpcodes(Random random) {
        byte[] bytes = new byte[256];
        for (int i = 0; i < bytes.length; ++i) bytes[i] = (byte)i;
        for (int i = bytes.length - 1; i > 0; --i) {
            int j = random.nextInt(i + 1);
            byte value = bytes[i]; bytes[i] = bytes[j]; bytes[j] = value;
        }
        return Arrays.copyOf(bytes, OP_COUNT);
    }

    public static Program assemble(List<Instruction> instructions, long key, byte[] opcodes) {
        if (instructions.isEmpty() || instructions.size() > MAX_INSTRUCTIONS || opcodes.length != OP_COUNT)
            throw new IllegalArgumentException("Invalid native program dimensions");
        ByteBuffer plain = ByteBuffer.allocate(instructions.size() * INSTRUCTION_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        for (Instruction i : instructions) {
            if (i.op < 0 || i.op >= OP_COUNT || i.dst < 0 || i.dst > 255 || i.a < 0 || i.a > 255
                    || i.b < 0 || i.b > 255 || i.target < 0 || i.target > 65535)
                throw new IllegalArgumentException("Native instruction field does not fit format");
            plain.put(opcodes[i.op]).put((byte)i.dst).put((byte)i.a).put((byte)i.b);
            plain.putLong(i.immediate).putShort((short)i.target).putShort((short)0);
        }
        byte[] encoded = new MethodCodec(key).transform(plain.array(), 0, DOMAIN);
        Arrays.fill(plain.array(), (byte)0);
        return new Program(encoded, key, opcodes, MethodCodec.hash(encoded));
    }

    public static Result run(Program program, long[] inputs) {
        return run(program, inputs, 0, null);
    }

    public static Result run(Program program, long[] inputs, int hostCount, HostHandler host) {
        Result failure = new Result(false, 0);
        if (program == null || inputs == null || inputs.length > REGISTERS
                || hostCount < 0 || hostCount > MAX_HOSTS || (hostCount > 0 && host == null)
                || program.code.length == 0 || program.code.length % INSTRUCTION_BYTES != 0
                || program.code.length / INSTRUCTION_BYTES > MAX_INSTRUCTIONS
                || program.opcodes.length != OP_COUNT || MethodCodec.hash(program.code) != program.hash) return failure;
        int[] semantics = new int[256];
        Arrays.fill(semantics, -1);
        for (int i = 0; i < OP_COUNT; ++i) {
            int stored = program.opcodes[i] & 255;
            if (semantics[stored] != -1) return failure;
            semantics[stored] = i;
        }
        byte[] instruction = new byte[INSTRUCTION_BYTES];
        long[] registers = new long[REGISTERS];
        int count = program.code.length / INSTRUCTION_BYTES;
        try {
            // Validate even unreachable instructions, without retaining decoded instructions.
            for (int pc = 0; pc < count; ++pc) {
                decode(program, pc, instruction);
                if (!valid(instruction, semantics[instruction[OFFSET_OP] & 255], count, inputs.length, hostCount)) return failure;
            }
            int pc = 0;
            for (int steps = 0; steps < MAX_STEPS; ++steps) {
                if (pc < 0 || pc >= count) return failure;
                decode(program, pc, instruction);
                int op = semantics[instruction[OFFSET_OP] & 255];
                int dst = instruction[OFFSET_DST] & 255, a = instruction[OFFSET_A] & 255, b = instruction[OFFSET_B] & 255;
                int next = pc + 1;
                switch (op) {
                    case LOAD_INPUT: registers[dst] = inputs[a]; break;
                    case CONST: registers[dst] = immediate(instruction); break;
                    case MOV: registers[dst] = registers[a]; break;
                    case XOR: registers[dst] = registers[a] ^ registers[b]; break;
                    case AND: registers[dst] = registers[a] & registers[b]; break;
                    case OR: registers[dst] = registers[a] | registers[b]; break;
                    case ADD: registers[dst] = registers[a] + registers[b]; break;
                    case SUB: registers[dst] = registers[a] - registers[b]; break;
                    case MUL: registers[dst] = registers[a] * registers[b]; break;
                    case SHL:
                    case SHR:
                        if (Long.compareUnsigned(registers[b], 63) > 0) return failure;
                        registers[dst] = op == SHL ? registers[a] << registers[b] : registers[a] >>> registers[b];
                        break;
                    case JULT: if (Long.compareUnsigned(registers[a], registers[b]) < 0) next = target(instruction); break;
                    case JMP: next = target(instruction); break;
                    case CALL_HOST: registers[dst] = host.call(target(instruction), registers[a], registers[b]); break;
                    case RETURN: return new Result(registers[STATUS_REGISTER] == SUCCESS_STATUS, registers[VALUE_REGISTER]);
                    default: return failure;
                }
                pc = next;
            }
            return failure;
        } finally {
            Arrays.fill(instruction, (byte)0);
            Arrays.fill(registers, 0);
        }
    }

    private static boolean valid(byte[] i, int op, int count, int inputs, int hostCount) {
        int mask = NativeFormats.usedFields(op);
        if (mask < 0 || i[OFFSET_RESERVED] != 0 || i[OFFSET_RESERVED + 1] != 0) return false;
        int dst = i[OFFSET_DST] & 255, a = i[OFFSET_A] & 255, b = i[OFFSET_B] & 255;
        if ((mask & USES_DST) == 0 ? dst != 0 : dst >= REGISTERS) return false;
        if ((mask & USES_A) == 0 ? a != 0 : a >= (op == LOAD_INPUT ? inputs : REGISTERS)) return false;
        if ((mask & USES_B) == 0 ? b != 0 : b >= REGISTERS) return false;
        if ((mask & USES_IMM) == 0 && immediate(i) != 0) return false;
        if ((mask & USES_TARGET) == 0) return target(i) == 0;
        return op == CALL_HOST ? target(i) < hostCount : target(i) < count;
    }

    private static long immediate(byte[] bytes) {
        long value = 0;
        for (int b = 0; b < 8; ++b) value |= (bytes[OFFSET_IMM + b] & 255L) << (8 * b);
        return value;
    }

    private static int target(byte[] bytes) {
        return (bytes[OFFSET_TARGET] & 255) | ((bytes[OFFSET_TARGET + 1] & 255) << 8);
    }

    private static void decode(Program program, int pc, byte[] out) {
        for (int byteIndex = 0; byteIndex < INSTRUCTION_BYTES; ++byteIndex) {
            int position = pc * INSTRUCTION_BYTES + byteIndex;
            long key = program.key ^ (long)DOMAIN * 0xd6e8feb86659fd93L ^ (position / 8);
            key = (key ^ (key >>> 30)) * 0xbf58476d1ce4e5b9L;
            key = (key ^ (key >>> 27)) * 0x94d049bb133111ebL;
            key ^= key >>> 31;
            out[byteIndex] = (byte)(program.code[position] ^ (byte)(key >>> ((position & 7) * 8)));
        }
    }

    private static String bytes(byte[] data) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < data.length; ++i) {
            if (i != 0) result.append(", ");
            if (i != 0 && i % INSTRUCTION_BYTES == 0) result.append('\n');
            result.append(String.format(Locale.ROOT, "0x%02x", data[i] & 255));
        }
        return result.toString();
    }
}
