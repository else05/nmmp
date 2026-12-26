package com.nmmedit.apkprotect.dex2c.converter.instructionrewriter;


import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.nmmedit.apkprotect.dex2c.GeneratorRandom;

import javax.annotation.Nonnull;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Random;

public class RandomInstructionRewriter extends InstructionRewriter {
    private static final Opcode[] IGET_GROUP = {
            Opcode.IGET, Opcode.IGET_WIDE, Opcode.IGET_OBJECT,
            Opcode.IGET_BOOLEAN, Opcode.IGET_BYTE, Opcode.IGET_CHAR, Opcode.IGET_SHORT
    };
    private static final Opcode[] IPUT_GROUP = {
            Opcode.IPUT, Opcode.IPUT_WIDE, Opcode.IPUT_OBJECT,
            Opcode.IPUT_BOOLEAN, Opcode.IPUT_BYTE, Opcode.IPUT_CHAR, Opcode.IPUT_SHORT
    };
    private static final Opcode[] SGET_GROUP = {
            Opcode.SGET, Opcode.SGET_WIDE, Opcode.SGET_OBJECT,
            Opcode.SGET_BOOLEAN, Opcode.SGET_BYTE, Opcode.SGET_CHAR, Opcode.SGET_SHORT
    };
    private static final Opcode[] SPUT_GROUP = {
            Opcode.SPUT, Opcode.SPUT_WIDE, Opcode.SPUT_OBJECT,
            Opcode.SPUT_BOOLEAN, Opcode.SPUT_BYTE, Opcode.SPUT_CHAR, Opcode.SPUT_SHORT
    };

    private final List<Opcode> opcodeList = new ArrayList<>(256);
    private final EnumMap<Opcode, Integer> opcodeMap = new EnumMap<>(Opcode.class);
    private final Random aliasRandom;

    public RandomInstructionRewriter() {
        //虚拟机使用39版本的opcode,所以这里需要使用同样版本
        super(Opcodes.forDexVersion(39));
        final ArrayList<Opcode> randOpcodes = new ArrayList<>();
        for (int i = 0; i < 256; i++) {
            final Opcode opcode = opcodes.getOpcodeByValue(i);
            opcodeList.add(opcode);
            if (opcode != null && opcode != Opcode.NOP) {//只处理dex指令,忽略odex
                randOpcodes.add(opcode);
            }
        }
        //随机opcode
        final Random random = GeneratorRandom.create("opcode");
        for (int i = 1; i < opcodeList.size(); i++) {
            final Opcode opcode = opcodeList.get(i);
            if (opcode != null) {
                final int randIdx = random.nextInt(randOpcodes.size());
                final Opcode remove = randOpcodes.remove(randIdx);
                opcodeList.set(i, remove);
            }
        }


        for (int i = 0; i < opcodeList.size(); i++) {
            final Opcode opcode = opcodeList.get(i);
            if (opcode != null) opcodeMap.put(opcode, i);
        }
        this.aliasRandom = GeneratorRandom.create("field-alias");
    }

    private static Opcode[] fieldAliasGroup(Opcode opcode) {
        switch (opcode) {
            case IGET: case IGET_WIDE: case IGET_OBJECT:
            case IGET_BOOLEAN: case IGET_BYTE: case IGET_CHAR: case IGET_SHORT:
                return IGET_GROUP;
            case IPUT: case IPUT_WIDE: case IPUT_OBJECT:
            case IPUT_BOOLEAN: case IPUT_BYTE: case IPUT_CHAR: case IPUT_SHORT:
                return IPUT_GROUP;
            case SGET: case SGET_WIDE: case SGET_OBJECT:
            case SGET_BOOLEAN: case SGET_BYTE: case SGET_CHAR: case SGET_SHORT:
                return SGET_GROUP;
            case SPUT: case SPUT_WIDE: case SPUT_OBJECT:
            case SPUT_BOOLEAN: case SPUT_BYTE: case SPUT_CHAR: case SPUT_SHORT:
                return SPUT_GROUP;
            default:
                return null;
        }
    }

    @Override
    public int replaceOpcode(Opcode opcode) {
        return opcodeMap.get(opcode);
    }

    @Override
    protected int replaceOpcodeForInstruction(Opcode opcode) {
        final Opcode[] group = fieldAliasGroup(opcode);
        if (group != null) {
            final Opcode chosen = group[aliasRandom.nextInt(group.length)];
            return opcodeMap.get(chosen);
        }
        return replaceOpcode(opcode);
    }

    @Nonnull
    @Override
    protected List<Opcode> getOpcodeList() {
        return opcodeList;
    }
}
