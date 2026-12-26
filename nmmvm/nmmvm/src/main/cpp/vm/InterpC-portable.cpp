#include "VmReader.h"
#include "VmDecodedState.h"
//
// Created by mao on 20-7-28.
//

#include <cstring>
#include <cmath>
#include <jni.h>
#include "DexOpcodes.h"
#include "ScopedLocalRef.h"
#include "Exception.h"
#include "Interp.h"
#include "vm.h"
#include "JNIWrapper.h"
#include "GlobalCache.h"





/*
 * If enabled, log instructions as we execute them.
 */
#if defined(NMMP_DIAGNOSTICS) && NMMP_DIAGNOSTICS && defined(LOG_INSTR)

void dvmDumpRegs(const jmethodID method, const u4 *framePtr, bool inOnly) {

}

# define ILOGD(...) ILOG(LOG_DEBUG, __VA_ARGS__)
# define ILOGV(...) ILOG(LOG_VERBOSE, __VA_ARGS__)
# define ILOG(_level, ...) do {                                             \
        char debugStrBuf[128];                                              \
        snprintf(debugStrBuf, sizeof(debugStrBuf), __VA_ARGS__);            \
        ALOG(_level, LOG_TAG"i", "####%s", debugStrBuf);                    \
    } while(false)

void dvmDumpRegs(const jmethodID method, const u4 *framePtr, bool inOnly);

# define DUMP_REGS(_meth, _frame, _inOnly) dvmDumpRegs(_meth, _frame, _inOnly)
static const char kSpacing[] = "            ";
#else
# define ILOGD(...) ((void)0)
# define ILOGV(...) ((void)0)
# define DUMP_REGS(_meth, _frame, _inOnly) ((void)0)
#endif


#define RINDEX(_idx, _width) ({ uint32_t index = (_idx); \
    if (hasReader && (index >= regCap || (_width) > regCap - index)) { \
        goto readerFailed; } \
    index; })
#define GET_REGISTER_FLAGS(_idx)           ((u1)fp_flags[RINDEX(_idx, 1)])
#define SET_REGISTER_FLAGS(_idx, _val)     (fp_flags[RINDEX(_idx, 1)] =(u1) (_val))


#define GET_REGISTER_AS_OBJECT(_idx) ({ uint32_t reg_src = RINDEX(_idx, 1); \
    if (hasReader && !fp_flags[reg_src] && fp[reg_src] != 0) goto readerFailed; \
    (jobject)fp[reg_src]; })

#define DELETE_LOCAL_REF_CHECKED(_checked_idx) do {             \
    if (fp_flags[_checked_idx]) {                               \
        wrapper->DeleteLocalRef(env, (jobject)fp[_checked_idx]);\
    }                                                           \
} while (false)

#define SET_REGISTER_AS_OBJECT(_idx, _val) do { \
    uint32_t reg_dst = RINDEX(_idx, 1); \
    jobject reg_value = (_val); \
    DELETE_LOCAL_REF_CHECKED(reg_dst); \
    fp[reg_dst] = (regptr_t)reg_value; \
    fp_flags[reg_dst] = 1; \
} while (false)


#define GET_REGISTER(_idx)                 ((u4)fp[RINDEX(_idx, 1)])

#define SET_REGISTER(_idx, _val) do { \
    uint32_t reg_dst = RINDEX(_idx, 1); \
    u4 reg_value = (_val); \
    DELETE_LOCAL_REF_CHECKED(reg_dst); \
    fp[reg_dst] = reg_value; \
    fp_flags[reg_dst] = 0; \
} while (false)


#define GET_REGISTER_INT(_idx)             ((s4)GET_REGISTER(_idx))

#define SET_REGISTER_INT(_idx, _val)        SET_REGISTER(_idx, (s4)(_val));

#define GET_REGISTER_FLOAT(_idx) ({ \
    float reg_fval = 0.0f; \
    u4 reg_raw = (u4)fp[RINDEX(_idx, 1)]; \
    std::memcpy(&reg_fval, &reg_raw, sizeof(float)); \
    reg_fval; \
})

#define SET_REGISTER_FLOAT(_idx, _val) do { \
    uint32_t reg_dst = RINDEX(_idx, 1); \
    float reg_value = (_val); \
    u4 reg_raw = 0; \
    std::memcpy(&reg_raw, &reg_value, sizeof(float)); \
    DELETE_LOCAL_REF_CHECKED(reg_dst); \
    fp[reg_dst] = reg_raw; \
    fp_flags[reg_dst] = 0; \
} while (false)


//#ifdef _LP64

#define GET_REGISTER_WIDE(_idx)            ((s8)fp[RINDEX(_idx, 2)])

#define SET_REGISTER_WIDE(_idx, _val) do { \
    uint32_t reg_dst = RINDEX(_idx, 2); \
    s8 reg_value = (_val); \
    DELETE_LOCAL_REF_CHECKED(reg_dst); \
    DELETE_LOCAL_REF_CHECKED(reg_dst + 1); \
    fp[reg_dst] = reg_value; \
    fp_flags[reg_dst] = 0; \
    fp_flags[reg_dst + 1] = 0; \
} while (false)

#define GET_REGISTER_DOUBLE(_idx) ({ \
    double reg_dval = 0.0; \
    u8 reg_raw = (u8)fp[RINDEX(_idx, 2)]; \
    std::memcpy(&reg_dval, &reg_raw, sizeof(double)); \
    reg_dval; \
})

#define SET_REGISTER_DOUBLE(_idx, _val) do { \
    uint32_t reg_dst = RINDEX(_idx, 2); \
    double reg_value = (_val); \
    u8 reg_raw = 0; \
    std::memcpy(&reg_raw, &reg_value, sizeof(double)); \
    DELETE_LOCAL_REF_CHECKED(reg_dst); \
    DELETE_LOCAL_REF_CHECKED(reg_dst + 1); \
    fp[reg_dst] = reg_raw; \
    fp_flags[reg_dst] = 0; \
    fp_flags[reg_dst + 1] = 0; \
} while (false)
/*
 * Get 16 bits from the specified offset of the program counter.  We always
 * want to load 16 bits at a time from the instruction stream -- it's more
 * efficient than 8 and won't have the alignment problems that 32 might.
 *
 * Assumes existence of "const u2* pc".
 */
#if defined(NMMP_TEST_DECODE_WIPE)
#define READ_CHECK(_expr) ({ u2 word = (_expr); \
    if (reader.failed()) { nmmpWipeDecoded(&word, sizeof(word)); goto readerFailed; } \
    nmmpTakeDecodedWord(&word); })
#else
#define READ_CHECK(_expr) ({ u2 word = (_expr); \
    if (reader.failed()) goto readerFailed; \
    nmmpTakeDecodedWordValue(word); })
#endif
#define FETCH(_offset) READ_CHECK((_offset) == 0 ? reader.instruction(pc) : reader.operand(pc, (_offset)))
#define FETCH_NEXT(_offset) READ_CHECK(reader.instruction(int64_t(pc) + (_offset)))

/*
 * Extract instruction byte from 16-bit fetch (_inst is a u2).
 */
#define INST_INST(_inst)    ((_inst) & 0xff)

/*
 * Replace the opcode (used when handling breakpoints).  _opcode is a u1.
 */
#define INST_REPLACE_OP(_inst, _opcode) (((_inst) & 0xff00) | _opcode)

/*
 * Extract the "vA, vB" 4-bit registers from the instruction word (_inst is u2).
 */
#define INST_A(_inst)       (((_inst) >> 8) & 0x0f)
#define INST_B(_inst)       ((_inst) >> 12)

/*
 * Get the 8-bit "vAA" 8-bit register index from the instruction word.
 * (_inst is u2)
 */
#define INST_AA(_inst)      ((_inst) >> 8)



/*
 * Adjust the program counter.  "_offset" is a signed int, in 16-bit units.
 *
 * Assumes the existence of "const u2* pc" and "const u2* insns".
 *
 * We don't advance the program counter until we finish an instruction or
 * branch, because we do want to have to unroll the PC if there's an
 * exception.
 */

# define ADJUST_PC(_offset) do {                                            \
        if (!reader.target(int64_t(pc) + int64_t(_offset))) goto readerFailed; \
        pc = uint32_t(int64_t(pc) + int64_t(_offset));                                                      \
} while (false)


/* File: portable/stubdefs.cpp */
/*
 * In the C mterp stubs, "goto" is a function call followed immediately
 * by a return.
 */

#define GOTO_TARGET(_target, ...) _target:

#define GOTO_TARGET_END



/*
 * Instruction framing.  For a switch-oriented implementation this is
 * case/break, for a threaded implementation it's a goto label and an
 * instruction fetch/computed goto.
 *
 * Assumes the existence of "const u2* pc" and (for threaded operation)
 * "u2 inst".
 */
# define H(_op)             &&op_##_op
# define HANDLE_OPCODE(_op) op_##_op:
#if defined(NMMP_TEST_DECODE_WIPE)
# define FINISH(_offset) {                                                  \
        ADJUST_PC(_offset);                                                 \
        inst = FETCH(0);                                                    \
        goto *handlerTable[INST_INST(inst)];                                \
    }
# define FINISH_INVOKE(_offset, _retCh) {                                   \
        ADJUST_PC(_offset);                                                 \
        inst = FETCH(0);                                                    \
        if ((_retCh) == 'L' && retval.l != NULL                             \
                && INST_INST(inst) != OP_MOVE_RESULT_OBJECT) {              \
            wrapper->DeleteLocalRef(env, retval.l);                         \
            retval.l = NULL;                                                \
        }                                                                   \
        goto *handlerTable[INST_INST(inst)];                                \
    }
#else
# define FINISH(_offset) {                                                  \
        const int64_t nextPc = int64_t(pc) + int64_t(_offset);              \
        if (!reader.fetchAt(nextPc, &inst)) goto readerFailed;              \
        pc = uint32_t(nextPc);                                              \
        goto *handlerTable[INST_INST(inst)];                                \
    }
# define FINISH_INVOKE(_offset, _retCh) {                                   \
        const int64_t nextPc = int64_t(pc) + int64_t(_offset);              \
        if (!reader.fetchAt(nextPc, &inst)) goto readerFailed;              \
        pc = uint32_t(nextPc);                                              \
        if ((_retCh) == 'L' && retval.l != NULL                             \
                && INST_INST(inst) != OP_MOVE_RESULT_OBJECT) {              \
            wrapper->DeleteLocalRef(env, retval.l);                         \
            retval.l = NULL;                                                \
        }                                                                   \
        goto *handlerTable[INST_INST(inst)];                                \
    }
#endif
# define FINISH_BKPT(_opcode) {                                             \
        goto *handlerTable[_opcode];                                        \
    }

#define OP_END

/*
 * The "goto" targets just turn into goto statements.  The "arguments" are
 * passed through local variables.
 */

#define GOTO_exceptionThrown() goto exceptionThrown;

#define GOTO_returnFromMethod() goto returnFromMethod;

#define GOTO_invoke(_target, _methodCallRange)                              \
    do {                                                                    \
        methodCallRange = _methodCallRange;                                 \
        goto _target;                                                       \
    } while(false)


#define GOTO_bail() goto bail;


/*
 * Periodically check for thread suspension.
 *
 * While we're at it, see if a debugger has attached or the profiler has
 * started.  If so, switch to a different "goto" table.
 */
#define PERIODIC_CHECKS(_pcadj) ((void)0)


/*
 * ===========================================================================
 *
 * What follows are opcode definitions shared between multiple opcodes with
 * minor substitutions handled by the C pre-processor.  These should probably
 * use the mterp substitution mechanism instead, with the code here moved
 * into common fragment files (like the asm "binop.S"), although it's hard
 * to give up the C preprocessor in favor of the much simpler text subst.
 *
 * ===========================================================================
 */

#define HANDLE_NUMCONV(_opcode, _opname, _fromtype, _totype)                \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s v%d,v%d", (_opname), vdst, vsrc1);                       \
        SET_REGISTER##_totype(vdst,                                         \
            GET_REGISTER##_fromtype(vsrc1));                                \
        FINISH(1);

#define HANDLE_FLOAT_TO_INT(_opcode, _opname, _fromvtype, _fromrtype, \
        _tovtype, _tortype)                                                 \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
    {                                                                       \
        /* spec defines specific handling for +/- inf and NaN values */     \
        _fromvtype val;                                                     \
        _tovtype intMin, intMax, result;                                    \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s v%d,v%d", (_opname), vdst, vsrc1);                       \
        val = GET_REGISTER##_fromrtype(vsrc1);                              \
        intMin = static_cast<_tovtype>(                                     \
                UINT64_C(1) << (sizeof(_tovtype) * 8 - 1));                 \
        intMax = ~intMin;                                                   \
        if (val != val)             /* NaN */                               \
            result = 0;                                                     \
        else if (val >= static_cast<_fromvtype>(intMax)) /* +inf/overflow */\
            result = intMax;                                                \
        else if (val <= static_cast<_fromvtype>(intMin)) /* -inf/overflow */\
            result = intMin;                                                \
        else                                                                \
            result = static_cast<_tovtype>(val);                            \
        SET_REGISTER##_tortype(vdst, result);                               \
    }                                                                       \
    FINISH(1);

#define HANDLE_INT_TO_SMALL(_opcode, _opname, _type)                        \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|int-to-%s v%d,v%d", (_opname), vdst, vsrc1);                \
        SET_REGISTER(vdst, (_type) GET_REGISTER(vsrc1));                    \
        FINISH(1);

/* NOTE: the comparison result is always a signed 4-byte integer */
#define HANDLE_OP_CMPX(_opcode, _opname, _varType, _type, _nanVal)          \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        int result;                                                         \
        u2 &regs = decoded.regs;                                                            \
        _varType val1, val2;                                                \
        vdst = INST_AA(inst);                                               \
        regs = FETCH(1);                                                    \
        vsrc1 = regs & 0xff;                                                \
        vsrc2 = regs >> 8;                                                  \
        ILOGV("|cmp%s v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);         \
        val1 = GET_REGISTER##_type(vsrc1);                                  \
        val2 = GET_REGISTER##_type(vsrc2);                                  \
        if (val1 == val2)                                                   \
            result = 0;                                                     \
        else if (val1 < val2)                                               \
            result = -1;                                                    \
        else if (val1 > val2)                                               \
            result = 1;                                                     \
        else                                                                \
            result = (_nanVal);                                             \
        ILOGV("+ result=%d", result);                                       \
        SET_REGISTER(vdst, result);                                         \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_IF_XX(_opcode, _opname, _cmp)                             \
    HANDLE_OPCODE(_opcode /*vA, vB, +CCCC*/)                                \
        vsrc1 = INST_A(inst);                                               \
        vsrc2 = INST_B(inst);                                               \
        if ((s4) GET_REGISTER(vsrc1) _cmp (s4) GET_REGISTER(vsrc2)) {       \
            int &branchOffset = decoded.branchOffset; branchOffset = (s2)FETCH(1);    /* sign-extended */         \
            ILOGV("|if-%s v%d,v%d,+0x%04x", (_opname), vsrc1, vsrc2,        \
                branchOffset);                                              \
            ILOGV("> branch taken");                                        \
            if (branchOffset < 0)                                           \
                PERIODIC_CHECKS(branchOffset);                              \
            FINISH(branchOffset);                                           \
        } else {                                                            \
            ILOGV("|if-%s v%d,v%d,-", (_opname), vsrc1, vsrc2);             \
            FINISH(2);                                                      \
        }

#define HANDLE_OP_IF_XXZ(_opcode, _opname, _cmp)                            \
    HANDLE_OPCODE(_opcode /*vAA, +BBBB*/)                                   \
        vsrc1 = INST_AA(inst);                                              \
        if ((GET_REGISTER_FLAGS(vsrc1)                                      \
                ? (GET_REGISTER_AS_OBJECT(vsrc1) != NULL ? 1 : 0)           \
                : (s4) GET_REGISTER(vsrc1)) _cmp 0) {                       \
            int &branchOffset = decoded.branchOffset; branchOffset = (s2)FETCH(1);    /* sign-extended */         \
            ILOGV("|if-%s v%d,+0x%04x", (_opname), vsrc1, branchOffset);    \
            ILOGV("> branch taken");                                        \
            if (branchOffset < 0)                                           \
                PERIODIC_CHECKS(branchOffset);                              \
            FINISH(branchOffset);                                           \
        } else {                                                            \
            ILOGV("|if-%s v%d,-", (_opname), vsrc1);                        \
            FINISH(2);                                                      \
        }

#define HANDLE_UNOP(_opcode, _opname, _pfx, _sfx, _type)                    \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s v%d,v%d", (_opname), vdst, vsrc1);                       \
        SET_REGISTER##_type(vdst, _pfx GET_REGISTER##_type(vsrc1) _sfx);    \
        FINISH(1);

#define HANDLE_OP_X_INT(_opcode, _opname, _op, _chkdiv)                     \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-int v%d,v%d", (_opname), vdst, vsrc1);                   \
        if (_chkdiv != 0) {                                                 \
            s4 firstVal, secondVal, result;                                 \
            firstVal = GET_REGISTER(vsrc1);                                 \
            secondVal = GET_REGISTER(vsrc2);                                \
            if (secondVal == 0) {                                           \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u4)firstVal == 0x80000000 && secondVal == -1) {            \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op secondVal;                            \
            }                                                               \
            SET_REGISTER(vdst, result);                                     \
        } else {                                                            \
            /* non-div/rem case */                                          \
            SET_REGISTER(vdst,                                              \
                (s4) GET_REGISTER(vsrc1) _op (s4) GET_REGISTER(vsrc2));     \
        }                                                                   \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_SHX_INT(_opcode, _opname, _cast, _op)                     \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-int v%d,v%d", (_opname), vdst, vsrc1);                   \
        SET_REGISTER(vdst,                                                  \
            _cast GET_REGISTER(vsrc1) _op (GET_REGISTER(vsrc2) & 0x1f));    \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_X_INT_LIT16(_opcode, _opname, _op, _chkdiv)               \
    HANDLE_OPCODE(_opcode /*vA, vB, #+CCCC*/)                               \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        vsrc2 = FETCH(1);                                                   \
        ILOGV("|%s-int/lit16 v%d,v%d,#+0x%04x",                             \
            (_opname), vdst, vsrc1, vsrc2);                                 \
        if (_chkdiv != 0) {                                                 \
            s4 firstVal, result;                                            \
            firstVal = GET_REGISTER(vsrc1);                                 \
            if ((s2) vsrc2 == 0) {                                          \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u4)firstVal == 0x80000000 && ((s2) vsrc2) == -1) {         \
                /* won't generate /lit16 instr for this; check anyway */    \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op (s2) vsrc2;                           \
            }                                                               \
            SET_REGISTER(vdst, result);                                     \
        } else {                                                            \
            /* non-div/rem case */                                          \
            SET_REGISTER(vdst, GET_REGISTER(vsrc1) _op (s2) vsrc2);         \
        }                                                                   \
        FINISH(2);

#define HANDLE_OP_X_INT_LIT8(_opcode, _opname, _op, _chkdiv)                \
    HANDLE_OPCODE(_opcode /*vAA, vBB, #+CC*/)                               \
    {                                                                       \
        u2 &litInfo = decoded.litInfo;                                                         \
        vdst = INST_AA(inst);                                               \
        litInfo = FETCH(1);                                                 \
        vsrc1 = litInfo & 0xff;                                             \
        vsrc2 = litInfo >> 8;       /* constant */                          \
        ILOGV("|%s-int/lit8 v%d,v%d,#+0x%02x",                              \
            (_opname), vdst, vsrc1, vsrc2);                                 \
        if (_chkdiv != 0) {                                                 \
            s4 firstVal, result;                                            \
            firstVal = GET_REGISTER(vsrc1);                                 \
            if ((s1) vsrc2 == 0) {                                          \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u4)firstVal == 0x80000000 && ((s1) vsrc2) == -1) {         \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op ((s1) vsrc2);                         \
            }                                                               \
            SET_REGISTER(vdst, result);                                     \
        } else {                                                            \
            SET_REGISTER(vdst,                                              \
                (s4) GET_REGISTER(vsrc1) _op (s1) vsrc2);                   \
        }                                                                   \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_SHX_INT_LIT8(_opcode, _opname, _cast, _op)                \
    HANDLE_OPCODE(_opcode /*vAA, vBB, #+CC*/)                               \
    {                                                                       \
        u2 &litInfo = decoded.litInfo;                                                         \
        vdst = INST_AA(inst);                                               \
        litInfo = FETCH(1);                                                 \
        vsrc1 = litInfo & 0xff;                                             \
        vsrc2 = litInfo >> 8;       /* constant */                          \
        ILOGV("|%s-int/lit8 v%d,v%d,#+0x%02x",                              \
            (_opname), vdst, vsrc1, vsrc2);                                 \
        SET_REGISTER(vdst,                                                  \
            _cast GET_REGISTER(vsrc1) _op (vsrc2 & 0x1f));                  \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_X_INT_2ADDR(_opcode, _opname, _op, _chkdiv)               \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-int-2addr v%d,v%d", (_opname), vdst, vsrc1);             \
        if (_chkdiv != 0) {                                                 \
            s4 firstVal, secondVal, result;                                 \
            firstVal = GET_REGISTER(vdst);                                  \
            secondVal = GET_REGISTER(vsrc1);                                \
            if (secondVal == 0) {                                           \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u4)firstVal == 0x80000000 && secondVal == -1) {            \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op secondVal;                            \
            }                                                               \
            SET_REGISTER(vdst, result);                                     \
        } else {                                                            \
            SET_REGISTER(vdst,                                              \
                (s4) GET_REGISTER(vdst) _op (s4) GET_REGISTER(vsrc1));      \
        }                                                                   \
        FINISH(1);

#define HANDLE_OP_SHX_INT_2ADDR(_opcode, _opname, _cast, _op)               \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-int-2addr v%d,v%d", (_opname), vdst, vsrc1);             \
        SET_REGISTER(vdst,                                                  \
            _cast GET_REGISTER(vdst) _op (GET_REGISTER(vsrc1) & 0x1f));     \
        FINISH(1);

#define HANDLE_OP_X_LONG(_opcode, _opname, _op, _chkdiv)                    \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-long v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);       \
        if (_chkdiv != 0) {                                                 \
            s8 firstVal, secondVal, result;                                 \
            firstVal = GET_REGISTER_WIDE(vsrc1);                            \
            secondVal = GET_REGISTER_WIDE(vsrc2);                           \
            if (secondVal == 0LL) {                                         \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u8)firstVal == 0x8000000000000000ULL &&                    \
                secondVal == -1LL)                                          \
            {                                                               \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op secondVal;                            \
            }                                                               \
            SET_REGISTER_WIDE(vdst, result);                                \
        } else {                                                            \
            SET_REGISTER_WIDE(vdst,                                         \
                (s8) GET_REGISTER_WIDE(vsrc1) _op (s8) GET_REGISTER_WIDE(vsrc2)); \
        }                                                                   \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_SHX_LONG(_opcode, _opname, _cast, _op)                    \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-long v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);       \
        SET_REGISTER_WIDE(vdst,                                             \
            _cast GET_REGISTER_WIDE(vsrc1) _op (GET_REGISTER(vsrc2) & 0x3f)); \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_X_LONG_2ADDR(_opcode, _opname, _op, _chkdiv)              \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-long-2addr v%d,v%d", (_opname), vdst, vsrc1);            \
        if (_chkdiv != 0) {                                                 \
            s8 firstVal, secondVal, result;                                 \
            firstVal = GET_REGISTER_WIDE(vdst);                             \
            secondVal = GET_REGISTER_WIDE(vsrc1);                           \
            if (secondVal == 0LL) {                                         \
                dvmThrowArithmeticException(env,"divide by zero");          \
                GOTO_exceptionThrown();                                     \
            }                                                               \
            if ((u8)firstVal == 0x8000000000000000ULL &&                    \
                secondVal == -1LL)                                          \
            {                                                               \
                if (_chkdiv == 1)                                           \
                    result = firstVal;  /* division */                      \
                else                                                        \
                    result = 0;         /* remainder */                     \
            } else {                                                        \
                result = firstVal _op secondVal;                            \
            }                                                               \
            SET_REGISTER_WIDE(vdst, result);                                \
        } else {                                                            \
            SET_REGISTER_WIDE(vdst,                                         \
                (s8) GET_REGISTER_WIDE(vdst) _op (s8)GET_REGISTER_WIDE(vsrc1));\
        }                                                                   \
        FINISH(1);

#define HANDLE_OP_SHX_LONG_2ADDR(_opcode, _opname, _cast, _op)              \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-long-2addr v%d,v%d", (_opname), vdst, vsrc1);            \
        SET_REGISTER_WIDE(vdst,                                             \
            _cast GET_REGISTER_WIDE(vdst) _op (GET_REGISTER(vsrc1) & 0x3f)); \
        FINISH(1);

#define HANDLE_OP_X_FLOAT(_opcode, _opname, _op)                            \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-float v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);      \
        SET_REGISTER_FLOAT(vdst,                                            \
            GET_REGISTER_FLOAT(vsrc1) _op GET_REGISTER_FLOAT(vsrc2));       \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_X_DOUBLE(_opcode, _opname, _op)                           \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        u2 &srcRegs = decoded.srcRegs;                                                         \
        vdst = INST_AA(inst);                                               \
        srcRegs = FETCH(1);                                                 \
        vsrc1 = srcRegs & 0xff;                                             \
        vsrc2 = srcRegs >> 8;                                               \
        ILOGV("|%s-double v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);     \
        SET_REGISTER_DOUBLE(vdst,                                           \
            GET_REGISTER_DOUBLE(vsrc1) _op GET_REGISTER_DOUBLE(vsrc2));     \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_X_FLOAT_2ADDR(_opcode, _opname, _op)                      \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-float-2addr v%d,v%d", (_opname), vdst, vsrc1);           \
        SET_REGISTER_FLOAT(vdst,                                            \
            GET_REGISTER_FLOAT(vdst) _op GET_REGISTER_FLOAT(vsrc1));        \
        FINISH(1);

#define HANDLE_OP_X_DOUBLE_2ADDR(_opcode, _opname, _op)                     \
    HANDLE_OPCODE(_opcode /*vA, vB*/)                                       \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);                                               \
        ILOGV("|%s-double-2addr v%d,v%d", (_opname), vdst, vsrc1);          \
        SET_REGISTER_DOUBLE(vdst,                                           \
            GET_REGISTER_DOUBLE(vdst) _op GET_REGISTER_DOUBLE(vsrc1));      \
        FINISH(1);

#define HANDLE_OP_AGET(_opcode, _opname, _setreg)                           \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        jarray arrayObj;                                                    \
        u2 &arrayInfo = decoded.arrayInfo;                                                       \
        vdst = INST_AA(inst);                                               \
        arrayInfo = FETCH(1);                                               \
        vsrc1 = arrayInfo & 0xff;    /* array ptr */                        \
        vsrc2 = arrayInfo >> 8;      /* index */                            \
        ILOGV("|aget%s v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);        \
        arrayObj = (jarray) GET_REGISTER_AS_OBJECT(vsrc1);                  \
        if (arrayObj == NULL) {                                             \
            dvmThrowNullPointerException(env,NULL);                         \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        u4 idx = GET_REGISTER(vsrc2);                                       \
        _setreg;                                                            \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ AGET[%d]=%#x", GET_REGISTER(vsrc2), GET_REGISTER(vdst));   \
    }                                                                       \
    FINISH(2);

#define HANDLE_OP_APUT(_opcode, _opname, _setarray)                         \
    HANDLE_OPCODE(_opcode /*vAA, vBB, vCC*/)                                \
    {                                                                       \
        jarray arrayObj;                                                    \
        u2 &arrayInfo = decoded.arrayInfo;                                                       \
        vdst = INST_AA(inst);                                               \
        arrayInfo = FETCH(1);                                               \
        vsrc1 = arrayInfo & 0xff;    /* array ptr */                        \
        vsrc2 = arrayInfo >> 8;      /* index */                            \
        ILOGV("|aput%s v%d,v%d,v%d", (_opname), vdst, vsrc1, vsrc2);        \
        arrayObj = (jarray) GET_REGISTER_AS_OBJECT(vsrc1);                  \
        if (arrayObj == NULL) {                                             \
            dvmThrowNullPointerException(env, NULL);                        \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        u4 idx = GET_REGISTER(vsrc2);                                       \
        _setarray;                                                          \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ APUT[%d]=0x%08x", GET_REGISTER(vsrc2), GET_REGISTER(vdst));\
    }                                                                       \
FINISH(2);

/*
 * It's possible to get a bad value out of a field with sub-32-bit stores
 * because the -quick versions always operate on 32 bits.  Consider:
 *   short foo = -1  (sets a 32-bit register to 0xffffffff)
 *   iput-quick foo  (writes all 32 bits to the field)
 *   short bar = 1   (sets a 32-bit register to 0x00000001)
 *   iput-short      (writes the low 16 bits to the field)
 *   iget-quick foo  (reads all 32 bits from the field, yielding 0xffff0001)
 * This can only happen when optimized and non-optimized code has interleaved
 * access to the same field.  This is unlikely but possible.
 *
 * The easiest way to fix this is to always read/write 32 bits at a time.  On
 * a device with a 16-bit data bus this is sub-optimal.  (The alternative
 * approach is to have sub-int versions of iget-quick, but now we're wasting
 * Dalvik instruction space and making it less likely that handler code will
 * already be in the CPU i-cache.)
 */
#define HANDLE_IGET_X(_opcode, _opname, _setreg, _regsize)                  \
    HANDLE_OPCODE(_opcode /*vA, vB, field@CCCC*/)                           \
    {                                                                       \
        const vmField *ifield;                                              \
        jobject obj;                                                        \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);   /* object ptr */                            \
        ref = FETCH(1);         /* field ref */                             \
        ILOGV("|iget%s v%d,v%d,field@0x%04x", (_opname), vdst, vsrc1, ref); \
        obj = GET_REGISTER_AS_OBJECT(vsrc1);                                \
        if (obj == NULL) {                                                  \
            dvmThrowNullPointerException(env, NULL);                        \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ifield = dvmResolver->dvmResolveField(env, ref, false);             \
        if (ifield == NULL) {                                               \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        _setreg;                                                            \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ IGET '%d'=0x%08llx", ifield->classIdx,                     \
              (u8) GET_REGISTER##_regsize(vdst));                           \
    }                                                                       \
    FINISH(2);


#define HANDLE_IPUT_X(_opcode, _opname, _setfield, _regsize)                \
    HANDLE_OPCODE(_opcode /*vA, vB, field@CCCC*/)                           \
    {                                                                       \
        const vmField *ifield;                                              \
        jobject obj;                                                        \
        vdst = INST_A(inst);                                                \
        vsrc1 = INST_B(inst);   /* object ptr */                            \
        ref = FETCH(1);         /* field ref */                             \
        ILOGV("|iput%s v%d,v%d,field@0x%04x", (_opname), vdst, vsrc1, ref); \
        obj = GET_REGISTER_AS_OBJECT(vsrc1);                                \
        if (obj == NULL) {                                                  \
            dvmThrowNullPointerException(env, NULL);                        \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ifield = dvmResolver->dvmResolveField(env, ref, false);             \
        if (ifield == NULL) {                                               \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        _setfield;                                                          \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ IPUT '%d'=0x%08llx", ifield->classIdx,                     \
              (u8) GET_REGISTER##_regsize(vdst));                           \
    }                                                                       \
    FINISH(2);


#define HANDLE_SGET_X(_opcode, _opname, _setreg, _regsize)                  \
    HANDLE_OPCODE(_opcode /*vAA, field@BBBB*/)                              \
    {                                                                       \
        const vmField *sfield;                                              \
        vdst = INST_AA(inst);                                               \
        ref = FETCH(1);         /* field ref */                             \
        ILOGV("|sget%s v%d,sfield@0x%04x", (_opname), vdst, ref);           \
        sfield = dvmResolver->dvmResolveField(env, ref, true);              \
        if (sfield == NULL) {                                               \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ScopedLocalRef<jclass> clazz(env,                                   \
                dvmResolver->dvmResolveClass(env, sfield->classIdx));       \
        if (clazz.get() == NULL) {                                          \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        _setreg;                                                            \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ SGET '%d'=0x%08llx",                                       \
              sfield->classIdx, (u8) GET_REGISTER##_regsize(vdst));         \
    }                                                                       \
    FINISH(2);


#define HANDLE_SPUT_X(_opcode, _opname, _setfield, _regsize)                \
    HANDLE_OPCODE(_opcode /*vAA, field@BBBB*/)                              \
    {                                                                       \
        const vmField *sfield;                                              \
        vdst = INST_AA(inst);                                               \
        ref = FETCH(1);         /* field ref */                             \
        ILOGV("|sput%s v%d,sfield@0x%04x", (_opname), vdst, ref);           \
        sfield = dvmResolver->dvmResolveField(env, ref, true);              \
        if (sfield == NULL) {                                               \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ScopedLocalRef<jclass> clazz(env,                                   \
                dvmResolver->dvmResolveClass(env, sfield->classIdx));       \
        if (clazz.get() == NULL) {                                          \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        _setfield;                                                          \
        if (wrapper->ExceptionCheck(env)) {                                 \
            GOTO_exceptionThrown();                                         \
        }                                                                   \
        ILOGV("+ SPUT '%d'=0x%08llx",                                       \
              sfield->classIdx, (u8) GET_REGISTER##_regsize(vdst));         \
    }                                                                       \
    FINISH(2);

#define NEW_ARRAY(_typeCh, _type, _len)                                     \
    switch (_typeCh) {                                                      \
    case 'Z':                                                               \
        newArray = wrapper->NewBooleanArray(env, _len);                              \
        break;                                                              \
    case 'B':                                                               \
        newArray = wrapper->NewByteArray(env, _len);                                 \
        break;                                                              \
    case 'C':                                                               \
        newArray = wrapper->NewCharArray(env, _len);                                 \
        break;                                                              \
    case 'S':                                                               \
        newArray = wrapper->NewShortArray(env, _len);                                \
        break;                                                              \
    case 'I':                                                               \
        newArray = wrapper->NewIntArray(env, _len);                                  \
        break;                                                              \
    case 'F':                                                               \
        newArray = wrapper->NewFloatArray(env, _len);                                \
        break;                                                              \
    case 'J':                                                               \
        newArray = wrapper->NewLongArray(env, _len);                                 \
        break;                                                              \
    case 'D':                                                               \
        newArray = wrapper->NewDoubleArray(env, _len);                               \
        break;                                                              \
    case 'L':                                                               \
    case '[': {                                                             \
        ScopedLocalRef<jclass> arrayClass(env,                              \
                dvmResolver->dvmFindClass(env, _type));                     \
        if (arrayClass.get() == NULL) {                                     \
            newArray = NULL; break;                                         \
        }                                                                   \
        newArray = wrapper->NewObjectArray(env, (_len), arrayClass.get(), NULL);     \
        break;                                                              \
    }                                                                       \
    default:                                                                \
        dvmThrowRuntimeException(env,"Can't new array");                    \
        newArray = NULL;                                                    \
}
//设置数组元素
#define SET_ARRAY_ELEMENT(_typeCh, _array, _idx, _vsrc)                     \
    switch(_typeCh){                                                        \
    case '[':                                                               \
    case 'L':                                                               \
        wrapper->SetObjectArrayElement(env, (jobjectArray) (_array), (_idx), \
                                   GET_REGISTER_AS_OBJECT(_vsrc));          \
        break;                                                              \
    case 'Z':{                                                              \
        jboolean elem = static_cast<jboolean>(GET_REGISTER(_vsrc) & 1u);    \
        wrapper->SetBooleanArrayRegion(env, (jbooleanArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
    case 'B': {                                                             \
        jbyte elem = static_cast<jbyte>(GET_REGISTER(_vsrc));               \
        wrapper->SetByteArrayRegion(env, (jbyteArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
    case 'S': {                                                             \
        jshort elem = static_cast<jshort>(GET_REGISTER(_vsrc));             \
        wrapper->SetShortArrayRegion(env, (jshortArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
    case 'C': {                                                             \
        jchar elem = static_cast<jchar>(GET_REGISTER(_vsrc));               \
        wrapper->SetCharArrayRegion(env, (jcharArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
    case 'I': {                                                             \
        jint elem = static_cast<jint>(GET_REGISTER(_vsrc));                 \
        wrapper->SetIntArrayRegion(env, (jintArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
    case 'F':{                                                              \
        jfloat elem = GET_REGISTER_FLOAT(_vsrc);                            \
        wrapper->SetFloatArrayRegion(env, (jfloatArray) (_array), _idx, 1, &elem); \
        break;                                                              \
    }                                                                       \
}


#define SET_ARGUMENT(_args, _typeCh, _idx, _vsrc)                           \
    ILOGV("set argument args[%d]=%08llx", _idx, (unsigned long long)fp[RINDEX(_vsrc, 1)]);  \
    switch(_typeCh){                                                        \
        case 'Z':                                                           \
        case 'B':                                                           \
        case 'S':                                                           \
        case 'C':                                                           \
        case 'I':                                                           \
            (_args)[_idx].i = GET_REGISTER(_vsrc);                          \
            regwidth = 1;                                                   \
            break;                                                          \
        case 'F':                                                           \
            (_args)[_idx].f = GET_REGISTER_FLOAT(_vsrc);                    \
            regwidth = 1;                                                   \
            break;                                                          \
        case 'J':                                                           \
            (_args)[_idx].j = GET_REGISTER_WIDE(_vsrc);                     \
            regwidth = 2;                                                   \
            break;                                                          \
        case 'D':                                                           \
            (_args)[_idx].d = GET_REGISTER_DOUBLE(_vsrc);                   \
            regwidth = 2;                                                   \
            break;                                                          \
        case 'L':                                                           \
            (_args)[_idx].l = GET_REGISTER_AS_OBJECT(_vsrc);                \
            regwidth = 1;                                                   \
            break;                                                          \
        default:                                                            \
            regwidth=1;                                                     \
    }


#define INVOKE_STATIC_METHOD(_x)                                               \
{                                                                              \
    jvalue *args;                                                              \
    u1 regwidth;                                                               \
    int i, idx;                                                                \
                                                                               \
                                                                               \
    char returnCh = methodToCall->shorty[0];                                   \
                                                                               \
    const char *paramTypes = methodToCall->shorty + 1;                         \
    unsigned expectedWords = 0; \
    for (const char *type = paramTypes; *type; ++type) \
        expectedWords += (*type == 'J' || *type == 'D') ? 2 : 1; \
    if (expectedWords != (methodCallRange ? vsrc1 : vsrc1 >> 4)) goto readerFailed; \
    if (hasReader && methodCallRange && (uint64_t(vdst) + expectedWords > regCap)) goto readerFailed; \
                                                                               \
    /*                                                                         \
     * Copy args.  This may corrupt vsrc1/vdst.                                \
     */                                                                        \
    if (methodCallRange) {                                                     \
        if (vsrc1 <= 8) {                                                      \
            args = args_tmp;                                                   \
        } else {                                                               \
            args = (jvalue *) malloc(sizeof(jvalue) * (vsrc1));                \
            activeArgs = args;                                                 \
            if (!args) goto readerFailed;                                      \
        }                                                                      \
        for (i = 0, idx = 0; idx < vsrc1; i++) {                               \
            SET_ARGUMENT(args, paramTypes[i], i, vdst + idx);                  \
            idx += regwidth;                                                   \
        }                                                                      \
    } else {                                                                   \
        args = args_tmp;                                                       \
        u4 &count = decoded.count; count = vsrc1 >> 4;                                                 \
        if (count > 5) goto readerFailed;                                                    \
        for (i = 0, idx = 0; idx < count; i++) {                               \
            switch (idx) {                                                     \
            case 4:                                                            \
                SET_ARGUMENT(args, paramTypes[i], i, vsrc1 & 0x0f);            \
                break;                                                         \
            case 3:                                                            \
                SET_ARGUMENT(args, paramTypes[i], i, vdst >> 12);              \
                break;                                                         \
            case 2:                                                            \
                SET_ARGUMENT(args, paramTypes[i], i, (vdst & 0x0f00) >> 8);    \
                break;                                                         \
            case 1:                                                            \
                SET_ARGUMENT(args, paramTypes[i], i, (vdst & 0x00f0) >> 4);    \
                break;                                                         \
            case 0:                                                            \
                SET_ARGUMENT(args, paramTypes[i], i, vdst & 0x0f);             \
                break;                                                         \
            default:                                                           \
                regwidth = 1;                                                  \
            }                                                                  \
            idx += regwidth;                                                   \
        }                                                                      \
    }                                                                          \
    _x;                                                                        \
    /*                                                                         \
     * 如果申请的内存则需要释放                                                   \
     */                                                                        \
    if (args != args_tmp) {                                                    \
        free(args); activeArgs = nullptr;                                                            \
    }                                                                          \
                                                                               \
    if(wrapper->ExceptionCheck(env)){                                          \
        GOTO_exceptionThrown();                                                \
    }                                                                          \
    FINISH_INVOKE(3, returnCh);                                                \
}


#define INVOKE_METHOD(_x)                                                      \
{                                                                              \
    jvalue *args;                                                              \
    u1 regwidth;                                                               \
    int i, idx;                                                                \
                                                                               \
    char returnCh = methodToCall->shorty[0];                                   \
                                                                               \
    const char *paramTypes = methodToCall->shorty + 1;                         \
    unsigned expectedWords = 1; \
    for (const char *type = paramTypes; *type; ++type) \
        expectedWords += (*type == 'J' || *type == 'D') ? 2 : 1; \
    if (expectedWords != (methodCallRange ? vsrc1 : vsrc1 >> 4)) goto readerFailed; \
    if (hasReader && methodCallRange && (uint64_t(vdst) + expectedWords > regCap)) goto readerFailed; \
                                                                               \
    /*                                                                         \
     * Copy args.  This may corrupt vsrc1/vdst.                                \
     */                                                                        \
    if (methodCallRange) {                                                     \
        if (vsrc1 <= 8) {                                                      \
            args = args_tmp;                                                   \
        } else {                                                               \
            args = (jvalue *) malloc(sizeof(jvalue) * (vsrc1));                \
            activeArgs = args;                                                 \
            if (!args) goto readerFailed;                                      \
        }                                                                      \
        for (i = 0, idx = 0; idx < vsrc1; i++) {                               \
            if (i == 0) {                                                      \
                regwidth = 1;                                                  \
            } else {                                                           \
                SET_ARGUMENT(args, paramTypes[i - 1], i, vdst + idx);          \
            }                                                                  \
            idx += regwidth;                                                   \
        }                                                                      \
    } else {                                                                   \
        args = args_tmp;                                                       \
        u4 &count = decoded.count; count = vsrc1 >> 4;                                                 \
        if (count > 5) goto readerFailed;                                                    \
        for (i = 0, idx = 0; idx < count; i++) {                               \
            switch (idx) {                                                     \
            case 4:                                                            \
                SET_ARGUMENT(args, paramTypes[i - 1], i, vsrc1 & 0x0f);        \
                break;                                                         \
            case 3:                                                            \
                SET_ARGUMENT(args, paramTypes[i - 1], i, vdst >> 12);          \
                break;                                                         \
            case 2:                                                            \
                SET_ARGUMENT(args, paramTypes[i - 1], i, (vdst & 0x0f00) >> 8);\
                break;                                                         \
            case 1:                                                            \
                SET_ARGUMENT(args, paramTypes[i - 1], i, (vdst & 0x00f0) >> 4);\
                break;                                                         \
            case 0:                                                            \
            /*                                                                 \
             * thisPtr已提前解析这里可以不用给args[0]赋值thisPtr                   \
             * args[0].l = GET_REGISTER_AS_OBJECT(vdst & 0x0f);                \
            */                                                                 \
                regwidth = 1;                                                  \
                break;                                                         \
            default:                                                           \
                regwidth = 1;                                                  \
            }                                                                  \
            idx += regwidth;                                                   \
        }                                                                      \
    }                                                                          \
    _x;                                                                        \
    /*                                                                         \
     * 如果申请的内存则需要释放                                                   \
     */                                                                        \
    if (args != args_tmp) {                                                    \
        free(args); activeArgs = nullptr;                                                            \
    }                                                                          \
                                                                               \
    if(wrapper->ExceptionCheck(env)){                                          \
        GOTO_exceptionThrown();                                                \
    }                                                                          \
    FINISH_INVOKE(3, returnCh);                                                \
}

#ifdef __cplusplus
extern "C" {
#endif


jvalue vmInterpret(
        JNIEnv *env,
        const vmCode *code,
        const vmResolver *dvmResolver
) {
    if (code->reader) return vmInterpretReader(env, code, dvmResolver, code->reader);
    if (code->insnsSize > UINT32_MAX / 2) {
        dvmThrowInternalError(env, "Invalid VM code size"); return {};
    }
    VmReader reader(reinterpret_cast<const uint8_t *>(code->insns),
                    code->insnsSize * 2, code->triesHandlers, code->triesByteSize);
    return vmInterpretReader(env, code, dvmResolver, &reader);
}

jvalue vmInterpretReader(JNIEnv *env, const vmCode *code,
                         const vmResolver *dvmResolver, VmReader *inputReader) {
    const bool hasReader = code->reader != nullptr;
    const uint32_t regCap = code->registerCapacity;
    jvalue *activeArgs = nullptr;
    jvalue args_tmp[8];//方法调用时参数传递(参数数量小于等于8)
    jobject heldMonitors[8] = {};
    uint32_t heldMonitorCount = 0;
    jvalue retval = {};
    regptr_t *fp = code->regs;//寄存器
    u1 *fp_flags = code->reg_flags;//寄存器类型标识
    VmReader &reader = *inputReader;
    uint32_t pc = 0;
    VmDecodedState decoded = {};
#if defined(NMMP_TEST_DECODE_WIPE)
    unsigned decodedExitReason = NMMP_DECODE_RETURN;
    nmmpObserveDecodedState(&decoded, NMMP_DECODE_ENTER, decodedExitReason);
#endif
    u2 &inst = decoded.inst;     // current instruction

    const JNIWrapper *wrapper = getJNIWrapper();

    /* instruction decoding */
    u4 &ref = decoded.ref;       // 16 or 32-bit quantity fetched directly
    u2 &vsrc1 = decoded.vsrc1, &vsrc2 = decoded.vsrc2, &vdst = decoded.vdst;


    bool &methodCallRange = decoded.methodCallRange;
    const vmMethod *methodToCall;


    /* static computed goto table */
    DEFINE_GOTO_TABLE(handlerTable);


    FINISH(0);                  /* fetch and execute first instruction */


    /* File: c/OP_NOP.cpp */
    HANDLE_OPCODE(OP_NOP)
    if (code->reader && inst != 0) goto readerFailed;
    FINISH(1);
    OP_END

/* File: c/OP_MOVE.cpp */
    HANDLE_OPCODE(OP_MOVE /*vA, vB*/)
    vdst = INST_A(inst);
    vsrc1 = INST_B(inst);
    ILOGV("|move%s v%d,v%d %s(v%d=0x%08x)",
          (INST_INST(inst) == OP_MOVE) ? "" : "-object", vdst, vsrc1,
          kSpacing, vdst, GET_REGISTER(vsrc1));
    SET_REGISTER(vdst, GET_REGISTER(vsrc1));
    FINISH(1);
    OP_END

/* File: c/OP_MOVE_FROM16.cpp */
    HANDLE_OPCODE(OP_MOVE_FROM16 /*vAA, vBBBB*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|move%s/from16 v%d,v%d %s(v%d=0x%08x)",
          (INST_INST(inst) == OP_MOVE_FROM16) ? "" : "-object", vdst, vsrc1,
          kSpacing, vdst, GET_REGISTER(vsrc1));
    SET_REGISTER(vdst, GET_REGISTER(vsrc1));
    FINISH(2);
    OP_END

/* File: c/OP_MOVE_16.cpp */
    HANDLE_OPCODE(OP_MOVE_16 /*vAAAA, vBBBB*/)
    vdst = FETCH(1);
    vsrc1 = FETCH(2);
    ILOGV("|move%s/16 v%d,v%d %s(v%d=0x%08x)",
          (INST_INST(inst) == OP_MOVE_16) ? "" : "-object", vdst, vsrc1,
          kSpacing, vdst, GET_REGISTER(vsrc1));
    SET_REGISTER(vdst, GET_REGISTER(vsrc1));
    FINISH(3);
    OP_END

/* File: c/OP_MOVE_WIDE.cpp */
    HANDLE_OPCODE(OP_MOVE_WIDE /*vA, vB*/)
    /* IMPORTANT: must correctly handle overlapping registers, e.g. both
     * "move-wide v6, v7" and "move-wide v7, v6" */
    vdst = INST_A(inst);
    vsrc1 = INST_B(inst);
    ILOGV("|move-wide v%d,v%d %s(v%d=0x%08llx)", vdst, vsrc1,
          kSpacing + 5, vdst, GET_REGISTER_WIDE(vsrc1));
    SET_REGISTER_WIDE(vdst, GET_REGISTER_WIDE(vsrc1));
    FINISH(1);
    OP_END

/* File: c/OP_MOVE_WIDE_FROM16.cpp */
    HANDLE_OPCODE(OP_MOVE_WIDE_FROM16 /*vAA, vBBBB*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|move-wide/from16 v%d,v%d  (v%d=0x%08llx)", vdst, vsrc1,
          vdst, GET_REGISTER_WIDE(vsrc1));
    SET_REGISTER_WIDE(vdst, GET_REGISTER_WIDE(vsrc1));
    FINISH(2);
    OP_END

/* File: c/OP_MOVE_WIDE_16.cpp */
    HANDLE_OPCODE(OP_MOVE_WIDE_16 /*vAAAA, vBBBB*/)
    vdst = FETCH(1);
    vsrc1 = FETCH(2);
    ILOGV("|move-wide/16 v%d,v%d %s(v%d=0x%08llx)", vdst, vsrc1,
          kSpacing + 8, vdst, GET_REGISTER_WIDE(vsrc1));
    SET_REGISTER_WIDE(vdst, GET_REGISTER_WIDE(vsrc1));
    FINISH(3);
    OP_END

/* File: c/OP_MOVE_OBJECT.cpp */
    HANDLE_OPCODE(OP_MOVE_OBJECT /*vA, vB*/)
    {
        vdst = INST_A(inst);
        vsrc1 = INST_B(inst);
        ILOGV("|move%s v%d,v%d %s(v%d=0x%08x)",
              (INST_INST(inst) == OP_MOVE) ? "" : "-object", vdst, vsrc1,
              kSpacing, vdst, GET_REGISTER(vsrc1));
        jobject srcObj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (vdst != vsrc1) {
            jobject newRef = srcObj != NULL ? wrapper->NewLocalRef(env, srcObj) : NULL;
            if (srcObj != NULL && newRef == NULL) {
                if (!wrapper->ExceptionCheck(env)) {
                    dvmThrowInternalError(env, "NewLocalRef failed");
                }
                GOTO_exceptionThrown();
            }
            SET_REGISTER_AS_OBJECT(vdst, newRef);
        }
    }
    FINISH(1);
    OP_END


/* File: c/OP_MOVE_OBJECT_FROM16.cpp */
    HANDLE_OPCODE(OP_MOVE_OBJECT_FROM16 /*vAA, vBBBB*/)
    {
        vdst = INST_AA(inst);
        vsrc1 = FETCH(1);
        ILOGV("|move%s/from16 v%d,v%d %s(v%d=0x%08x)",
              (INST_INST(inst) == OP_MOVE_FROM16) ? "" : "-object", vdst, vsrc1,
              kSpacing, vdst, GET_REGISTER(vsrc1));
        jobject srcObj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (vdst != vsrc1) {
            jobject newRef = srcObj != NULL ? wrapper->NewLocalRef(env, srcObj) : NULL;
            if (srcObj != NULL && newRef == NULL) {
                if (!wrapper->ExceptionCheck(env)) {
                    dvmThrowInternalError(env, "NewLocalRef failed");
                }
                GOTO_exceptionThrown();
            }
            SET_REGISTER_AS_OBJECT(vdst, newRef);
        }
    }
    FINISH(2);
    OP_END


/* File: c/OP_MOVE_OBJECT_16.cpp */
    HANDLE_OPCODE(OP_MOVE_OBJECT_16 /*vAAAA, vBBBB*/)
    {
        vdst = FETCH(1);
        vsrc1 = FETCH(2);
        ILOGV("|move%s/16 v%d,v%d %s(v%d=0x%08x)",
              (INST_INST(inst) == OP_MOVE_16) ? "" : "-object", vdst, vsrc1,
              kSpacing, vdst, GET_REGISTER(vsrc1));
        jobject srcObj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (vdst != vsrc1) {
            jobject newRef = srcObj != NULL ? wrapper->NewLocalRef(env, srcObj) : NULL;
            if (srcObj != NULL && newRef == NULL) {
                if (!wrapper->ExceptionCheck(env)) {
                    dvmThrowInternalError(env, "NewLocalRef failed");
                }
                GOTO_exceptionThrown();
            }
            SET_REGISTER_AS_OBJECT(vdst, newRef);
        }
    }
    FINISH(3);
    OP_END


/* File: c/OP_MOVE_RESULT.cpp */
    HANDLE_OPCODE(OP_MOVE_RESULT /*vAA*/)
    vdst = INST_AA(inst);
    ILOGV("|move-result%s v%d %s(v%d=0x%08x)",
          (INST_INST(inst) == OP_MOVE_RESULT) ? "" : "-object",
          vdst, kSpacing + 4, vdst, retval.i);
    SET_REGISTER(vdst, retval.i);
    FINISH(1);
    OP_END

/* File: c/OP_MOVE_RESULT_WIDE.cpp */
    HANDLE_OPCODE(OP_MOVE_RESULT_WIDE /*vAA*/)
    vdst = INST_AA(inst);
    ILOGV("|move-result-wide v%d %s(0x%08llx)", vdst, kSpacing, retval.j);
    SET_REGISTER_WIDE(vdst, retval.j);
    FINISH(1);
    OP_END

/* File: c/OP_MOVE_RESULT_OBJECT.cpp */
    HANDLE_OPCODE(OP_MOVE_RESULT_OBJECT /*vAA*/)
    vdst = INST_AA(inst);
    ILOGV("|move-result%s v%d %s(v%d=0x%08x)",
          (INST_INST(inst) == OP_MOVE_RESULT) ? "" : "-object",
          vdst, kSpacing + 4, vdst, retval.i);
    SET_REGISTER_AS_OBJECT(vdst, retval.l);
    retval.l = NULL;
    FINISH(1);
    OP_END


/* File: c/OP_MOVE_EXCEPTION.cpp */
    HANDLE_OPCODE(OP_MOVE_EXCEPTION /*vAA*/)
    vdst = INST_AA(inst);
    ILOGV("|move-exception v%d", vdst);
    SET_REGISTER_AS_OBJECT(vdst, wrapper->ExceptionOccurred(env));
    wrapper->ExceptionClear(env);
    FINISH(1);
    OP_END

/* File: c/OP_RETURN_VOID.cpp */
    HANDLE_OPCODE(OP_RETURN_VOID /**/)
    ILOGV("|return-void");

    GOTO_returnFromMethod();
    OP_END

/* File: c/OP_RETURN.cpp */
    HANDLE_OPCODE(OP_RETURN /*vAA*/)
    vsrc1 = INST_AA(inst);
    ILOGV("|return%s v%d",
          (INST_INST(inst) == OP_RETURN) ? "" : "-object", vsrc1);
    retval.i = GET_REGISTER(vsrc1);
    GOTO_returnFromMethod();
    OP_END

/* File: c/OP_RETURN_WIDE.cpp */
    HANDLE_OPCODE(OP_RETURN_WIDE /*vAA*/)
    vsrc1 = INST_AA(inst);
    ILOGV("|return-wide v%d", vsrc1);
    retval.j = GET_REGISTER_WIDE(vsrc1);
    GOTO_returnFromMethod();
    OP_END

/* File: c/OP_RETURN_OBJECT.cpp */
    HANDLE_OPCODE(OP_RETURN_OBJECT /*vAA*/)
    vsrc1 = INST_AA(inst);
    ILOGV("|return%s v%d",
          (INST_INST(inst) == OP_RETURN) ? "" : "-object", vsrc1);
    retval.l = GET_REGISTER_AS_OBJECT(vsrc1);
    GOTO_returnFromMethod();
    OP_END


/* File: c/OP_CONST_4.cpp */
    HANDLE_OPCODE(OP_CONST_4 /*vA, #+B*/)
    {
        s4 &tmp = decoded.tmpSigned;

        vdst = INST_A(inst);
        tmp = (s4) ((u4) INST_B(inst) << 28) >> 28;  // sign extend 4-bit value
        ILOGV("|const/4 v%d,#0x%02x", vdst, (s4) tmp);
        SET_REGISTER(vdst, tmp);
    }
    FINISH(1);
    OP_END

/* File: c/OP_CONST_16.cpp */
    HANDLE_OPCODE(OP_CONST_16 /*vAA, #+BBBB*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|const/16 v%d,#0x%04x", vdst, (s2) vsrc1);
    SET_REGISTER(vdst, (s2) vsrc1);
    FINISH(2);
    OP_END

/* File: c/OP_CONST.cpp */
    HANDLE_OPCODE(OP_CONST /*vAA, #+BBBBBBBB*/)
    {
        u4 &tmp = decoded.tmp32;

        vdst = INST_AA(inst);
        tmp = FETCH(1);
        tmp |= (u4) FETCH(2) << 16;
        ILOGV("|const v%d,#0x%08x", vdst, tmp);
        SET_REGISTER(vdst, tmp);
    }
    FINISH(3);
    OP_END

/* File: c/OP_CONST_HIGH16.cpp */
    HANDLE_OPCODE(OP_CONST_HIGH16 /*vAA, #+BBBB0000*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|const/high16 v%d,#0x%04x0000", vdst, vsrc1);
    SET_REGISTER(vdst, ((u4) vsrc1) << 16);
    FINISH(2);
    OP_END

/* File: c/OP_CONST_WIDE_16.cpp */
    HANDLE_OPCODE(OP_CONST_WIDE_16 /*vAA, #+BBBB*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|const-wide/16 v%d,#0x%04x", vdst, (s2) vsrc1);
    SET_REGISTER_WIDE(vdst, (s2) vsrc1);
    FINISH(2);
    OP_END

/* File: c/OP_CONST_WIDE_32.cpp */
    HANDLE_OPCODE(OP_CONST_WIDE_32 /*vAA, #+BBBBBBBB*/)
    {
        u4 &tmp = decoded.tmp32;

        vdst = INST_AA(inst);
        tmp = FETCH(1);
        tmp |= (u4) FETCH(2) << 16;
        ILOGV("|const-wide/32 v%d,#0x%08x", vdst, tmp);
        SET_REGISTER_WIDE(vdst, (s4) tmp);
    }
    FINISH(3);
    OP_END

/* File: c/OP_CONST_WIDE.cpp */
    HANDLE_OPCODE(OP_CONST_WIDE /*vAA, #+BBBBBBBBBBBBBBBB*/)
    {
        u8 &tmp = decoded.tmp64;

        vdst = INST_AA(inst);
        tmp = FETCH(1);
        tmp |= (u8) FETCH(2) << 16;
        tmp |= (u8) FETCH(3) << 32;
        tmp |= (u8) FETCH(4) << 48;
        ILOGV("|const-wide v%d,#0x%08llx", vdst, tmp);
        SET_REGISTER_WIDE(vdst, tmp);
    }
    FINISH(5);
    OP_END

/* File: c/OP_CONST_WIDE_HIGH16.cpp */
    HANDLE_OPCODE(OP_CONST_WIDE_HIGH16 /*vAA, #+BBBB000000000000*/)
    vdst = INST_AA(inst);
    vsrc1 = FETCH(1);
    ILOGV("|const-wide/high16 v%d,#0x%04x000000000000", vdst, vsrc1);
    SET_REGISTER_WIDE(vdst, ((u8) vsrc1) << 48);
    FINISH(2);
    OP_END

/* File: c/OP_CONST_STRING.cpp */
    HANDLE_OPCODE(OP_CONST_STRING /*vAA, string@BBBB*/)
    {
        jstring strObj;

        vdst = INST_AA(inst);
        ref = FETCH(1);
        ILOGV("|const-string v%d string@0x%04x", vdst, ref);
        strObj = dvmResolver->dvmConstantString(env, ref);
        if (strObj == NULL)
            GOTO_exceptionThrown();
        SET_REGISTER_AS_OBJECT(vdst, strObj);
    }
    FINISH(2);
    OP_END

/* File: c/OP_CONST_STRING_JUMBO.cpp */
    HANDLE_OPCODE(OP_CONST_STRING_JUMBO /*vAA, string@BBBBBBBB*/)
    {
        jstring strObj;
        u4 &tmp = decoded.tmp32;

        vdst = INST_AA(inst);
        tmp = FETCH(1);
        tmp |= (u4) FETCH(2) << 16;
        ILOGV("|const-string/jumbo v%d string@0x%08x", vdst, tmp);
        strObj = dvmResolver->dvmConstantString(env, tmp);
        if (strObj == NULL)
            GOTO_exceptionThrown();

        SET_REGISTER_AS_OBJECT(vdst, strObj);
    }
    FINISH(3);
    OP_END

/* File: c/OP_CONST_CLASS.cpp */
    HANDLE_OPCODE(OP_CONST_CLASS /*vAA, class@BBBB*/)
    {
        jclass clazz;

        vdst = INST_AA(inst);
        ref = FETCH(1);
        ILOGV("|const-class v%d class@0x%04x", vdst, ref);
        clazz = dvmResolver->dvmResolveClass(env, ref);
        if (clazz == NULL) {
            GOTO_exceptionThrown();
        }

        SET_REGISTER_AS_OBJECT(vdst, clazz);
    }
    FINISH(2);
    OP_END

/* File: c/OP_MONITOR_ENTER.cpp */
    HANDLE_OPCODE(OP_MONITOR_ENTER /*vAA*/)
    {
        jobject obj;

        vsrc1 = INST_AA(inst);
        ILOGV("|monitor-enter v%d %s(0x%08x)",
              vsrc1, kSpacing + 6, GET_REGISTER(vsrc1));
        obj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (obj == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }
        if (wrapper->MonitorEnter(env, obj) != JNI_OK) {
            GOTO_exceptionThrown();
        }
        if (heldMonitorCount < 8) {
            jobject monitorRef = wrapper->NewLocalRef(env, obj);
            if (monitorRef != NULL) {
                heldMonitors[heldMonitorCount++] = monitorRef;
            }
        }
        ILOGV("+ locking %p ", obj);
    }
    FINISH(1);
    OP_END

/* File: c/OP_MONITOR_EXIT.cpp */
    HANDLE_OPCODE(OP_MONITOR_EXIT /*vAA*/)
    {
        jobject obj;

        vsrc1 = INST_AA(inst);
        ILOGV("|monitor-exit v%d %s(0x%08x)",
              vsrc1, kSpacing + 5, GET_REGISTER(vsrc1));
        obj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (obj == NULL) {
            dvmThrowNullPointerException(env, NULL);
            pc += 1;
            GOTO_exceptionThrown();
        }
        if (wrapper->MonitorExit(env, obj) != JNI_OK) {
            pc += 1;
            GOTO_exceptionThrown();
        }
        for (uint32_t m = heldMonitorCount; m > 0; --m) {
            if (wrapper->IsSameObject(env, heldMonitors[m - 1], obj)) {
                wrapper->DeleteLocalRef(env, heldMonitors[m - 1]);
                for (uint32_t k = m - 1; k + 1 < heldMonitorCount; ++k) {
                    heldMonitors[k] = heldMonitors[k + 1];
                }
                heldMonitors[--heldMonitorCount] = NULL;
                break;
            }
        }
        ILOGV("+ unlocking %p", obj);
    }
    FINISH(1);
    OP_END

/* File: c/OP_CHECK_CAST.cpp */
    HANDLE_OPCODE(OP_CHECK_CAST /*vAA, class@BBBB*/)
    {
        jobject obj;


        vsrc1 = INST_AA(inst);
        ref = FETCH(1);         /* class to check against */
        ILOGV("|check-cast v%d,class@0x%04x", vsrc1, ref);

        obj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (obj != NULL) {
            ScopedLocalRef<jclass> clazz(env, dvmResolver->dvmResolveClass(env, ref));
            if (clazz.get() == NULL) {
                GOTO_exceptionThrown();
            }

            if (!wrapper->IsInstanceOf(env, obj, clazz.get())) {
                dvmThrowClassCastException(env, obj, clazz.get());
                GOTO_exceptionThrown();
            }
        }
    }
    FINISH(2);
    OP_END

/* File: c/OP_INSTANCE_OF.cpp */
    HANDLE_OPCODE(OP_INSTANCE_OF /*vA, vB, class@CCCC*/)
    {
        jobject obj;
        jboolean isInstanceOf;

        vdst = INST_A(inst);
        vsrc1 = INST_B(inst);   /* object to check */
        ref = FETCH(1);         /* class to check against */
        ILOGV("|instance-of v%d,v%d,class@0x%04x", vdst, vsrc1, ref);

        obj = GET_REGISTER_AS_OBJECT(vsrc1);
        if (obj == NULL) {
            SET_REGISTER(vdst, 0);
        } else {
            ScopedLocalRef<jclass> clazz(env, dvmResolver->dvmResolveClass(env, ref));
            if (clazz.get() == NULL) {
                GOTO_exceptionThrown();
            }
            isInstanceOf = wrapper->IsInstanceOf(env, obj, clazz.get());
            SET_REGISTER(vdst, isInstanceOf);
        }
    }
    FINISH(2);
    OP_END

/* File: c/OP_ARRAY_LENGTH.cpp */
    HANDLE_OPCODE(OP_ARRAY_LENGTH /*vA, vB*/)
    {
        jarray arrayObj;
        jsize arrayLength;

        vdst = INST_A(inst);
        vsrc1 = INST_B(inst);
        arrayObj = (jarray) GET_REGISTER_AS_OBJECT(vsrc1);
        ILOGV("|array-length v%d,v%d  (%p)", vdst, vsrc1, arrayObj);
        if (arrayObj == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }

        arrayLength = wrapper->GetArrayLength(env, arrayObj);
        SET_REGISTER(vdst, arrayLength);
    }
    FINISH(1);
    OP_END

/* File: c/OP_NEW_INSTANCE.cpp */
    HANDLE_OPCODE(OP_NEW_INSTANCE /*vAA, class@BBBB*/)
    {
        jobject newObj;

        vdst = INST_AA(inst);
        ref = FETCH(1);
        ILOGV("|new-instance v%d,class@0x%04x", vdst, ref);
        ScopedLocalRef<jclass> clazz(env,
                                     dvmResolver->dvmResolveClass(env, ref));
        if (clazz.get() == NULL) {
            GOTO_exceptionThrown();
        }
        // Android 6.0+ (incl. 8.x) ART forbids in-place String.<init> after AllocObject(String).
        // Allocate a unique Object sentinel so String.<init> in invokeDirect can safely replace
        // this register (and any move-object aliases) with NewObjectA (routed to StringFactory).
        if (gVm.clsString != NULL && gVm.clsObject != NULL
                && wrapper->IsSameObject(env, clazz.get(), gVm.clsString)) {
            newObj = wrapper->AllocObject(env, gVm.clsObject);
        } else {
            newObj = wrapper->AllocObject(env, clazz.get());
        }
        if (newObj == NULL) {
            GOTO_exceptionThrown();
        }
        SET_REGISTER_AS_OBJECT(vdst, newObj);
    }
    FINISH(2);
    OP_END

/* File: c/OP_NEW_ARRAY.cpp */
    HANDLE_OPCODE(OP_NEW_ARRAY /*vA, vB, class@CCCC*/)
    {
        jarray newArray;
        s4 length;

        const char *type;
//
        vdst = INST_A(inst);
        vsrc1 = INST_B(inst);       /* length reg */
        ref = FETCH(1);
        ILOGV("|new-array v%d,v%d,class@0x%04x  (%d elements)",
              vdst, vsrc1, ref, (s4) GET_REGISTER(vsrc1));
        length = (s4) GET_REGISTER(vsrc1);
        if (length < 0) {
            dvmThrowNegativeArraySizeException(env, length);
            GOTO_exceptionThrown();
        }

        type = dvmResolver->dvmResolveTypeUtf(env, ref);
        if (type == NULL) {
            GOTO_exceptionThrown();
        }
        if (type[0] != '[') {
            if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);
            dvmThrowInternalError(env, "bad array type");
            GOTO_exceptionThrown();
        }

        NEW_ARRAY(type[1], type + 1, length);
        if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);

        if (newArray == NULL) {
            GOTO_exceptionThrown();
        }
        SET_REGISTER_AS_OBJECT(vdst, newArray);
    }
    FINISH(2);
    OP_END

/* File: c/OP_FILLED_NEW_ARRAY.cpp */
    HANDLE_OPCODE(OP_FILLED_NEW_ARRAY /*vB, {vD, vE, vF, vG, vA}, class@CCCC*/)
    GOTO_invoke(filledNewArray, false);
    OP_END

/* File: c/OP_FILLED_NEW_ARRAY_RANGE.cpp */
    HANDLE_OPCODE(OP_FILLED_NEW_ARRAY_RANGE /*{vCCCC..v(CCCC+AA-1)}, class@BBBB*/)
    GOTO_invoke(filledNewArray, true);
    OP_END

/* File: c/OP_FILL_ARRAY_DATA.cpp */
    HANDLE_OPCODE(OP_FILL_ARRAY_DATA)   /*vAA, +BBBBBBBB*/
    {
        int64_t &arrayData = decoded.arrayData;
        s4 &offset = decoded.offset;
        jarray arrayObj;
//
        vsrc1 = INST_AA(inst);
        offset = (s4) ((u4) FETCH(1) | (((u4) FETCH(2)) << 16));
        ILOGV("|fill-array-data v%d +0x%04x", vsrc1, offset);
        arrayData = int64_t(pc) + offset;       // offset in 16-bit units

        arrayObj = (jarray) GET_REGISTER_AS_OBJECT(vsrc1);
        if (!dvmInterpHandleFillArrayData(env, arrayObj, reader, arrayData)) {
            GOTO_exceptionThrown();
        }
        FINISH(3);
    }
    OP_END

/* File: c/OP_THROW.cpp */
    HANDLE_OPCODE(OP_THROW /*vAA*/)
    {
        jthrowable obj;

        /*
         * We don't create an exception here, but the process of searching
         * for a catch block can do class lookups and throw exceptions.
         * We need to update the saved PC.
         */

        vsrc1 = INST_AA(inst);
        ILOGV("|throw v%d  (%p)", vsrc1, (void *) GET_REGISTER_AS_OBJECT(vsrc1));
        obj = (jthrowable) GET_REGISTER_AS_OBJECT(vsrc1);
        if (obj == NULL) {
            /* will throw a null pointer exception */
            LOGVV("Bad exception");
            dvmThrowNullPointerException(env, NULL);
        } else {
            /* use the requested exception */
            wrapper->Throw(env, obj);
        }
        GOTO_exceptionThrown();
    }
    OP_END

/* File: c/OP_GOTO.cpp */
    HANDLE_OPCODE(OP_GOTO /*+AA*/)
    vdst = INST_AA(inst);
    if ((s1) vdst < 0)
        ILOGV("|goto -0x%02x", -((s1) vdst));
    else
        ILOGV("|goto +0x%02x", ((s1) vdst));
    ILOGV("> branch taken");
    if ((s1) vdst < 0) PERIODIC_CHECKS((s1) vdst);
    FINISH((s1) vdst);
    OP_END

/* File: c/OP_GOTO_16.cpp */
    HANDLE_OPCODE(OP_GOTO_16 /*+AAAA*/)
    {
        s4 &offset = decoded.offset; offset = (s2) FETCH(1);          /* sign-extend next code unit */

        if (offset < 0)
            ILOGV("|goto/16 -0x%04x", -offset);
        else
            ILOGV("|goto/16 +0x%04x", offset);
        ILOGV("> branch taken");
        if (offset < 0) PERIODIC_CHECKS(offset);
        FINISH(offset);
    }
    OP_END

/* File: c/OP_GOTO_32.cpp */
    HANDLE_OPCODE(OP_GOTO_32 /*+AAAAAAAA*/)
    {
        s4 &offset = decoded.offset; offset = FETCH(1);               /* low-order 16 bits */
        offset = (s4) ((u4) offset | (((u4) FETCH(2)) << 16));    /* high-order 16 bits */

        if (offset < 0)
            ILOGV("|goto/32 -0x%08x", -offset);
        else
            ILOGV("|goto/32 +0x%08x", offset);
        ILOGV("> branch taken");
        if (offset <= 0)    /* allowed to branch to self */
            PERIODIC_CHECKS(offset);
        FINISH(offset);
    }
    OP_END

/* File: c/OP_PACKED_SWITCH.cpp */
    HANDLE_OPCODE(OP_PACKED_SWITCH /*vAA, +BBBB*/)
    {
        int64_t &switchData = decoded.switchData;
        u4 testVal;
        s4 &offset = decoded.offset;

        vsrc1 = INST_AA(inst);
        offset = (s4) ((u4) FETCH(1) | (((u4) FETCH(2)) << 16));
        ILOGV("|packed-switch v%d +0x%04x", vsrc1, offset);
        switchData = int64_t(pc) + offset;       // offset in 16-bit units

        testVal = GET_REGISTER(vsrc1);

        offset = dvmInterpHandlePackedSwitch(env, reader, switchData, testVal);
        ILOGV("> branch taken (0x%04x)", offset);
        if (offset <= 0)  /* uncommon */
            PERIODIC_CHECKS(offset);
        FINISH(offset);
    }
    OP_END

/* File: c/OP_SPARSE_SWITCH.cpp */
    HANDLE_OPCODE(OP_SPARSE_SWITCH /*vAA, +BBBB*/)
    {
        int64_t &switchData = decoded.switchData;
        u4 testVal;
        s4 &offset = decoded.offset;

        vsrc1 = INST_AA(inst);
        offset = (s4) ((u4) FETCH(1) | (((u4) FETCH(2)) << 16));
        ILOGV("|sparse-switch v%d +0x%04x", vsrc1, offset);
        switchData = int64_t(pc) + offset;       // offset in 16-bit units

        testVal = GET_REGISTER(vsrc1);

        offset = dvmInterpHandleSparseSwitch(env, reader, switchData, testVal);
        ILOGV("> branch taken (0x%04x)", offset);
        if (offset <= 0)  /* uncommon */
            PERIODIC_CHECKS(offset);
        FINISH(offset);
    }
    OP_END

/* File: c/OP_CMPL_FLOAT.cpp */
HANDLE_OP_CMPX(OP_CMPL_FLOAT, "l-float", float, _FLOAT, -1)
    OP_END

/* File: c/OP_CMPG_FLOAT.cpp */
HANDLE_OP_CMPX(OP_CMPG_FLOAT, "g-float", float, _FLOAT, 1)
    OP_END

/* File: c/OP_CMPL_DOUBLE.cpp */
HANDLE_OP_CMPX(OP_CMPL_DOUBLE, "l-double", double, _DOUBLE, -1)
    OP_END

/* File: c/OP_CMPG_DOUBLE.cpp */
HANDLE_OP_CMPX(OP_CMPG_DOUBLE, "g-double", double, _DOUBLE, 1)
    OP_END

/* File: c/OP_CMP_LONG.cpp */
HANDLE_OP_CMPX(OP_CMP_LONG, "-long", s8, _WIDE, 0)
    OP_END

/* File: c/OP_IF_EQ.cpp */
    HANDLE_OPCODE(OP_IF_EQ /*vA, vB, +CCCC*/)
    vsrc1 = INST_A(inst);
    vsrc2 = INST_B(inst);
    if (GET_REGISTER_FLAGS(vsrc1) || GET_REGISTER_FLAGS(vsrc2)) {
        //对象寄存器 需要特殊比较
        if (wrapper->IsSameObject(env, GET_REGISTER_AS_OBJECT(vsrc1),
                                  GET_REGISTER_AS_OBJECT(vsrc2))) {
            int &branchOffset = decoded.branchOffset; branchOffset = (s2) FETCH(1);    /* sign-extended */
            ILOGV("|if-eq v%d,v%d,+0x%04x", vsrc1, vsrc2,
                  branchOffset);
            ILOGV("> branch taken");
            if (branchOffset < 0)
                PERIODIC_CHECKS(branchOffset);
            FINISH(branchOffset);
        } else {
            ILOGV("|if-eq v%d,v%d,-", vsrc1, vsrc2);
            FINISH(2);
        }
    } else {
        if ((s4) GET_REGISTER(vsrc1) == (s4) GET_REGISTER(vsrc2)) {
            int &branchOffset = decoded.branchOffset; branchOffset = (s2) FETCH(1);    /* sign-extended */
            ILOGV("|if-eq v%d,v%d,+0x%04x", vsrc1, vsrc2,
                  branchOffset);
            ILOGV("> branch taken");
            if (branchOffset < 0)
                PERIODIC_CHECKS(branchOffset);
            FINISH(branchOffset);
        } else {
            ILOGV("|if-eq v%d,v%d,-", vsrc1, vsrc2);
            FINISH(2);
        }
    }

/* File: c/OP_IF_NE.cpp */
    HANDLE_OPCODE(OP_IF_NE /*vA, vB, +CCCC*/)
    vsrc1 = INST_A(inst);
    vsrc2 = INST_B(inst);
    if (GET_REGISTER_FLAGS(vsrc1) || GET_REGISTER_FLAGS(vsrc2)) {
        //对象寄存器 需要特殊比较
        if (!wrapper->IsSameObject(env, GET_REGISTER_AS_OBJECT(vsrc1),
                                   GET_REGISTER_AS_OBJECT(vsrc2))) {
            int &branchOffset = decoded.branchOffset; branchOffset = (s2) FETCH(1);    /* sign-extended */
            ILOGV("|if-eq v%d,v%d,+0x%04x", vsrc1, vsrc2,
                  branchOffset);
            ILOGV("> branch taken");
            if (branchOffset < 0)
                PERIODIC_CHECKS(branchOffset);
            FINISH(branchOffset);
        } else {
            ILOGV("|if-eq v%d,v%d,-", vsrc1, vsrc2);
            FINISH(2);
        }
    } else {
        if ((s4) GET_REGISTER(vsrc1) != (s4) GET_REGISTER(vsrc2)) {
            int &branchOffset = decoded.branchOffset; branchOffset = (s2) FETCH(1);    /* sign-extended */
            ILOGV("|if-ne v%d,v%d,+0x%04x", vsrc1, vsrc2,
                  branchOffset);
            ILOGV("> branch taken");
            if (branchOffset < 0)
                PERIODIC_CHECKS(branchOffset);
            FINISH(branchOffset);
        } else {
            ILOGV("|if-ne v%d,v%d,-", vsrc1, vsrc2);
            FINISH(2);
        }
    }

/* File: c/OP_IF_LT.cpp */
HANDLE_OP_IF_XX(OP_IF_LT, "lt", <)
    OP_END

/* File: c/OP_IF_GE.cpp */
HANDLE_OP_IF_XX(OP_IF_GE, "ge", >=)
    OP_END

/* File: c/OP_IF_GT.cpp */
HANDLE_OP_IF_XX(OP_IF_GT, "gt", >)
    OP_END

/* File: c/OP_IF_LE.cpp */
HANDLE_OP_IF_XX(OP_IF_LE, "le", <=)
    OP_END

/* File: c/OP_IF_EQZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_EQZ, "eqz", ==)
    OP_END

/* File: c/OP_IF_NEZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_NEZ, "nez", !=)
    OP_END

/* File: c/OP_IF_LTZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_LTZ, "ltz", <)
    OP_END

/* File: c/OP_IF_GEZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_GEZ, "gez", >=)
    OP_END

/* File: c/OP_IF_GTZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_GTZ, "gtz", >)
    OP_END

/* File: c/OP_IF_LEZ.cpp */
HANDLE_OP_IF_XXZ(OP_IF_LEZ, "lez", <=)
    OP_END

/* File: c/OP_UNUSED_3E.cpp */
    HANDLE_OPCODE(OP_UNUSED_3E)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_3F.cpp */
    HANDLE_OPCODE(OP_UNUSED_3F)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_40.cpp */
    HANDLE_OPCODE(OP_UNUSED_40)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_41.cpp */
    HANDLE_OPCODE(OP_UNUSED_41)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_42.cpp */
    HANDLE_OPCODE(OP_UNUSED_42)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_43.cpp */
    HANDLE_OPCODE(OP_UNUSED_43)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_AGET.cpp */
HANDLE_OP_AGET(OP_AGET, "", {
    const jsize arrLen = wrapper->GetArrayLength(env, arrayObj);
    if (idx >= (u4) arrLen) {
        dvmThrowArrayIndexOutOfBoundsException(env, arrLen, idx);
        GOTO_exceptionThrown();
    }
    u4 *arrData = (u4 *) wrapper->GetPrimitiveArrayCritical(env, arrayObj, NULL);
    if (arrData == NULL) {
        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Array pin failed");
        GOTO_exceptionThrown();
    }
    u4 val = arrData[idx];
    wrapper->ReleasePrimitiveArrayCritical(env, arrayObj, arrData, JNI_ABORT);

    SET_REGISTER(vdst, val);

})
    OP_END

/* File: c/OP_AGET_WIDE.cpp */
HANDLE_OP_AGET(OP_AGET_WIDE, "-wide", {
    const jsize arrLen = wrapper->GetArrayLength(env, arrayObj);
    if (idx >= (u4) arrLen) {
        dvmThrowArrayIndexOutOfBoundsException(env, arrLen, idx);
        GOTO_exceptionThrown();
    }
    u8 *arrData = (u8 *) wrapper->GetPrimitiveArrayCritical(env, arrayObj, NULL);
    if (arrData == NULL) {
        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Array pin failed");
        GOTO_exceptionThrown();
    }
    u8 val = arrData[idx];
    wrapper->ReleasePrimitiveArrayCritical(env, arrayObj, arrData, JNI_ABORT);

    SET_REGISTER_WIDE(vdst, val);
})
    OP_END

/* File: c/OP_AGET_OBJECT.cpp */
    HANDLE_OPCODE(OP_AGET_OBJECT /*vAA, vBB, vCC*/)
    {
        jobjectArray arrayObj;
        u2 &arrayInfo = decoded.arrayInfo;
        vdst = INST_AA(inst);
        arrayInfo = FETCH(1);
        vsrc1 = arrayInfo & 0xff;    /* array ptr */
        vsrc2 = arrayInfo >> 8;      /* index */
        ILOGV("|aget%s v%d,v%d,v%d", "-object", vdst, vsrc1, vsrc2);
        arrayObj = (jobjectArray) GET_REGISTER_AS_OBJECT(vsrc1);
        if (arrayObj == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }
        u4 idx = GET_REGISTER(vsrc2);

        ILOGV("+ AGET[%d]=%#x", GET_REGISTER(vsrc2), GET_REGISTER(vdst));

        jobject eleObj = wrapper->GetObjectArrayElement(env, arrayObj, idx);
        if (wrapper->ExceptionCheck(env)) {
            if (eleObj != NULL) wrapper->DeleteLocalRef(env, eleObj);
            GOTO_exceptionThrown();
        }
        SET_REGISTER_AS_OBJECT(vdst, eleObj);
    }
    FINISH(2);
    OP_END

/* File: c/OP_AGET_BOOLEAN.cpp */
HANDLE_OP_AGET(OP_AGET_BOOLEAN, "-boolean", {
    jboolean val = 0;
    wrapper->GetBooleanArrayRegion(env, (jbooleanArray) arrayObj, idx, 1, &val);
    if (wrapper->ExceptionCheck(env)) GOTO_exceptionThrown();
    SET_REGISTER(vdst, val);
})
    OP_END

/* File: c/OP_AGET_BYTE.cpp */
HANDLE_OP_AGET(OP_AGET_BYTE, "-byte", {
    jbyte val = 0;
    wrapper->GetByteArrayRegion(env, (jbyteArray) arrayObj, idx, 1, &val);
    if (wrapper->ExceptionCheck(env)) GOTO_exceptionThrown();
    SET_REGISTER(vdst, val);
})
    OP_END

/* File: c/OP_AGET_CHAR.cpp */
HANDLE_OP_AGET(OP_AGET_CHAR, "-char", {
    jchar val = 0;
    wrapper->GetCharArrayRegion(env, (jcharArray) arrayObj, idx, 1, &val);
    if (wrapper->ExceptionCheck(env)) GOTO_exceptionThrown();
    SET_REGISTER(vdst, val);
})
    OP_END

/* File: c/OP_AGET_SHORT.cpp */
HANDLE_OP_AGET(OP_AGET_SHORT, "-short", {
    jshort val = 0;
    wrapper->GetShortArrayRegion(env, (jshortArray) arrayObj, idx, 1, &val);
    if (wrapper->ExceptionCheck(env)) GOTO_exceptionThrown();
    SET_REGISTER(vdst, val);
})
    OP_END

/* File: c/OP_APUT.cpp */
HANDLE_OP_APUT(OP_APUT, "", {
    const jsize arrLen = wrapper->GetArrayLength(env, arrayObj);
    if (idx >= (u4) arrLen) {
        dvmThrowArrayIndexOutOfBoundsException(env, arrLen, idx);
        GOTO_exceptionThrown();
    }
    u4 *arrData = (u4 *) wrapper->GetPrimitiveArrayCritical(env, arrayObj, NULL);
    if (arrData == NULL) {
        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Array pin failed");
        GOTO_exceptionThrown();
    }
    arrData[idx] = GET_REGISTER(vdst);
    wrapper->ReleasePrimitiveArrayCritical(env, arrayObj, arrData, 0);

})
    OP_END

/* File: c/OP_APUT_WIDE.cpp */
HANDLE_OP_APUT(OP_APUT_WIDE, "-wide", {
    const jsize arrLen = wrapper->GetArrayLength(env, arrayObj);
    if (idx >= (u4) arrLen) {
        dvmThrowArrayIndexOutOfBoundsException(env, arrLen, idx);
        GOTO_exceptionThrown();
    }
    u8 *arrData = (u8 *) wrapper->GetPrimitiveArrayCritical(env, arrayObj, NULL);
    if (arrData == NULL) {
        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Array pin failed");
        GOTO_exceptionThrown();
    }
    arrData[idx] = GET_REGISTER_WIDE(vdst);
    wrapper->ReleasePrimitiveArrayCritical(env, arrayObj, arrData, 0);
})
    OP_END

/* File: c/OP_APUT_OBJECT.cpp */
    HANDLE_OPCODE(OP_APUT_OBJECT /*vAA, vBB, vCC*/)
    {
        jobjectArray arrayObj;
        u2 &arrayInfo = decoded.arrayInfo;
        vdst = INST_AA(inst);
        arrayInfo = FETCH(1);
        vsrc1 = arrayInfo & 0xff;    /* array ptr */
        vsrc2 = arrayInfo >> 8;      /* index */
        ILOGV("|aput%s v%d,v%d,v%d", "-object", vdst, vsrc1, vsrc2);
        arrayObj = (jobjectArray) GET_REGISTER_AS_OBJECT(vsrc1);
        if (arrayObj == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }
        u4 idx = GET_REGISTER(vsrc2);
        ILOGV("+ APUT[%d]=0x%08x", GET_REGISTER(vsrc2), GET_REGISTER_AS_OBJECT(vdst));
        wrapper->SetObjectArrayElement(env, arrayObj, idx, GET_REGISTER_AS_OBJECT(vdst));

        if (wrapper->ExceptionCheck(env)) {
            GOTO_exceptionThrown();
        }
    }
    FINISH(2);
    OP_END

/* File: c/OP_APUT_BOOLEAN.cpp */
HANDLE_OP_APUT(OP_APUT_BOOLEAN, "-boolean", {
    jboolean val = static_cast<jboolean>(GET_REGISTER(vdst) & 1u);
    wrapper->SetBooleanArrayRegion(env, (jbooleanArray) arrayObj, idx, 1, &val);
})
    OP_END

/* File: c/OP_APUT_BYTE.cpp */
HANDLE_OP_APUT(OP_APUT_BYTE, "-byte", {
    jbyte val = GET_REGISTER(vdst);
    wrapper->SetByteArrayRegion(env, (jbyteArray) arrayObj, idx, 1, &val);
})
    OP_END

/* File: c/OP_APUT_CHAR.cpp */
HANDLE_OP_APUT(OP_APUT_CHAR, "-char", {
    jchar val = GET_REGISTER(vdst);
    wrapper->SetCharArrayRegion(env, (jcharArray) arrayObj, idx, 1, &val);
})
    OP_END

/* File: c/OP_APUT_SHORT.cpp */
HANDLE_OP_APUT(OP_APUT_SHORT, "-short", {
    jshort val = GET_REGISTER(vdst);
    wrapper->SetShortArrayRegion(env, (jshortArray) arrayObj, idx, 1, &val);
})
    OP_END

/* File: c/OP_IGET.cpp */
HANDLE_IGET_X(OP_IGET, "", {
    if (ifield->type == 'I') {
        jint i = wrapper->GetIntField(env, obj, ifield->fieldId);
        SET_REGISTER(vdst, i);
    } else {
        jfloat f = wrapper->GetFloatField(env, obj, ifield->fieldId);
        SET_REGISTER_FLOAT(vdst, f);
    }
},)
    OP_END

/* File: c/OP_IGET_WIDE.cpp */
HANDLE_IGET_X(OP_IGET_WIDE, "-wide", {
    if (ifield->type == 'J') {
        jlong j = wrapper->GetLongField(env, obj, ifield->fieldId);
        SET_REGISTER_WIDE(vdst, j);
    } else {
        jdouble d = wrapper->GetDoubleField(env, obj, ifield->fieldId);
        SET_REGISTER_DOUBLE(vdst, d);
    }
}, _WIDE)
    OP_END

/* File: c/OP_IGET_OBJECT.cpp */
HANDLE_IGET_X(OP_IGET_OBJECT, "-object", {
    //必须保证先获得field,不然寄存器vdst和vsrc1相同时,宏替换导致obj先失效,然后又使用了失效的obj从而导致错误
    jobject objectField = wrapper->GetObjectField(env, obj, ifield->fieldId);
    SET_REGISTER_AS_OBJECT(vdst, objectField);
}, _AS_OBJECT)
    OP_END

/* File: c/OP_IGET_BOOLEAN.cpp */
HANDLE_IGET_X(OP_IGET_BOOLEAN, "", {
    jboolean b = wrapper->GetBooleanField(env, obj, ifield->fieldId);
    SET_REGISTER(vdst, b);
},)
    OP_END

/* File: c/OP_IGET_BYTE.cpp */
HANDLE_IGET_X(OP_IGET_BYTE, "", {
    jbyte b = wrapper->GetByteField(env, obj, ifield->fieldId);
    SET_REGISTER(vdst, b);
},)
    OP_END

/* File: c/OP_IGET_CHAR.cpp */
HANDLE_IGET_X(OP_IGET_CHAR, "", {
    jchar c = wrapper->GetCharField(env, obj, ifield->fieldId);
    SET_REGISTER(vdst, c);
},)
    OP_END

/* File: c/OP_IGET_SHORT.cpp */
HANDLE_IGET_X(OP_IGET_SHORT, "", {
    jshort s = wrapper->GetShortField(env, obj, ifield->fieldId);
    SET_REGISTER(vdst, s);
},)
    OP_END

/* File: c/OP_IPUT.cpp */
HANDLE_IPUT_X(OP_IPUT, "", {
    switch (ifield->type) {
        case 'I':
            wrapper->SetIntField(env, obj, ifield->fieldId, GET_REGISTER(vdst));
            break;
        case 'F':
            wrapper->SetFloatField(env, obj, ifield->fieldId, GET_REGISTER_FLOAT(vdst));
            break;
    }
},)
    OP_END

/* File: c/OP_IPUT_WIDE.cpp */
HANDLE_IPUT_X(OP_IPUT_WIDE, "-wide", {
    switch (ifield->type) {
        case 'J':
            wrapper->SetLongField(env, obj, ifield->fieldId, (jlong) GET_REGISTER_WIDE(vdst));
            break;
        case 'D':
            wrapper->SetDoubleField(env, obj, ifield->fieldId, GET_REGISTER_DOUBLE(vdst));
            break;
    }
}, _WIDE)
    OP_END

/* File: c/OP_IPUT_OBJECT.cpp */
HANDLE_IPUT_X(OP_IPUT_OBJECT, "-object", {
    wrapper->SetObjectField(env, obj, ifield->fieldId, GET_REGISTER_AS_OBJECT(vdst));
}, _AS_OBJECT)
    OP_END

/* File: c/OP_IPUT_BOOLEAN.cpp */
HANDLE_IPUT_X(OP_IPUT_BOOLEAN, "", {
    wrapper->SetBooleanField(env, obj, ifield->fieldId, static_cast<jboolean>(GET_REGISTER(vdst) & 1u));
},)
    OP_END

/* File: c/OP_IPUT_BYTE.cpp */
HANDLE_IPUT_X(OP_IPUT_BYTE, "", {
    wrapper->SetByteField(env, obj, ifield->fieldId, GET_REGISTER(vdst));
},)
    OP_END

/* File: c/OP_IPUT_CHAR.cpp */
HANDLE_IPUT_X(OP_IPUT_CHAR, "", {
    wrapper->SetCharField(env, obj, ifield->fieldId, GET_REGISTER(vdst));
},)
    OP_END

/* File: c/OP_IPUT_SHORT.cpp */
HANDLE_IPUT_X(OP_IPUT_SHORT, "", {
    wrapper->SetShortField(env, obj, ifield->fieldId, GET_REGISTER(vdst));
},)
    OP_END

/* File: c/OP_SGET.cpp */
HANDLE_SGET_X(OP_SGET, "", {
    if (sfield->type == 'I') {
        SET_REGISTER(vdst, wrapper->GetStaticIntField(env, clazz.get(), sfield->fieldId));
    } else {
        SET_REGISTER_FLOAT(vdst, wrapper->GetStaticFloatField(env, clazz.get(), sfield->fieldId));
    }
},)
    OP_END

/* File: c/OP_SGET_WIDE.cpp */
HANDLE_SGET_X(OP_SGET_WIDE, "-wide", {
    if (sfield->type == 'J') {
        SET_REGISTER_WIDE(vdst, wrapper->GetStaticLongField(env, clazz.get(), sfield->fieldId));
    } else {
        SET_REGISTER_DOUBLE(vdst, wrapper->GetStaticDoubleField(env, clazz.get(), sfield->fieldId));
    }
}, _WIDE)
    OP_END

/* File: c/OP_SGET_OBJECT.cpp */
HANDLE_SGET_X(OP_SGET_OBJECT, "-object", {
    SET_REGISTER_AS_OBJECT(vdst, wrapper->GetStaticObjectField(env, clazz.get(), sfield->fieldId));
}, _AS_OBJECT)
    OP_END

/* File: c/OP_SGET_BOOLEAN.cpp */
HANDLE_SGET_X(OP_SGET_BOOLEAN, "", {
    SET_REGISTER(vdst, wrapper->GetStaticBooleanField(env, clazz.get(), sfield->fieldId));
},)
    OP_END

/* File: c/OP_SGET_BYTE.cpp */
HANDLE_SGET_X(OP_SGET_BYTE, "", {
    SET_REGISTER(vdst, wrapper->GetStaticByteField(env, clazz.get(), sfield->fieldId));
},)
    OP_END

/* File: c/OP_SGET_CHAR.cpp */
HANDLE_SGET_X(OP_SGET_CHAR, "", {
    SET_REGISTER(vdst, wrapper->GetStaticCharField(env, clazz.get(), sfield->fieldId));
},)
    OP_END

/* File: c/OP_SGET_SHORT.cpp */
HANDLE_SGET_X(OP_SGET_SHORT, "", {
    SET_REGISTER(vdst, wrapper->GetStaticShortField(env, clazz.get(), sfield->fieldId));
},)
    OP_END

/* File: c/OP_SPUT.cpp */
HANDLE_SPUT_X(OP_SPUT, "", {
    switch (sfield->type) {
        case 'I':
            wrapper->SetStaticIntField(env, clazz.get(), sfield->fieldId, GET_REGISTER(vdst));
            break;
        case 'F':
            wrapper->SetStaticFloatField(env, clazz.get(), sfield->fieldId,
                                         GET_REGISTER_FLOAT(vdst));
            break;
    }
},)
    OP_END


/* File: c/OP_SPUT_WIDE.cpp */
HANDLE_SPUT_X(OP_SPUT_WIDE, "-wide", {
    switch (sfield->type) {
        case 'J':
            wrapper->SetStaticLongField(env, clazz.get(), sfield->fieldId, GET_REGISTER_WIDE(vdst));
            break;
        case 'D':
            wrapper->SetStaticDoubleField(env, clazz.get(), sfield->fieldId,
                                          GET_REGISTER_DOUBLE(vdst));
            break;
    }
}, _WIDE)
    OP_END

/* File: c/OP_SPUT_OBJECT.cpp */
HANDLE_SPUT_X(OP_SPUT_OBJECT, "-object", {
    wrapper->SetStaticObjectField(env, clazz.get(), sfield->fieldId, GET_REGISTER_AS_OBJECT(vdst));
}, _AS_OBJECT)
    OP_END

/* File: c/OP_SPUT_BOOLEAN.cpp */
HANDLE_SPUT_X(OP_SPUT_BOOLEAN, "", {
    wrapper->SetStaticBooleanField(env, clazz.get(), sfield->fieldId, static_cast<jboolean>(GET_REGISTER(vdst) & 1u));
},)
    OP_END

/* File: c/OP_SPUT_BYTE.cpp */
HANDLE_SPUT_X(OP_SPUT_BYTE, "", {
    wrapper->SetStaticByteField(env, clazz.get(), sfield->fieldId, GET_REGISTER(vdst));
},)
    OP_END

/* File: c/OP_SPUT_CHAR.cpp */
HANDLE_SPUT_X(OP_SPUT_CHAR, "", {
    wrapper->SetStaticCharField(env, clazz.get(), sfield->fieldId, GET_REGISTER(vdst));
},)
    OP_END

/* File: c/OP_SPUT_SHORT.cpp */
HANDLE_SPUT_X(OP_SPUT_SHORT, "", {
    wrapper->SetStaticShortField(env, clazz.get(), sfield->fieldId, GET_REGISTER(vdst));

},)
    OP_END

/* File: c/OP_INVOKE_VIRTUAL.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_VIRTUAL /*vB, {vD, vE, vF, vG, vA}, meth@CCCC*/)
    GOTO_invoke(invokeVirtual, false);
    OP_END

/* File: c/OP_INVOKE_SUPER.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_SUPER /*vB, {vD, vE, vF, vG, vA}, meth@CCCC*/)
    GOTO_invoke(invokeSuper, false);
    OP_END

/* File: c/OP_INVOKE_DIRECT.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_DIRECT /*vB, {vD, vE, vF, vG, vA}, meth@CCCC*/)
    GOTO_invoke(invokeDirect, false);
    OP_END

/* File: c/OP_INVOKE_STATIC.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_STATIC /*vB, {vD, vE, vF, vG, vA}, meth@CCCC*/)
    GOTO_invoke(invokeStatic, false);
    OP_END

/* File: c/OP_INVOKE_INTERFACE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_INTERFACE /*vB, {vD, vE, vF, vG, vA}, meth@CCCC*/)
    GOTO_invoke(invokeInterface, false);
    OP_END

/* File: c/OP_UNUSED_73.cpp */
    HANDLE_OPCODE(OP_UNUSED_73)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_INVOKE_VIRTUAL_RANGE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_VIRTUAL_RANGE /*{vCCCC..v(CCCC+AA-1)}, meth@BBBB*/)
    GOTO_invoke(invokeVirtual, true);
    OP_END

/* File: c/OP_INVOKE_SUPER_RANGE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_SUPER_RANGE /*{vCCCC..v(CCCC+AA-1)}, meth@BBBB*/)
    GOTO_invoke(invokeSuper, true);
    OP_END

/* File: c/OP_INVOKE_DIRECT_RANGE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_DIRECT_RANGE /*{vCCCC..v(CCCC+AA-1)}, meth@BBBB*/)
    GOTO_invoke(invokeDirect, true);
    OP_END

/* File: c/OP_INVOKE_STATIC_RANGE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_STATIC_RANGE /*{vCCCC..v(CCCC+AA-1)}, meth@BBBB*/)
    GOTO_invoke(invokeStatic, true);
    OP_END

/* File: c/OP_INVOKE_INTERFACE_RANGE.cpp */
    HANDLE_OPCODE(
            OP_INVOKE_INTERFACE_RANGE /*{vCCCC..v(CCCC+AA-1)}, meth@BBBB*/)
    GOTO_invoke(invokeInterface, true);
    OP_END

/* File: c/OP_UNUSED_79.cpp */
    HANDLE_OPCODE(OP_UNUSED_79)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_UNUSED_7A.cpp */
    HANDLE_OPCODE(OP_UNUSED_7A)
    if (code->reader) goto readerFailed;
    OP_END

/* File: c/OP_NEG_INT.cpp */
HANDLE_UNOP(OP_NEG_INT, "neg-int", -, ,)
    OP_END

/* File: c/OP_NOT_INT.cpp */
HANDLE_UNOP(OP_NOT_INT, "not-int", , ^ 0xffffffff,)
    OP_END

/* File: c/OP_NEG_LONG.cpp */
HANDLE_UNOP(OP_NEG_LONG, "neg-long", -, , _WIDE)
    OP_END

/* File: c/OP_NOT_LONG.cpp */
HANDLE_UNOP(OP_NOT_LONG, "not-long", , ^ 0xffffffffffffffffULL, _WIDE)
    OP_END

/* File: c/OP_NEG_FLOAT.cpp */
HANDLE_UNOP(OP_NEG_FLOAT, "neg-float", -, , _FLOAT)
    OP_END

/* File: c/OP_NEG_DOUBLE.cpp */
HANDLE_UNOP(OP_NEG_DOUBLE, "neg-double", -, , _DOUBLE)
    OP_END

/* File: c/OP_INT_TO_LONG.cpp */
HANDLE_NUMCONV(OP_INT_TO_LONG, "int-to-long", _INT, _WIDE)
    OP_END

/* File: c/OP_INT_TO_FLOAT.cpp */
HANDLE_NUMCONV(OP_INT_TO_FLOAT, "int-to-float", _INT, _FLOAT)
    OP_END

/* File: c/OP_INT_TO_DOUBLE.cpp */
HANDLE_NUMCONV(OP_INT_TO_DOUBLE, "int-to-double", _INT, _DOUBLE)
    OP_END

/* File: c/OP_LONG_TO_INT.cpp */
HANDLE_NUMCONV(OP_LONG_TO_INT, "long-to-int", _WIDE, _INT)
    OP_END

/* File: c/OP_LONG_TO_FLOAT.cpp */
HANDLE_NUMCONV(OP_LONG_TO_FLOAT, "long-to-float", _WIDE, _FLOAT)
    OP_END

/* File: c/OP_LONG_TO_DOUBLE.cpp */
HANDLE_NUMCONV(OP_LONG_TO_DOUBLE, "long-to-double", _WIDE, _DOUBLE)
    OP_END

/* File: c/OP_FLOAT_TO_INT.cpp */
HANDLE_FLOAT_TO_INT(OP_FLOAT_TO_INT, "float-to-int",
                    float, _FLOAT, s4, _INT)
    OP_END

/* File: c/OP_FLOAT_TO_LONG.cpp */
HANDLE_FLOAT_TO_INT(OP_FLOAT_TO_LONG, "float-to-long",
                    float, _FLOAT, s8, _WIDE)
    OP_END

/* File: c/OP_FLOAT_TO_DOUBLE.cpp */
HANDLE_NUMCONV(OP_FLOAT_TO_DOUBLE, "float-to-double", _FLOAT, _DOUBLE)
    OP_END

/* File: c/OP_DOUBLE_TO_INT.cpp */
HANDLE_FLOAT_TO_INT(OP_DOUBLE_TO_INT, "double-to-int",
                    double, _DOUBLE, s4, _INT)
    OP_END

/* File: c/OP_DOUBLE_TO_LONG.cpp */
HANDLE_FLOAT_TO_INT(OP_DOUBLE_TO_LONG, "double-to-long",
                    double, _DOUBLE, s8, _WIDE)
    OP_END

/* File: c/OP_DOUBLE_TO_FLOAT.cpp */
HANDLE_NUMCONV(OP_DOUBLE_TO_FLOAT, "double-to-float", _DOUBLE, _FLOAT)
    OP_END

/* File: c/OP_INT_TO_BYTE.cpp */
HANDLE_INT_TO_SMALL(OP_INT_TO_BYTE, "byte", s1)
    OP_END

/* File: c/OP_INT_TO_CHAR.cpp */
HANDLE_INT_TO_SMALL(OP_INT_TO_CHAR, "char", u2)
    OP_END

/* File: c/OP_INT_TO_SHORT.cpp */
HANDLE_INT_TO_SMALL(OP_INT_TO_SHORT, "short", s2)    /* want sign bit */
    OP_END

/* File: c/OP_ADD_INT.cpp */
HANDLE_OP_X_INT(OP_ADD_INT, "add", +, 0)
    OP_END

/* File: c/OP_SUB_INT.cpp */
HANDLE_OP_X_INT(OP_SUB_INT, "sub", -, 0)
    OP_END

/* File: c/OP_MUL_INT.cpp */
HANDLE_OP_X_INT(OP_MUL_INT, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_INT.cpp */
HANDLE_OP_X_INT(OP_DIV_INT, "div", /, 1)
    OP_END

/* File: c/OP_REM_INT.cpp */
HANDLE_OP_X_INT(OP_REM_INT, "rem", %, 2)
    OP_END

/* File: c/OP_AND_INT.cpp */
HANDLE_OP_X_INT(OP_AND_INT, "and", &, 0)
    OP_END

/* File: c/OP_OR_INT.cpp */
HANDLE_OP_X_INT(OP_OR_INT, "or", |, 0)
    OP_END

/* File: c/OP_XOR_INT.cpp */
HANDLE_OP_X_INT(OP_XOR_INT, "xor", ^, 0)
    OP_END

/* File: c/OP_SHL_INT.cpp */
HANDLE_OP_SHX_INT(OP_SHL_INT, "shl", (u4), <<)
    OP_END

/* File: c/OP_SHR_INT.cpp */
HANDLE_OP_SHX_INT(OP_SHR_INT, "shr", (s4), >>)
    OP_END

/* File: c/OP_USHR_INT.cpp */
HANDLE_OP_SHX_INT(OP_USHR_INT, "ushr", (u4), >>)
    OP_END

/* File: c/OP_ADD_LONG.cpp */
HANDLE_OP_X_LONG(OP_ADD_LONG, "add", +, 0)
    OP_END

/* File: c/OP_SUB_LONG.cpp */
HANDLE_OP_X_LONG(OP_SUB_LONG, "sub", -, 0)
    OP_END

/* File: c/OP_MUL_LONG.cpp */
HANDLE_OP_X_LONG(OP_MUL_LONG, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_LONG.cpp */
HANDLE_OP_X_LONG(OP_DIV_LONG, "div", /, 1)
    OP_END

/* File: c/OP_REM_LONG.cpp */
HANDLE_OP_X_LONG(OP_REM_LONG, "rem", %, 2)
    OP_END

/* File: c/OP_AND_LONG.cpp */
HANDLE_OP_X_LONG(OP_AND_LONG, "and", &, 0)
    OP_END

/* File: c/OP_OR_LONG.cpp */
HANDLE_OP_X_LONG(OP_OR_LONG, "or", |, 0)
    OP_END

/* File: c/OP_XOR_LONG.cpp */
HANDLE_OP_X_LONG(OP_XOR_LONG, "xor", ^, 0)
    OP_END

/* File: c/OP_SHL_LONG.cpp */
HANDLE_OP_SHX_LONG(OP_SHL_LONG, "shl", (u8), <<)
    OP_END

/* File: c/OP_SHR_LONG.cpp */
HANDLE_OP_SHX_LONG(OP_SHR_LONG, "shr", (s8), >>)
    OP_END

/* File: c/OP_USHR_LONG.cpp */
HANDLE_OP_SHX_LONG(OP_USHR_LONG, "ushr", (u8), >>)
    OP_END

/* File: c/OP_ADD_FLOAT.cpp */
HANDLE_OP_X_FLOAT(OP_ADD_FLOAT, "add", +)
    OP_END

/* File: c/OP_SUB_FLOAT.cpp */
HANDLE_OP_X_FLOAT(OP_SUB_FLOAT, "sub", -)
    OP_END

/* File: c/OP_MUL_FLOAT.cpp */
HANDLE_OP_X_FLOAT(OP_MUL_FLOAT, "mul", *)
    OP_END

/* File: c/OP_DIV_FLOAT.cpp */
HANDLE_OP_X_FLOAT(OP_DIV_FLOAT, "div", /)
    OP_END

/* File: c/OP_REM_FLOAT.cpp */
    HANDLE_OPCODE(OP_REM_FLOAT /*vAA, vBB, vCC*/)
    {
        u2 &srcRegs = decoded.srcRegs;
        vdst = INST_AA(inst);
        srcRegs = FETCH(1);
        vsrc1 = srcRegs & 0xff;
        vsrc2 = srcRegs >> 8;
        ILOGV("|%s-float v%d,v%d,v%d", "mod", vdst, vsrc1, vsrc2);
        SET_REGISTER_FLOAT(vdst,
                           fmodf(GET_REGISTER_FLOAT(vsrc1),
                                 GET_REGISTER_FLOAT(vsrc2)));
    }
    FINISH(2);
    OP_END

/* File: c/OP_ADD_DOUBLE.cpp */
HANDLE_OP_X_DOUBLE(OP_ADD_DOUBLE, "add", +)
    OP_END

/* File: c/OP_SUB_DOUBLE.cpp */
HANDLE_OP_X_DOUBLE(OP_SUB_DOUBLE, "sub", -)
    OP_END

/* File: c/OP_MUL_DOUBLE.cpp */
HANDLE_OP_X_DOUBLE(OP_MUL_DOUBLE, "mul", *)
    OP_END

/* File: c/OP_DIV_DOUBLE.cpp */
HANDLE_OP_X_DOUBLE(OP_DIV_DOUBLE, "div", /)
    OP_END

/* File: c/OP_REM_DOUBLE.cpp */
    HANDLE_OPCODE(OP_REM_DOUBLE /*vAA, vBB, vCC*/)
    {
        u2 &srcRegs = decoded.srcRegs;
        vdst = INST_AA(inst);
        srcRegs = FETCH(1);
        vsrc1 = srcRegs & 0xff;
        vsrc2 = srcRegs >> 8;
        ILOGV("|%s-double v%d,v%d,v%d", "mod", vdst, vsrc1, vsrc2);
        SET_REGISTER_DOUBLE(vdst,
                            fmod(GET_REGISTER_DOUBLE(vsrc1),
                                 GET_REGISTER_DOUBLE(vsrc2)));
    }
    FINISH(2);
    OP_END

/* File: c/OP_ADD_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_ADD_INT_2ADDR, "add", +, 0)
    OP_END

/* File: c/OP_SUB_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_SUB_INT_2ADDR, "sub", -, 0)
    OP_END

/* File: c/OP_MUL_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_MUL_INT_2ADDR, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_DIV_INT_2ADDR, "div", /, 1)
    OP_END

/* File: c/OP_REM_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_REM_INT_2ADDR, "rem", %, 2)
    OP_END

/* File: c/OP_AND_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_AND_INT_2ADDR, "and", &, 0)
    OP_END

/* File: c/OP_OR_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_OR_INT_2ADDR, "or", |, 0)
    OP_END

/* File: c/OP_XOR_INT_2ADDR.cpp */
HANDLE_OP_X_INT_2ADDR(OP_XOR_INT_2ADDR, "xor", ^, 0)
    OP_END

/* File: c/OP_SHL_INT_2ADDR.cpp */
HANDLE_OP_SHX_INT_2ADDR(OP_SHL_INT_2ADDR, "shl", (u4), <<)
    OP_END

/* File: c/OP_SHR_INT_2ADDR.cpp */
HANDLE_OP_SHX_INT_2ADDR(OP_SHR_INT_2ADDR, "shr", (s4), >>)
    OP_END

/* File: c/OP_USHR_INT_2ADDR.cpp */
HANDLE_OP_SHX_INT_2ADDR(OP_USHR_INT_2ADDR, "ushr", (u4), >>)
    OP_END

/* File: c/OP_ADD_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_ADD_LONG_2ADDR, "add", +, 0)
    OP_END

/* File: c/OP_SUB_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_SUB_LONG_2ADDR, "sub", -, 0)
    OP_END

/* File: c/OP_MUL_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_MUL_LONG_2ADDR, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_DIV_LONG_2ADDR, "div", /, 1)
    OP_END

/* File: c/OP_REM_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_REM_LONG_2ADDR, "rem", %, 2)
    OP_END

/* File: c/OP_AND_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_AND_LONG_2ADDR, "and", &, 0)
    OP_END

/* File: c/OP_OR_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_OR_LONG_2ADDR, "or", |, 0)
    OP_END

/* File: c/OP_XOR_LONG_2ADDR.cpp */
HANDLE_OP_X_LONG_2ADDR(OP_XOR_LONG_2ADDR, "xor", ^, 0)
    OP_END

/* File: c/OP_SHL_LONG_2ADDR.cpp */
HANDLE_OP_SHX_LONG_2ADDR(OP_SHL_LONG_2ADDR, "shl", (u8), <<)
    OP_END

/* File: c/OP_SHR_LONG_2ADDR.cpp */
HANDLE_OP_SHX_LONG_2ADDR(OP_SHR_LONG_2ADDR, "shr", (s8), >>)
    OP_END

/* File: c/OP_USHR_LONG_2ADDR.cpp */
HANDLE_OP_SHX_LONG_2ADDR(OP_USHR_LONG_2ADDR, "ushr", (u8), >>)
    OP_END

/* File: c/OP_ADD_FLOAT_2ADDR.cpp */
HANDLE_OP_X_FLOAT_2ADDR(OP_ADD_FLOAT_2ADDR, "add", +)
    OP_END

/* File: c/OP_SUB_FLOAT_2ADDR.cpp */
HANDLE_OP_X_FLOAT_2ADDR(OP_SUB_FLOAT_2ADDR, "sub", -)
    OP_END

/* File: c/OP_MUL_FLOAT_2ADDR.cpp */
HANDLE_OP_X_FLOAT_2ADDR(OP_MUL_FLOAT_2ADDR, "mul", *)
    OP_END

/* File: c/OP_DIV_FLOAT_2ADDR.cpp */
HANDLE_OP_X_FLOAT_2ADDR(OP_DIV_FLOAT_2ADDR, "div", /)
    OP_END

/* File: c/OP_REM_FLOAT_2ADDR.cpp */
    HANDLE_OPCODE(OP_REM_FLOAT_2ADDR /*vA, vB*/)
    vdst = INST_A(inst);
    vsrc1 = INST_B(inst);
    ILOGV("|%s-float-2addr v%d,v%d", "mod", vdst, vsrc1);
    SET_REGISTER_FLOAT(vdst,
                       fmodf(GET_REGISTER_FLOAT(vdst),
                             GET_REGISTER_FLOAT(vsrc1)));
    FINISH(1);
    OP_END

/* File: c/OP_ADD_DOUBLE_2ADDR.cpp */
HANDLE_OP_X_DOUBLE_2ADDR(OP_ADD_DOUBLE_2ADDR, "add", +)
    OP_END

/* File: c/OP_SUB_DOUBLE_2ADDR.cpp */
HANDLE_OP_X_DOUBLE_2ADDR(OP_SUB_DOUBLE_2ADDR, "sub", -)
    OP_END

/* File: c/OP_MUL_DOUBLE_2ADDR.cpp */
HANDLE_OP_X_DOUBLE_2ADDR(OP_MUL_DOUBLE_2ADDR, "mul", *)
    OP_END

/* File: c/OP_DIV_DOUBLE_2ADDR.cpp */
HANDLE_OP_X_DOUBLE_2ADDR(OP_DIV_DOUBLE_2ADDR, "div", /)
    OP_END

/* File: c/OP_REM_DOUBLE_2ADDR.cpp */
    HANDLE_OPCODE(OP_REM_DOUBLE_2ADDR /*vA, vB*/)
    vdst = INST_A(inst);
    vsrc1 = INST_B(inst);
    ILOGV("|%s-double-2addr v%d,v%d", "mod", vdst, vsrc1);
    SET_REGISTER_DOUBLE(vdst,
                        fmod(GET_REGISTER_DOUBLE(vdst),
                             GET_REGISTER_DOUBLE(vsrc1)));
    FINISH(1);
    OP_END

/* File: c/OP_ADD_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_ADD_INT_LIT16, "add", +, 0)
    OP_END

/* File: c/OP_RSUB_INT.cpp */
    HANDLE_OPCODE(OP_RSUB_INT /*vA, vB, #+CCCC*/)
    {
        vdst = INST_A(inst);
        vsrc1 = INST_B(inst);
        vsrc2 = FETCH(1);
        ILOGV("|rsub-int v%d,v%d,#+0x%04x", vdst, vsrc1, vsrc2);
        SET_REGISTER(vdst, (s2) vsrc2 - (s4) GET_REGISTER(vsrc1));
    }
    FINISH(2);
    OP_END

/* File: c/OP_MUL_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_MUL_INT_LIT16, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_DIV_INT_LIT16, "div", /, 1)
    OP_END

/* File: c/OP_REM_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_REM_INT_LIT16, "rem", %, 2)
    OP_END

/* File: c/OP_AND_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_AND_INT_LIT16, "and", &, 0)
    OP_END

/* File: c/OP_OR_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_OR_INT_LIT16, "or", |, 0)
    OP_END

/* File: c/OP_XOR_INT_LIT16.cpp */
HANDLE_OP_X_INT_LIT16(OP_XOR_INT_LIT16, "xor", ^, 0)
    OP_END

/* File: c/OP_ADD_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_ADD_INT_LIT8, "add", +, 0)
    OP_END

/* File: c/OP_RSUB_INT_LIT8.cpp */
    HANDLE_OPCODE(OP_RSUB_INT_LIT8 /*vAA, vBB, #+CC*/)
    {
        u2 &litInfo = decoded.litInfo;
        vdst = INST_AA(inst);
        litInfo = FETCH(1);
        vsrc1 = litInfo & 0xff;
        vsrc2 = litInfo >> 8;
        ILOGV("|%s-int/lit8 v%d,v%d,#+0x%02x", "rsub", vdst, vsrc1,
              vsrc2);
        SET_REGISTER(vdst, (s1) vsrc2 - (s4) GET_REGISTER(vsrc1));
    }
    FINISH(2);
    OP_END

/* File: c/OP_MUL_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_MUL_INT_LIT8, "mul", *, 0)
    OP_END

/* File: c/OP_DIV_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_DIV_INT_LIT8, "div", /, 1)
    OP_END

/* File: c/OP_REM_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_REM_INT_LIT8, "rem", %, 2)
    OP_END

/* File: c/OP_AND_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_AND_INT_LIT8, "and", &, 0)
    OP_END

/* File: c/OP_OR_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_OR_INT_LIT8, "or", |, 0)
    OP_END

/* File: c/OP_XOR_INT_LIT8.cpp */
HANDLE_OP_X_INT_LIT8(OP_XOR_INT_LIT8, "xor", ^, 0)
    OP_END

/* File: c/OP_SHL_INT_LIT8.cpp */
HANDLE_OP_SHX_INT_LIT8(OP_SHL_INT_LIT8, "shl", (u4), <<)
    OP_END

/* File: c/OP_SHR_INT_LIT8.cpp */
HANDLE_OP_SHX_INT_LIT8(OP_SHR_INT_LIT8, "shr", (s4), >>)
    OP_END

/* File: c/OP_USHR_INT_LIT8.cpp */
HANDLE_OP_SHX_INT_LIT8(OP_USHR_INT_LIT8, "ushr", (u4), >>)
    OP_END

    //不用实现odex指令
    HANDLE_OPCODE(OP_IGET_BOOLEAN_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_BYTE_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_CHAR_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_SHORT_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_OBJECT_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IGET_WIDE_QUICK)
    OP_END

    HANDLE_OPCODE(OP_IPUT_BOOLEAN_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_BYTE_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_CHAR_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_SHORT_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_OBJECT_QUICK)
    OP_END
    HANDLE_OPCODE(OP_IPUT_WIDE_QUICK)
    OP_END

    HANDLE_OPCODE(OP_RETURN_VOID_NO_BARRIER)
    OP_END
    HANDLE_OPCODE(OP_INVOKE_VIRTUAL_QUICK)
    OP_END
    HANDLE_OPCODE(OP_INVOKE_VIRTUAL_QUICK_RANGE)
    OP_END

    HANDLE_OPCODE(OP_UNUSED_F3)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F4)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F5)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F6)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F7)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F8)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_UNUSED_F9)
    if (code->reader) goto readerFailed;
    OP_END

    //todo 实现高版本指令
    HANDLE_OPCODE(OP_INVOKE_POLYMORPHIC)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_INVOKE_POLYMORPHIC_RANGE)
    if (code->reader) goto readerFailed;
    OP_END

    HANDLE_OPCODE(OP_INVOKE_CUSTOM)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_INVOKE_CUSTOM_RANGE)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_CONST_METHOD_HANDLE)
    if (code->reader) goto readerFailed;
    OP_END
    HANDLE_OPCODE(OP_CONST_METHOD_TYPE)
    if (code->reader) goto readerFailed;
    OP_END
/*
 * In portable interp, most unused opcodes will fall through to here.
 */

/* File: c/gotoTargets.cpp */
/*
 * C footer.  This has some common code shared by the various targets.
 */

/*
 * Everything from here on is a "goto target".  In the basic interpreter
 * we jump into these targets and then jump directly to the handler for
 * next instruction.  Here, these are subroutines that return to the caller.
 */

    GOTO_TARGET(filledNewArray, bool methodCallRange, bool)
    {
        jarray newArray;
        char typeCh;
        const char *type;
        int i;
        u4 &arg5 = decoded.arg5;

        ref = FETCH(1);             /* class ref */
        vdst = FETCH(2);            /* first 4 regs -or- range base */

        if (methodCallRange) {
            vsrc1 = INST_AA(inst);  /* #of elements */
            arg5 = -1;              /* silence compiler warning */
            ILOGV("|filled-new-array-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
        } else {
            arg5 = INST_A(inst);
            vsrc1 = INST_B(inst);   /* #of elements */
            if (vsrc1 > 5) goto readerFailed;
            ILOGV("|filled-new-array args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1, ref, vdst, arg5);
        }
        type = dvmResolver->dvmResolveTypeUtf(env, ref);
        if (type == NULL) {
            GOTO_exceptionThrown();
        }
        if (type[0] != '[') {
            if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);
            dvmThrowInternalError(env, "bad filled array type");
            GOTO_exceptionThrown();
        }

        /*
         * Create an array of the specified type.
         */
        LOGVV("+++ filled-new-array type is '%s'", type);
        typeCh = type[1];
        if (typeCh == 'D' || typeCh == 'J') {
            if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);
            /* category 2 primitives not allowed */
            dvmThrowRuntimeException(env,
                                     "bad filled array req");
            GOTO_exceptionThrown();
        } else if (typeCh != 'Z' && typeCh != 'B' && typeCh != 'C'
                && typeCh != 'S' && typeCh != 'I' && typeCh != 'F'
                && typeCh != 'L' && typeCh != '[') {
            if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);
            dvmThrowInternalError(env, "bad filled array type");
            GOTO_exceptionThrown();
        }
        NEW_ARRAY(typeCh, type + 1, vsrc1);
        if (dvmResolver->dvmReleaseTypeUtf) dvmResolver->dvmReleaseTypeUtf(type);

        if (newArray == NULL)
            GOTO_exceptionThrown();
        ScopedLocalRef<jarray> newArrayGuard(env, newArray);

        /*
         * Fill in the elements.  It's legal for vsrc1 to be zero.
         */
        if (methodCallRange) {
            for (i = 0; i < vsrc1; i++) {
                SET_ARRAY_ELEMENT(typeCh, newArrayGuard.get(), i, vdst + i);
                if (wrapper->ExceptionCheck(env)) {
                    GOTO_exceptionThrown();
                }
            }
        } else {
            if (vsrc1 == 5) {
                SET_ARRAY_ELEMENT(typeCh, newArrayGuard.get(), 4, arg5);
                if (wrapper->ExceptionCheck(env)) {
                    GOTO_exceptionThrown();
                }
                vsrc1--;
            }
            for (i = 0; i < vsrc1; i++) {
                SET_ARRAY_ELEMENT(typeCh, newArrayGuard.get(), i, vdst & 0x0f);
                if (wrapper->ExceptionCheck(env)) {
                    GOTO_exceptionThrown();
                }
                vdst >>= 4;
            }
        }

        retval.l = newArrayGuard.release();
    }
    FINISH_INVOKE(3, 'L');
    GOTO_TARGET_END


    GOTO_TARGET(invokeVirtual, bool methodCallRange, bool)
    {
        jobject thisPtr;


        vsrc1 = INST_AA(inst);      /* AA (count) or BA (count + arg 5) */
        ref = FETCH(1);             /* method ref */
        vdst = FETCH(2);            /* 4 regs -or- first reg */

/*
 * The object against which we are executing a method is always
 * in the first argument.
 */
        if (methodCallRange) {
            assert(vsrc1 > 0);
            ILOGV("|invoke-virtual-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst);
        } else {
            assert((vsrc1 >> 4) > 0);
            ILOGV("|invoke-virtual args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1 >> 4, ref, vdst, vsrc1 & 0x0f);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst & 0x0f);
        }

        if (thisPtr == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }

        methodToCall = dvmResolver->dvmResolveMethod(env, ref, false);

        if (methodToCall == NULL) {
            GOTO_exceptionThrown();
        }

        INVOKE_METHOD(
                {
                    switch (returnCh) {
                        case 'Z':
                            retval.i = wrapper->CallBooleanMethodA(env,
                                                                   thisPtr,
                                                                   methodToCall->methodId,
                                                                   args + 1);
                            break;
                        case 'B':
                            retval.i = wrapper->CallByteMethodA(env,
                                                                thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'C':
                            retval.i = wrapper->CallCharMethodA(env,
                                                                thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'S':
                            retval.i = wrapper->CallShortMethodA(env,
                                                                 thisPtr,
                                                                 methodToCall->methodId,
                                                                 args + 1);
                            break;
                        case 'I':
                            retval.i = wrapper->CallIntMethodA(env,
                                                               thisPtr,
                                                               methodToCall->methodId,
                                                               args + 1);
                            break;
                        case 'F':
                            retval.f = wrapper->CallFloatMethodA(env,
                                                                 thisPtr,
                                                                 methodToCall->methodId,
                                                                 args + 1);
                            break;
                        case 'J':
                            retval.j = wrapper->CallLongMethodA(env,
                                                                thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'D':
                            retval.d = wrapper->CallDoubleMethodA(env,
                                                                  thisPtr,
                                                                  methodToCall->methodId,
                                                                  args + 1);
                            break;
                        case 'L':
                            retval.l = wrapper->CallObjectMethodA(env,
                                                                  thisPtr,
                                                                  methodToCall->methodId,
                                                                  args + 1);
                            break;
                        case 'V':
                            wrapper->CallVoidMethodA(env,
                                                     thisPtr,
                                                     methodToCall->methodId,
                                                     args + 1);
                            break;
                        default:;
                    }

                });
    }
    GOTO_TARGET_END

    GOTO_TARGET(invokeSuper, bool methodCallRange)
    {
        jobject thisPtr;

        vsrc1 = INST_AA(inst);      /* AA (count) or BA (count + arg 5) */
        ref = FETCH(1);             /* method ref */
        vdst = FETCH(2);            /* 4 regs -or- first reg */

        if (methodCallRange) {
            ILOGV("|invoke-super-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst);
        } else {
            ILOGV("|invoke-super args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1 >> 4, ref, vdst, vsrc1 & 0x0f);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst & 0x0f);
        }

        if (thisPtr == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }

        methodToCall = dvmResolver->dvmResolveMethod(env, ref, false);

        if (methodToCall == NULL) {
            GOTO_exceptionThrown();
        }

        INVOKE_METHOD(
                {
                    ScopedLocalRef<jclass> clazz(env, dvmResolver->dvmResolveClass(env, methodToCall->classIdx));
                    if (clazz.get() == NULL) {
                        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Class resolve failed");
                    } else switch (returnCh) {
                        case 'Z':
                            retval.i = wrapper->CallNonvirtualBooleanMethodA(env,
                                                                             thisPtr,
                                                                             clazz.get(),
                                                                             methodToCall->methodId,
                                                                             args + 1);
                            break;
                        case 'B':
                            retval.i = wrapper->CallNonvirtualByteMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'C':
                            retval.i = wrapper->CallNonvirtualCharMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'S':
                            retval.i = wrapper->CallNonvirtualShortMethodA(env,
                                                                           thisPtr,
                                                                           clazz.get(),
                                                                           methodToCall->methodId,
                                                                           args + 1);
                            break;
                        case 'I':
                            retval.i = wrapper->CallNonvirtualIntMethodA(env,
                                                                         thisPtr,
                                                                         clazz.get(),
                                                                         methodToCall->methodId,
                                                                         args + 1);
                            break;
                        case 'F':
                            retval.f = wrapper->CallNonvirtualFloatMethodA(env,
                                                                           thisPtr,
                                                                           clazz.get(),
                                                                           methodToCall->methodId,
                                                                           args + 1);
                            break;
                        case 'J':
                            retval.j = wrapper->CallNonvirtualLongMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'D':
                            retval.d = wrapper->CallNonvirtualDoubleMethodA(env,
                                                                            thisPtr,
                                                                            clazz.get(),
                                                                            methodToCall->methodId,
                                                                            args + 1);
                            break;
                        case 'L':
                            retval.l = wrapper->CallNonvirtualObjectMethodA(env,
                                                                            thisPtr,
                                                                            clazz.get(),
                                                                            methodToCall->methodId,
                                                                            args + 1);
                            break;
                        case 'V':
                            wrapper->CallNonvirtualVoidMethodA(env,
                                                               thisPtr,
                                                               clazz.get(),
                                                               methodToCall->methodId,
                                                               args + 1);
                            break;
                        default:;
                    }
                });

    }
    GOTO_TARGET_END

    GOTO_TARGET(invokeInterface, bool methodCallRange)
    {
        jobject thisPtr;


        vsrc1 = INST_AA(inst);      /* AA (count) or BA (count + arg 5) */
        ref = FETCH(1);             /* method ref */
        vdst = FETCH(2);            /* 4 regs -or- first reg */

/*
 * The object against which we are executing a method is always
 * in the first argument.
 */
        if (methodCallRange) {
            assert(vsrc1 > 0);
            ILOGV("|invoke-interface-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst);
        } else {
            assert((vsrc1 >> 4) > 0);
            ILOGV("|invoke-interface args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1 >> 4, ref, vdst, vsrc1 & 0x0f);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst & 0x0f);
        }
        if (thisPtr == NULL) {
            dvmThrowNullPointerException(env,
                                         NULL);
            GOTO_exceptionThrown();
        }
        methodToCall = dvmResolver->dvmResolveMethod(env, ref, false);

        if (methodToCall == NULL) {
            GOTO_exceptionThrown();
        }
        INVOKE_METHOD(
                {
                    switch (returnCh) {
                        case 'Z':
                            retval.i = wrapper->CallBooleanMethodA(env, thisPtr,
                                                                   methodToCall->methodId,
                                                                   args + 1);
                            break;
                        case 'B':
                            retval.i = wrapper->CallByteMethodA(env, thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'C':
                            retval.i = wrapper->CallCharMethodA(env, thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'S':
                            retval.i = wrapper->CallShortMethodA(env, thisPtr,
                                                                 methodToCall->methodId,
                                                                 args + 1);
                            break;
                        case 'I':
                            retval.i = wrapper->CallIntMethodA(env, thisPtr, methodToCall->methodId,
                                                               args + 1);
                            break;
                        case 'F':
                            retval.f = wrapper->CallFloatMethodA(env, thisPtr,
                                                                 methodToCall->methodId,
                                                                 args + 1);
                            break;
                        case 'J':
                            retval.j = wrapper->CallLongMethodA(env, thisPtr,
                                                                methodToCall->methodId,
                                                                args + 1);
                            break;
                        case 'D':
                            retval.d = wrapper->CallDoubleMethodA(env, thisPtr,
                                                                  methodToCall->methodId,
                                                                  args + 1);
                            break;
                        case 'L':
                            retval.l = wrapper->CallObjectMethodA(env, thisPtr,
                                                                  methodToCall->methodId,
                                                                  args + 1);
                            break;
                        case 'V':
                            wrapper->CallVoidMethodA(env, thisPtr, methodToCall->methodId,
                                                     args + 1);
                            break;
                        default:;
                    }

                });
    }
    GOTO_TARGET_END

    GOTO_TARGET(invokeDirect, bool methodCallRange)
    {
        jobject thisPtr;


        vsrc1 = INST_AA(inst);      /* AA (count) or BA (count + arg 5) */
        ref = FETCH(1);             /* method ref */
        vdst = FETCH(2);            /* 4 regs -or- first reg */

        if (methodCallRange) {
            ILOGV("|invoke-direct-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst);
        } else {
            ILOGV("|invoke-direct args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1 >> 4, ref, vdst, vsrc1 & 0x0f);
            thisPtr = GET_REGISTER_AS_OBJECT(vdst & 0x0f);
        }
        if (thisPtr == NULL) {
            dvmThrowNullPointerException(env, NULL);
            GOTO_exceptionThrown();
        }

        methodToCall = dvmResolver->dvmResolveMethod(env, ref, false);

        if (methodToCall == NULL) {
            GOTO_exceptionThrown();
        }

        INVOKE_METHOD(
                {
                    ScopedLocalRef<jclass> clazz(env, dvmResolver->dvmResolveClass(env, methodToCall->classIdx));
                    if (clazz.get() == NULL) {
                        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Class resolve failed");
                    } else switch (returnCh) {
                        case 'Z':
                            retval.i = wrapper->CallNonvirtualBooleanMethodA(env,
                                                                             thisPtr,
                                                                             clazz.get(),
                                                                             methodToCall->methodId,
                                                                             args + 1);
                            break;
                        case 'B':
                            retval.i = wrapper->CallNonvirtualByteMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'C':
                            retval.i = wrapper->CallNonvirtualCharMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'S':
                            retval.i = wrapper->CallNonvirtualShortMethodA(env,
                                                                           thisPtr,
                                                                           clazz.get(),
                                                                           methodToCall->methodId,
                                                                           args + 1);
                            break;
                        case 'I':
                            retval.i = wrapper->CallNonvirtualIntMethodA(env,
                                                                         thisPtr,
                                                                         clazz.get(),
                                                                         methodToCall->methodId,
                                                                         args + 1);
                            break;
                        case 'F':
                            retval.f = wrapper->CallNonvirtualFloatMethodA(env,
                                                                           thisPtr,
                                                                           clazz.get(),
                                                                           methodToCall->methodId,
                                                                           args + 1);
                            break;
                        case 'J':
                            retval.j = wrapper->CallNonvirtualLongMethodA(env,
                                                                          thisPtr,
                                                                          clazz.get(),
                                                                          methodToCall->methodId,
                                                                          args + 1);
                            break;
                        case 'D':
                            retval.d = wrapper->CallNonvirtualDoubleMethodA(env,
                                                                            thisPtr,
                                                                            clazz.get(),
                                                                            methodToCall->methodId,
                                                                            args + 1);
                            break;
                        case 'L':
                            retval.l = wrapper->CallNonvirtualObjectMethodA(env,
                                                                            thisPtr,
                                                                            clazz.get(),
                                                                            methodToCall->methodId,
                                                                            args + 1);
                            break;
                        case 'V':
                            if (gVm.clsString != NULL
                                    && wrapper->IsSameObject(env, clazz.get(), gVm.clsString)
                                    && !wrapper->IsInstanceOf(env, thisPtr, gVm.clsString)) {
                                jobject strObj = wrapper->NewObjectA(env,
                                                                     clazz.get(),
                                                                     methodToCall->methodId,
                                                                     args + 1);
                                if (strObj != NULL && !wrapper->ExceptionCheck(env)) {
                                    const u4 thisReg = methodCallRange ? vdst : (vdst & 0x0f);
                                    const u4 scanLimit = regCap ? regCap : (thisReg + 1);
                                    for (u4 reg = 0; reg < scanLimit; ++reg) {
                                        if (reg != thisReg && fp_flags[reg] && fp[reg] != 0
                                                && wrapper->IsSameObject(env, (jobject) fp[reg], thisPtr)) {
                                            jobject aliasRef = wrapper->NewLocalRef(env, strObj);
                                            if (aliasRef == NULL) {
                                                wrapper->DeleteLocalRef(env, strObj);
                                                strObj = NULL;
                                                break;
                                            }
                                            DELETE_LOCAL_REF_CHECKED(reg);
                                            fp[reg] = (regptr_t) aliasRef;
                                            fp_flags[reg] = 1;
                                        }
                                    }
                                    if (strObj != NULL) {
                                        SET_REGISTER_AS_OBJECT(thisReg, strObj);
                                    }
                                } else if (strObj != NULL) {
                                    wrapper->DeleteLocalRef(env, strObj);
                                }
                            } else {
                                wrapper->CallNonvirtualVoidMethodA(env,
                                                                   thisPtr,
                                                                   clazz.get(),
                                                                   methodToCall->methodId,
                                                                   args + 1);
                            }
                            break;
                        default:;
                    }
                });

    }
    GOTO_TARGET_END

    GOTO_TARGET(invokeStatic, bool methodCallRange)
    {

        vsrc1 = INST_AA(inst);      /* AA (count) or BA (count + arg 5) */
        ref = FETCH(1);             /* method ref */
        vdst = FETCH(2);            /* 4 regs -or- first reg */

        if (methodCallRange)
            ILOGV("|invoke-static-range args=%d @0x%04x {regs=v%d-v%d}",
                  vsrc1, ref, vdst, vdst + vsrc1 - 1);
        else
            ILOGV("|invoke-static args=%d @0x%04x {regs=0x%04x %x}",
                  vsrc1 >> 4, ref, vdst, vsrc1 & 0x0f);

        methodToCall = dvmResolver->dvmResolveMethod(env, ref, true);

        if (methodToCall == NULL) {
            GOTO_exceptionThrown();
        }

        INVOKE_STATIC_METHOD(
                {
                    ScopedLocalRef<jclass> clazz(env, dvmResolver->dvmResolveClass(env, methodToCall->classIdx));
                    if (clazz.get() == NULL) {
                        if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Class resolve failed");
                    } else switch (returnCh) {
                        case 'Z':
                            retval.i = wrapper->CallStaticBooleanMethodA(env, clazz.get(),
                                                                         methodToCall->methodId,
                                                                         args);
                            break;
                        case 'B':
                            retval.i = wrapper->CallStaticByteMethodA(env, clazz.get(),
                                                                      methodToCall->methodId,
                                                                      args);
                            break;
                        case 'C':
                            retval.i = wrapper->CallStaticCharMethodA(env, clazz.get(),
                                                                      methodToCall->methodId,
                                                                      args);
                            break;
                        case 'S':
                            retval.i = wrapper->CallStaticShortMethodA(env, clazz.get(),
                                                                       methodToCall->methodId,
                                                                       args);
                            break;
                        case 'I':
                            retval.i = wrapper->CallStaticIntMethodA(env, clazz.get(),
                                                                     methodToCall->methodId,
                                                                     args);
                            break;
                        case 'F':
                            retval.f = wrapper->CallStaticFloatMethodA(env, clazz.get(),
                                                                       methodToCall->methodId,
                                                                       args);
                            break;
                        case 'J':
                            retval.j = wrapper->CallStaticLongMethodA(env, clazz.get(),
                                                                      methodToCall->methodId,
                                                                      args);
                            break;
                        case 'D':
                            retval.d = wrapper->CallStaticDoubleMethodA(env, clazz.get(),
                                                                        methodToCall->methodId,
                                                                        args);
                            break;
                        case 'L':
                            retval.l = wrapper->CallStaticObjectMethodA(env, clazz.get(),
                                                                        methodToCall->methodId,
                                                                        args);
                            break;
                        case 'V':
                            wrapper->CallStaticVoidMethodA(env, clazz.get(), methodToCall->methodId,
                                                           args);
                            break;
                        default:;
                    }
                });
    }
    GOTO_TARGET_END



/*
 * General handling for return-void, return, and return-wide.  Put the
 * return value in "retval" before jumping here.
 */
    GOTO_TARGET(returnFromMethod)
    {
        goto decodedExit;
    }
    GOTO_TARGET_END


/*
 * Jump here when the code throws an exception.
 *
 * By the time we get here, the Throwable has been created and the stack
 * trace has been saved off.
 */
    GOTO_TARGET(exceptionThrown)
    {
        int &catchRelPc = decoded.catchRelPc;

        PERIODIC_CHECKS(0);

        ScopedLocalRef<jthrowable> exception(env, wrapper->ExceptionOccurred(env));
        wrapper->ExceptionClear(env);
        if (exception.get() == NULL) {
            dvmThrowInternalError(env, "Missing pending exception");
            retval = {};
            GOTO_bail();
        }
        ILOGV("Handling exception %p at :%d",
              exception.get(), pc);


/*
 * We need to unroll to the catch block or the nearest "break"
 * frame.
 *
 * A break frame could indicate that we have reached an intermediate
 * native call, or have gone off the top of the stack and the thread
 * needs to exit.  Either way, we return from here, leaving the
 * exception raised.
 *
 * If we do find a catch block, we want to transfer execution to
 * that point.
 *
 * Note this can cause an exception while resolving classes in
 * the "catch" blocks.
 */
        // Legacy development fixtures without a sized exception span retain their explicit adapter.
        catchRelPc = (!code->reader && code->triesHandlers && !code->triesByteSize)
                ? dvmFindCatchBlock(env, dvmResolver, pc, exception.get(),
                                    (TryCatchHandler *) code->triesHandlers)
                : dvmFindCatchBlockReader(env, dvmResolver, pc, exception.get(), reader);

        if (catchRelPc < 0 || !reader.target(catchRelPc)) {
/* falling through to JNI code or off the bottom of the stack */
            wrapper->Throw(env, exception.get());
#if defined(NMMP_TEST_DECODE_WIPE)
            decodedExitReason = NMMP_DECODE_UNCAUGHT;
#endif
            GOTO_bail();
        }
        pc = uint32_t(catchRelPc);

/*
 * Restore the exception if the handler wants it.
 *
 * The Dalvik spec mandates that, if an exception handler wants to
 * do something with the exception, the first instruction executed
 * must be "move-exception".  We can pass the exception along
 * through the thread struct, and let the move-exception instruction
 * clear it for us.
 *
 * If the handler doesn't call move-exception, we don't want to
 * finish here with an exception still pending.
 */
        if (INST_INST(FETCH(0)) == OP_MOVE_EXCEPTION) {
            wrapper->Throw(env, exception.get());
        }

    }
    FINISH(0);
    GOTO_TARGET_END


/* File: portable/enddefs.cpp */
/*--- end of opcodes ---*/

    readerFailed:
#if defined(NMMP_TEST_DECODE_WIPE)
    decodedExitReason = NMMP_DECODE_READER_FAILED;
#endif
    free(activeArgs); activeArgs = nullptr;
    if (heldMonitorCount > 0) {
        jthrowable savedException = wrapper->ExceptionOccurred(env);
        if (savedException != NULL) wrapper->ExceptionClear(env);
        while (heldMonitorCount > 0) {
            jobject monitorObj = heldMonitors[--heldMonitorCount];
            heldMonitors[heldMonitorCount] = NULL;
            wrapper->MonitorExit(env, monitorObj);
            if (wrapper->ExceptionCheck(env)) wrapper->ExceptionClear(env);
            wrapper->DeleteLocalRef(env, monitorObj);
        }
        if (savedException != NULL) {
            wrapper->Throw(env, savedException);
            wrapper->DeleteLocalRef(env, savedException);
        }
    }
    if (!wrapper->ExceptionCheck(env)) dvmThrowInternalError(env, "Invalid VM reader access");
    retval = {};
    bail:
    ILOGD("|-- Leaving interpreter loop");      // note "curMethod" may be NULL
    decodedExit:
    while (heldMonitorCount > 0) {
        jobject monitorObj = heldMonitors[--heldMonitorCount];
        heldMonitors[heldMonitorCount] = NULL;
        wrapper->DeleteLocalRef(env, monitorObj);
    }
#if defined(NMMP_TEST_DECODE_WIPE)
    nmmpObserveDecodedState(&decoded, NMMP_DECODE_BEFORE_WIPE, decodedExitReason);
#endif
    nmmpWipeDecoded(&decoded, sizeof(decoded));
#if defined(NMMP_TEST_DECODE_WIPE)
    nmmpObserveDecodedState(&decoded, NMMP_DECODE_AFTER_WIPE, decodedExitReason);
#endif
    return retval;

}


#ifdef __cplusplus
}
#endif
