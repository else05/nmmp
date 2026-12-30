package com.nmmedit.apkprotect.dex2c.converter.structs;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.SwitchLabelElement;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.ExceptionHandler;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.debug.DebugItem;
import com.android.tools.smali.dexlib2.iface.debug.LineNumber;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.*;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.util.MethodUtil;
import com.nmmedit.apkprotect.dex2c.converter.ClassAnalyzer;
import com.nmmedit.apkprotect.util.Pair;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import java.util.*;

/**
 * Splits R8 horizontally merged synthetic switch dispatchers (e.g. {@code $$ExternalSyntheticLambda}
 * classes that merge framework/Compose UI lambdas and protected business lambdas into one
 * {@code packed-switch}/{@code sparse-switch}) so that only matched switch cases run in the NMMP
 * VM while unmatched UI/framework cases remain native DEX bytecode executed by ART JIT.
 *
 * <p>All protected case instructions, payloads, and try/catch blocks are stripped from the shell
 * DEX method and replaced by a direct call to a private native helper method on the same class.
 * Any unsupported structure safely returns {@code null} to fall back to whole-method conversion.
 */
public final class SwitchCaseOutliner {

    private SwitchCaseOutliner() {
    }

    public static final class OutlineResult {
        public final Pair<List<? extends Method>, Method> methods;
        public final int protectedTargets;
        public final int totalTargets;

        OutlineResult(Pair<List<? extends Method>, Method> methods,
                      int protectedTargets,
                      int totalTargets) {
            this.methods = methods;
            this.protectedTargets = protectedTargets;
            this.totalTargets = totalTargets;
        }
    }

    @Nullable
    public static OutlineResult tryOutline(
            @Nonnull ClassDef classDef,
            @Nonnull Method method,
            @Nonnull List<int[]> matchedPcRanges,
            @Nonnull ClassAnalyzer classAnalyzer) {
        // Only apply to synthetic R8 horizontal-merge classes and non-static non-constructor
        // non-synchronized methods.
        if (!AccessFlags.SYNTHETIC.isSet(classDef.getAccessFlags())) {
            return null;
        }
        if (MethodUtil.isStatic(method)
                || MethodUtil.isConstructor(method)
                || AccessFlags.SYNCHRONIZED.isSet(method.getAccessFlags())) {
            return null;
        }
        final MethodImplementation impl = method.getImplementation();
        if (impl == null || matchedPcRanges.isEmpty()) {
            return null;
        }
        // Require R8 PC-mapping (absence of DEX LineNumber debug items).
        for (DebugItem debugItem : impl.getDebugItems()) {
            if (debugItem instanceof LineNumber) {
                return null;
            }
        }

        final List<Instruction> insns = new ArrayList<>();
        for (Instruction insn : impl.getInstructions()) {
            insns.add(insn);
        }
        if (insns.isEmpty()) {
            return null;
        }

        final int n = insns.size();
        final int[] offsets = new int[n + 1];
        final Map<Integer, Integer> offsetToIndex = new HashMap<>(n * 2);
        int cursor = 0;
        for (int i = 0; i < n; i++) {
            offsets[i] = cursor;
            offsetToIndex.put(cursor, i);
            cursor += insns.get(i).getCodeUnits();
        }
        offsets[n] = cursor;
        final int totalCodeUnits = cursor;

        // Validate that every matched PC range falls within this method and starts on an
        // exact instruction offset (guards against accidentally interpreting line numbers as PCs).
        for (int[] range : matchedPcRanges) {
            if (range[0] < 0 || range[1] < range[0] || range[1] >= totalCodeUnits
                    || !offsetToIndex.containsKey(range[0])) {
                return null;
            }
        }

        final int regCount = impl.getRegisterCount();
        final String returnType = method.getReturnType();
        final int resultWidth = (returnType.equals("J") || returnType.equals("D")) ? 2
                : (returnType.equals("V") ? 0 : 1);
        if (regCount < resultWidth) {
            return null;
        }
        final int paramRegCount = MethodUtil.getParameterRegisterCount(method);
        final int paramStartReg = regCount - paramRegCount;
        final int thisReg = paramStartReg;

        // Find the top-level switch and verify the preamble is pure and does not clobber params.
        final Set<Integer> thisAliases = new HashSet<>();
        thisAliases.add(thisReg);
        int switchIdx = -1;
        for (int i = 0; i < n; i++) {
            final Instruction insn = insns.get(i);
            final Opcode op = insn.getOpcode();
            if (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
                switchIdx = i;
                break;
            }
            if (!isSafePreambleInstruction(classDef, insn, paramStartReg, thisAliases)) {
                return null;
            }
        }
        if (switchIdx < 0 || switchIdx + 1 >= n) {
            return null;
        }

        final Instruction switchInsn = insns.get(switchIdx);
        final int switchOff = offsets[switchIdx];
        final int switchEndOff = offsets[switchIdx + 1];
        final int topPayloadOff = switchOff + ((OffsetInstruction) switchInsn).getCodeOffset();
        final Integer topPayloadIdxObj = offsetToIndex.get(topPayloadOff);
        if (topPayloadIdxObj == null) {
            return null;
        }
        final int topPayloadIdx = topPayloadIdxObj;
        final Instruction topPayloadInsn = insns.get(topPayloadIdx);
        if (!(topPayloadInsn instanceof SwitchPayload)) {
            return null;
        }

        // Reject if any try block overlaps the preamble or top-level switch.
        final List<? extends TryBlock<? extends ExceptionHandler>> tryBlocks = impl.getTryBlocks();
        for (TryBlock<? extends ExceptionHandler> tb : tryBlocks) {
            if (tb.getStartCodeAddress() < switchEndOff) {
                return null;
            }
        }

        // Collect all distinct top-level case targets (switch table + default fallthrough).
        final List<? extends SwitchElement> topElements = ((SwitchPayload) topPayloadInsn).getSwitchElements();
        if (topElements.isEmpty()) {
            return null;
        }
        final int defaultTargetIdx = switchIdx + 1;
        final LinkedHashSet<Integer> distinctTargets = new LinkedHashSet<>();
        distinctTargets.add(defaultTargetIdx);
        final Map<Integer, Integer> keyToTargetIdx = new LinkedHashMap<>();
        for (SwitchElement elem : topElements) {
            final Integer targetIdx = offsetToIndex.get(switchOff + elem.getOffset());
            if (targetIdx == null || targetIdx <= switchIdx) {
                return null;
            }
            distinctTargets.add(targetIdx);
            keyToTargetIdx.put(elem.getKey(), targetIdx);
        }
        if (distinctTargets.size() < 2) {
            return null;
        }

        // Compute reachable instructions and owned payloads for each distinct case target.
        final Map<Integer, BitSet> caseCode = new LinkedHashMap<>();
        final Map<Integer, Set<Integer>> casePayloads = new LinkedHashMap<>();
        final Map<Integer, Integer> payloadOwnerSwitchOff = new HashMap<>();
        payloadOwnerSwitchOff.put(topPayloadIdx, switchOff);

        for (int targetIdx : distinctTargets) {
            final BitSet codeSet = new BitSet(n);
            final Set<Integer> payloadSet = new LinkedHashSet<>();
            if (!collectReachable(targetIdx, switchIdx, topPayloadIdx, insns, offsets, offsetToIndex,
                    tryBlocks, codeSet, payloadSet, payloadOwnerSwitchOff)) {
                return null;
            }
            caseCode.put(targetIdx, codeSet);
            casePayloads.put(targetIdx, payloadSet);
        }

        // Classify cases: any case whose reachable code overlaps a matched PC range is protected.
        final Set<Integer> protectedTargets = new LinkedHashSet<>();
        for (Map.Entry<Integer, BitSet> entry : caseCode.entrySet()) {
            final BitSet code = entry.getValue();
            if (overlapsAnyPcRange(code, offsets, matchedPcRanges)) {
                protectedTargets.add(entry.getKey());
            }
        }
        if (protectedTargets.isEmpty()) {
            return null;
        }

        // Conservative fixed-point closure: any unprotected case sharing any code or payload
        // instruction with a protected case is promoted to protected so partitions are disjoint.
        boolean changed = true;
        while (changed) {
            changed = false;
            final BitSet protectedUnion = new BitSet(n);
            final Set<Integer> protectedPayloadUnion = new HashSet<>();
            for (int t : protectedTargets) {
                protectedUnion.or(caseCode.get(t));
                protectedPayloadUnion.addAll(casePayloads.get(t));
            }
            for (int t : distinctTargets) {
                if (protectedTargets.contains(t)) {
                    continue;
                }
                if (caseCode.get(t).intersects(protectedUnion)
                        || !Collections.disjoint(casePayloads.get(t), protectedPayloadUnion)) {
                    protectedTargets.add(t);
                    changed = true;
                }
            }
        }

        // Only split if there is at least one unprotected case left to keep in DEX.
        if (protectedTargets.size() == distinctTargets.size()) {
            return null;
        }

        final BitSet protectedKeep = new BitSet(n);
        final Set<Integer> protectedPayloads = new LinkedHashSet<>();
        final BitSet unprotectedKeep = new BitSet(n);
        final Set<Integer> unprotectedPayloads = new LinkedHashSet<>();
        for (int t : distinctTargets) {
            if (protectedTargets.contains(t)) {
                protectedKeep.or(caseCode.get(t));
                protectedPayloads.addAll(casePayloads.get(t));
            } else {
                unprotectedKeep.or(caseCode.get(t));
                unprotectedPayloads.addAll(casePayloads.get(t));
            }
        }

        // Verify try blocks don't straddle protected and unprotected partitions.
        for (TryBlock<? extends ExceptionHandler> tb : tryBlocks) {
            final int tryStartOff = tb.getStartCodeAddress();
            final int tryEndOff = tryStartOff + tb.getCodeUnitCount();
            boolean inProt = false;
            boolean inUnprot = false;
            for (int i = switchIdx + 1; i < n; i++) {
                if (offsets[i] >= tryStartOff && offsets[i] < tryEndOff) {
                    if (protectedKeep.get(i)) inProt = true;
                    if (unprotectedKeep.get(i)) inUnprot = true;
                }
            }
            if (inProt && inUnprot) {
                return null;
            }
        }

        // Allocate a non-conflicting private helper method name on this class.
        final String helperName = findUniqueHelperName(classAnalyzer, classDef, method);
        final int helperFlags = AccessFlags.PRIVATE.getValue() | AccessFlags.SYNTHETIC.getValue();

        final ImmutableMethod shellNativeHelper = new ImmutableMethod(
                method.getDefiningClass(),
                helperName,
                stripAnnotations(method.getParameters()),
                method.getReturnType(),
                helperFlags | AccessFlags.NATIVE.getValue(),
                Collections.emptySet(),
                method.getHiddenApiRestrictions(),
                null);

        // Build shell DEX implementation (unprotected cases native in DEX, protected -> call helper).
        final MethodImplementation shellImpl = buildPartitionImpl(
                method, regCount, paramRegCount, paramStartReg,
                insns, offsets, offsetToIndex, tryBlocks,
                switchIdx, switchInsn, topPayloadInsn, keyToTargetIdx, defaultTargetIdx,
                unprotectedKeep, unprotectedPayloads, protectedTargets, payloadOwnerSwitchOff,
                true, shellNativeHelper);
        if (shellImpl == null) {
            return null;
        }

        // Build native VM implementation (only protected cases in VMP).
        final MethodImplementation implVmBody = buildPartitionImpl(
                method, regCount, paramRegCount, paramStartReg,
                insns, offsets, offsetToIndex, tryBlocks,
                switchIdx, switchInsn, topPayloadInsn, keyToTargetIdx, defaultTargetIdx,
                protectedKeep, protectedPayloads, protectedTargets, payloadOwnerSwitchOff,
                false, null);
        if (implVmBody == null) {
            return null;
        }

        final ImmutableMethod shellMethod = new ImmutableMethod(
                method.getDefiningClass(),
                method.getName(),
                method.getParameters(),
                method.getReturnType(),
                method.getAccessFlags(),
                method.getAnnotations(),
                method.getHiddenApiRestrictions(),
                shellImpl);

        final ImmutableMethod implMethod = new ImmutableMethod(
                method.getDefiningClass(),
                helperName,
                method.getParameters(),
                method.getReturnType(),
                helperFlags,
                Collections.emptySet(),
                method.getHiddenApiRestrictions(),
                implVmBody);

        System.out.printf(
                "[nmmp] Outlined R8 merged switch: %s->%s (protected %d/%d targets -> %s)%n",
                method.getDefiningClass(), method.getName(),
                protectedTargets.size(), distinctTargets.size(), helperName);

        return new OutlineResult(
                new Pair<>(Arrays.asList(shellMethod, shellNativeHelper), implMethod),
                protectedTargets.size(),
                distinctTargets.size());
    }

    private static boolean isFinalInstanceFieldOnClass(ClassDef classDef, FieldReference ref) {
        if (!classDef.getType().equals(ref.getDefiningClass())) {
            return false;
        }
        for (Field field : classDef.getInstanceFields()) {
            if (field.getName().equals(ref.getName()) && field.getType().equals(ref.getType())) {
                return AccessFlags.FINAL.isSet(field.getAccessFlags())
                        && !AccessFlags.STATIC.isSet(field.getAccessFlags());
            }
        }
        return false;
    }

    private static boolean isSafePreambleInstruction(
            ClassDef classDef, Instruction insn, int paramStartReg, Set<Integer> thisAliases) {
        final Opcode op = insn.getOpcode();
        switch (op) {
            case NOP:
                return true;
            case MOVE_OBJECT:
            case MOVE_OBJECT_FROM16:
            case MOVE_OBJECT_16: {
                final TwoRegisterInstruction mov = (TwoRegisterInstruction) insn;
                final int dst = mov.getRegisterA();
                final int src = mov.getRegisterB();
                if (dst >= paramStartReg) return false;
                if (thisAliases.contains(src)) {
                    thisAliases.add(dst);
                } else {
                    thisAliases.remove(dst);
                }
                return true;
            }
            case MOVE:
            case MOVE_FROM16:
            case MOVE_16: {
                final int dst = ((TwoRegisterInstruction) insn).getRegisterA();
                if (dst >= paramStartReg) return false;
                thisAliases.remove(dst);
                return true;
            }
            case MOVE_WIDE:
            case MOVE_WIDE_FROM16:
            case MOVE_WIDE_16: {
                final int dst = ((TwoRegisterInstruction) insn).getRegisterA();
                if (dst + 1 >= paramStartReg) return false;
                thisAliases.remove(dst);
                thisAliases.remove(dst + 1);
                return true;
            }
            case CONST_4:
            case CONST_16:
            case CONST:
            case CONST_HIGH16: {
                final int dst = ((OneRegisterInstruction) insn).getRegisterA();
                if (dst >= paramStartReg) return false;
                thisAliases.remove(dst);
                return true;
            }
            case CONST_WIDE_16:
            case CONST_WIDE_32:
            case CONST_WIDE:
            case CONST_WIDE_HIGH16: {
                final int dst = ((OneRegisterInstruction) insn).getRegisterA();
                if (dst + 1 >= paramStartReg) return false;
                thisAliases.remove(dst);
                thisAliases.remove(dst + 1);
                return true;
            }
            case IGET: {
                final TwoRegisterInstruction iget = (TwoRegisterInstruction) insn;
                final int dst = iget.getRegisterA();
                final int obj = iget.getRegisterB();
                if (dst >= paramStartReg || !thisAliases.contains(obj)) return false;
                if (!(insn instanceof ReferenceInstruction)
                        || !(((ReferenceInstruction) insn).getReference() instanceof FieldReference)) {
                    return false;
                }
                final FieldReference fieldRef = (FieldReference) ((ReferenceInstruction) insn).getReference();
                if (!isFinalInstanceFieldOnClass(classDef, fieldRef)) return false;
                thisAliases.remove(dst);
                return true;
            }
            default:
                return false;
        }
    }

    private static boolean collectReachable(
            int startIdx,
            int switchIdx,
            int topPayloadIdx,
            List<Instruction> insns,
            int[] offsets,
            Map<Integer, Integer> offsetToIndex,
            List<? extends TryBlock<? extends ExceptionHandler>> tryBlocks,
            BitSet codeSet,
            Set<Integer> payloadSet,
            Map<Integer, Integer> payloadOwnerSwitchOff) {
        final Deque<Integer> worklist = new ArrayDeque<>();
        worklist.push(startIdx);
        while (!worklist.isEmpty()) {
            final int idx = worklist.pop();
            if (idx <= switchIdx || idx >= insns.size()) {
                return false;
            }
            if (codeSet.get(idx)) {
                continue;
            }
            final Instruction insn = insns.get(idx);
            final Opcode op = insn.getOpcode();
            if (op.format.isPayloadFormat) {
                // Execution should never fall directly into a payload.
                return false;
            }
            codeSet.set(idx);

            // Exception handler edges for any try block covering this instruction.
            final int off = offsets[idx];
            for (TryBlock<? extends ExceptionHandler> tb : tryBlocks) {
                final int start = tb.getStartCodeAddress();
                if (off >= start && off < start + tb.getCodeUnitCount()) {
                    for (ExceptionHandler handler : tb.getExceptionHandlers()) {
                        final Integer hIdx = offsetToIndex.get(handler.getHandlerCodeAddress());
                        if (hIdx == null || hIdx <= switchIdx) return false;
                        if (!codeSet.get(hIdx)) worklist.push(hIdx);
                    }
                }
            }

            switch (op) {
                case RETURN_VOID:
                case RETURN:
                case RETURN_WIDE:
                case RETURN_OBJECT:
                case THROW:
                    break;
                case GOTO:
                case GOTO_16:
                case GOTO_32: {
                    final Integer tIdx = offsetToIndex.get(off + ((OffsetInstruction) insn).getCodeOffset());
                    if (tIdx == null || tIdx <= switchIdx) return false;
                    if (!codeSet.get(tIdx)) worklist.push(tIdx);
                    break;
                }
                case IF_EQ:
                case IF_NE:
                case IF_LT:
                case IF_GE:
                case IF_GT:
                case IF_LE:
                case IF_EQZ:
                case IF_NEZ:
                case IF_LTZ:
                case IF_GEZ:
                case IF_GTZ:
                case IF_LEZ: {
                    final Integer tIdx = offsetToIndex.get(off + ((OffsetInstruction) insn).getCodeOffset());
                    if (tIdx == null || tIdx <= switchIdx) return false;
                    if (!codeSet.get(tIdx)) worklist.push(tIdx);
                    if (idx + 1 >= insns.size()) return false;
                    if (!codeSet.get(idx + 1)) worklist.push(idx + 1);
                    break;
                }
                case PACKED_SWITCH:
                case SPARSE_SWITCH: {
                    final Integer pIdx = offsetToIndex.get(off + ((OffsetInstruction) insn).getCodeOffset());
                    if (pIdx == null || pIdx == topPayloadIdx) return false;
                    final Instruction payload = insns.get(pIdx);
                    if (!(payload instanceof SwitchPayload)) return false;
                    final Integer prevOwner = payloadOwnerSwitchOff.put(pIdx, off);
                    if (prevOwner != null && prevOwner != off) return false;
                    payloadSet.add(pIdx);
                    for (SwitchElement elem : ((SwitchPayload) payload).getSwitchElements()) {
                        final Integer tIdx = offsetToIndex.get(off + elem.getOffset());
                        if (tIdx == null || tIdx <= switchIdx) return false;
                        if (!codeSet.get(tIdx)) worklist.push(tIdx);
                    }
                    if (idx + 1 >= insns.size()) return false;
                    if (!codeSet.get(idx + 1)) worklist.push(idx + 1);
                    break;
                }
                case FILL_ARRAY_DATA: {
                    final Integer pIdx = offsetToIndex.get(off + ((OffsetInstruction) insn).getCodeOffset());
                    if (pIdx == null || !(insns.get(pIdx) instanceof ArrayPayload)) return false;
                    payloadSet.add(pIdx);
                    if (idx + 1 >= insns.size()) return false;
                    if (!codeSet.get(idx + 1)) worklist.push(idx + 1);
                    break;
                }
                default:
                    if (idx + 1 >= insns.size()) return false;
                    if (!codeSet.get(idx + 1)) worklist.push(idx + 1);
                    break;
            }
        }
        return true;
    }

    private static boolean overlapsAnyPcRange(BitSet code, int[] offsets, List<int[]> ranges) {
        for (int i = code.nextSetBit(0); i >= 0; i = code.nextSetBit(i + 1)) {
            final int start = offsets[i];
            final int end = offsets[i + 1] - 1;
            for (int[] range : ranges) {
                if (start <= range[1] && end >= range[0]) {
                    return true;
                }
            }
        }
        return false;
    }

    @Nullable
    private static MethodImplementation buildPartitionImpl(
            Method method,
            int regCount,
            int paramRegCount,
            int paramStartReg,
            List<Instruction> insns,
            int[] offsets,
            Map<Integer, Integer> offsetToIndex,
            List<? extends TryBlock<? extends ExceptionHandler>> tryBlocks,
            int switchIdx,
            Instruction switchInsn,
            Instruction topPayloadInsn,
            Map<Integer, Integer> keyToTargetIdx,
            int defaultTargetIdx,
            BitSet keepCode,
            Set<Integer> keepPayloads,
            Set<Integer> protectedTargets,
            Map<Integer, Integer> payloadOwnerSwitchOff,
            boolean isShell,
            @Nullable MethodReference helperRef) {
        final String returnType = method.getReturnType();
        final MethodImplementationBuilder builder = new MethodImplementationBuilder(regCount);

        final String stubLabelName = isShell ? "__nmmp_call_protected" : "__nmmp_unreachable";
        final String topPayloadLabelName = "__nmmp_top_switch_payload";

        // 1. Emit preamble [0 .. switchIdx - 1].
        for (int i = 0; i < switchIdx; i++) {
            final BuilderInstruction bi = cloneInstruction(
                    insns.get(i), offsets[i], offsetToIndex, builder);
            if (bi == null) return null;
            builder.addInstruction(bi);
        }

        // 2. Emit top-level switch + default fallthrough goto.
        final int switchReg = ((OneRegisterInstruction) switchInsn).getRegisterA();
        final boolean useSparseForImpl = !isShell && (topPayloadInsn instanceof PackedSwitchPayload);
        final Opcode topSwitchOp = useSparseForImpl ? Opcode.SPARSE_SWITCH : switchInsn.getOpcode();
        builder.addInstruction(new BuilderInstruction31t(
                topSwitchOp, switchReg, builder.getLabel(topPayloadLabelName)));

        final boolean defaultIsProtected = protectedTargets.contains(defaultTargetIdx);
        final boolean defaultKept = isShell ? !defaultIsProtected : defaultIsProtected;
        final String defaultLabel = defaultKept ? ("i_" + defaultTargetIdx) : stubLabelName;
        builder.addInstruction(new BuilderInstruction20t(Opcode.GOTO_16, builder.getLabel(defaultLabel)));

        // 3. Emit kept instructions in original index order, marking start/end labels.
        for (int i = keepCode.nextSetBit(0); i >= 0; i = keepCode.nextSetBit(i + 1)) {
            builder.addLabel("i_" + i);
            final BuilderInstruction bi = cloneInstruction(
                    insns.get(i), offsets[i], offsetToIndex, builder);
            if (bi == null) return null;
            builder.addInstruction(bi);
            builder.addLabel("after_" + i);
        }

        // 4. Emit stub block (shell calls private native helper; impl returns dummy unreachable value).
        builder.addLabel(stubLabelName);
        if (isShell) {
            if (paramRegCount > 5 || paramStartReg + paramRegCount > 16) {
                builder.addInstruction(new BuilderInstruction3rc(
                        Opcode.INVOKE_DIRECT_RANGE, paramStartReg, paramRegCount, helperRef));
            } else {
                int rC = 0, rD = 0, rE = 0, rF = 0, rG = 0;
                switch (paramRegCount) {
                    case 5: rG = paramStartReg + 4;
                    case 4: rF = paramStartReg + 3;
                    case 3: rE = paramStartReg + 2;
                    case 2: rD = paramStartReg + 1;
                    case 1: rC = paramStartReg;
                }
                builder.addInstruction(new BuilderInstruction35c(
                        Opcode.INVOKE_DIRECT, paramRegCount, rC, rD, rE, rF, rG, helperRef));
            }
            final char retCh = returnType.charAt(0);
            if (retCh == 'V') {
                builder.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            } else if (retCh == 'J' || retCh == 'D') {
                builder.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if (retCh == 'L' || retCh == '[') {
                builder.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            } else {
                builder.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            }
        } else {
            final char retCh = returnType.charAt(0);
            if (retCh == 'V') {
                builder.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            } else if (retCh == 'J' || retCh == 'D') {
                builder.addInstruction(new BuilderInstruction21s(Opcode.CONST_WIDE_16, 0, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if (retCh == 'L' || retCh == '[') {
                builder.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            } else {
                builder.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
                builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            }
        }

        // 5. Emit top-level switch payload.
        builder.addLabel(topPayloadLabelName);
        if (useSparseForImpl) {
            // In the native impl, only emit entries for protected keys (or any key whose behavior
            // differs from default) to keep the VMP bytecode minimal.
            final List<SwitchLabelElement> sparseEntries = new ArrayList<>();
            for (Map.Entry<Integer, Integer> entry : keyToTargetIdx.entrySet()) {
                final int targetIdx = entry.getValue();
                final boolean targetProt = protectedTargets.contains(targetIdx);
                if (targetProt) {
                    sparseEntries.add(new SwitchLabelElement(entry.getKey(), builder.getLabel("i_" + targetIdx)));
                } else if (defaultIsProtected) {
                    // Default falls into protected code, so unprotected explicit keys must still divert.
                    sparseEntries.add(new SwitchLabelElement(entry.getKey(), builder.getLabel(stubLabelName)));
                }
            }
            sparseEntries.sort(Comparator.comparingInt(e -> e.key));
            builder.addInstruction(new BuilderSparseSwitchPayload(sparseEntries));
        } else if (topPayloadInsn instanceof PackedSwitchPayload) {
            final List<? extends SwitchElement> elems = ((PackedSwitchPayload) topPayloadInsn).getSwitchElements();
            final int startKey = elems.get(0).getKey();
            final List<Label> targets = new ArrayList<>(elems.size());
            for (SwitchElement elem : elems) {
                final int targetIdx = keyToTargetIdx.get(elem.getKey());
                final boolean targetProt = protectedTargets.contains(targetIdx);
                final boolean kept = isShell ? !targetProt : targetProt;
                targets.add(builder.getLabel(kept ? ("i_" + targetIdx) : stubLabelName));
            }
            builder.addInstruction(new BuilderPackedSwitchPayload(startKey, targets));
        } else {
            final List<SwitchLabelElement> sparseEntries = new ArrayList<>();
            for (Map.Entry<Integer, Integer> entry : keyToTargetIdx.entrySet()) {
                final int targetIdx = entry.getValue();
                final boolean targetProt = protectedTargets.contains(targetIdx);
                final boolean kept = isShell ? !targetProt : targetProt;
                sparseEntries.add(new SwitchLabelElement(
                        entry.getKey(), builder.getLabel(kept ? ("i_" + targetIdx) : stubLabelName)));
            }
            sparseEntries.sort(Comparator.comparingInt(e -> e.key));
            builder.addInstruction(new BuilderSparseSwitchPayload(sparseEntries));
        }

        // 6. Emit kept nested payloads (array data and nested switch payloads).
        for (int pIdx : keepPayloads) {
            final Instruction payload = insns.get(pIdx);
            builder.addLabel("payload_" + pIdx);
            if (payload instanceof ArrayPayload) {
                final ArrayPayload ap = (ArrayPayload) payload;
                builder.addInstruction(new BuilderArrayPayload(ap.getElementWidth(), ap.getArrayElements()));
            } else if (payload instanceof PackedSwitchPayload) {
                final Integer ownerOff = payloadOwnerSwitchOff.get(pIdx);
                if (ownerOff == null) return null;
                final List<? extends SwitchElement> elems = ((PackedSwitchPayload) payload).getSwitchElements();
                if (elems.isEmpty()) return null;
                final int startKey = elems.get(0).getKey();
                final List<Label> targets = new ArrayList<>(elems.size());
                for (SwitchElement elem : elems) {
                    final Integer tIdx = offsetToIndex.get(ownerOff + elem.getOffset());
                    if (tIdx == null || !keepCode.get(tIdx)) return null;
                    targets.add(builder.getLabel("i_" + tIdx));
                }
                builder.addInstruction(new BuilderPackedSwitchPayload(startKey, targets));
            } else if (payload instanceof SparseSwitchPayload) {
                final Integer ownerOff = payloadOwnerSwitchOff.get(pIdx);
                if (ownerOff == null) return null;
                final List<? extends SwitchElement> elems = ((SparseSwitchPayload) payload).getSwitchElements();
                final List<SwitchLabelElement> targets = new ArrayList<>(elems.size());
                for (SwitchElement elem : elems) {
                    final Integer tIdx = offsetToIndex.get(ownerOff + elem.getOffset());
                    if (tIdx == null || !keepCode.get(tIdx)) return null;
                    targets.add(new SwitchLabelElement(elem.getKey(), builder.getLabel("i_" + tIdx)));
                }
                builder.addInstruction(new BuilderSparseSwitchPayload(targets));
            } else {
                return null;
            }
        }

        // 7. Re-attach try/catch blocks belonging to this partition.
        for (TryBlock<? extends ExceptionHandler> tb : tryBlocks) {
            final int tryStartOff = tb.getStartCodeAddress();
            final int tryEndOff = tryStartOff + tb.getCodeUnitCount();
            int firstKept = -1;
            int lastKept = -1;
            for (int i = keepCode.nextSetBit(0); i >= 0; i = keepCode.nextSetBit(i + 1)) {
                if (offsets[i] >= tryStartOff && offsets[i] < tryEndOff) {
                    if (firstKept < 0) firstKept = i;
                    lastKept = i;
                }
            }
            if (firstKept < 0) {
                continue;
            }
            final Label startLabel = builder.getLabel("i_" + firstKept);
            final Label endLabel = builder.getLabel("after_" + lastKept);
            for (ExceptionHandler handler : tb.getExceptionHandlers()) {
                final Integer hIdx = offsetToIndex.get(handler.getHandlerCodeAddress());
                if (hIdx == null || !keepCode.get(hIdx)) {
                    return null;
                }
                final Label handlerLabel = builder.getLabel("i_" + hIdx);
                final String excType = handler.getExceptionType();
                if (excType == null) {
                    builder.addCatch(startLabel, endLabel, handlerLabel);
                } else {
                    builder.addCatch(excType, startLabel, endLabel, handlerLabel);
                }
            }
        }

        return builder.getMethodImplementation();
    }

    @Nullable
    private static BuilderInstruction cloneInstruction(
            Instruction insn,
            int insnOff,
            Map<Integer, Integer> offsetToIndex,
            MethodImplementationBuilder builder) {
        final Opcode op = insn.getOpcode();
        switch (op.format) {
            case Format10t: {
                final Integer tIdx = offsetToIndex.get(insnOff + ((Instruction10t) insn).getCodeOffset());
                if (tIdx == null) return null;
                return new BuilderInstruction10t(op, builder.getLabel("i_" + tIdx));
            }
            case Format10x:
                return new BuilderInstruction10x(op);
            case Format11n: {
                final Instruction11n i = (Instruction11n) insn;
                return new BuilderInstruction11n(op, i.getRegisterA(), i.getNarrowLiteral());
            }
            case Format11x: {
                final Instruction11x i = (Instruction11x) insn;
                return new BuilderInstruction11x(op, i.getRegisterA());
            }
            case Format12x: {
                final Instruction12x i = (Instruction12x) insn;
                return new BuilderInstruction12x(op, i.getRegisterA(), i.getRegisterB());
            }
            case Format20bc: {
                final Instruction20bc i = (Instruction20bc) insn;
                return new BuilderInstruction20bc(op, i.getVerificationError(), i.getReference());
            }
            case Format20t: {
                final Integer tIdx = offsetToIndex.get(insnOff + ((Instruction20t) insn).getCodeOffset());
                if (tIdx == null) return null;
                return new BuilderInstruction20t(op, builder.getLabel("i_" + tIdx));
            }
            case Format21c: {
                final Instruction21c i = (Instruction21c) insn;
                return new BuilderInstruction21c(op, i.getRegisterA(), i.getReference());
            }
            case Format21ih: {
                final Instruction21ih i = (Instruction21ih) insn;
                return new BuilderInstruction21ih(op, i.getRegisterA(), i.getNarrowLiteral());
            }
            case Format21lh: {
                final Instruction21lh i = (Instruction21lh) insn;
                return new BuilderInstruction21lh(op, i.getRegisterA(), i.getWideLiteral());
            }
            case Format21s: {
                final Instruction21s i = (Instruction21s) insn;
                return new BuilderInstruction21s(op, i.getRegisterA(), i.getNarrowLiteral());
            }
            case Format21t: {
                final Instruction21t i = (Instruction21t) insn;
                final Integer tIdx = offsetToIndex.get(insnOff + i.getCodeOffset());
                if (tIdx == null) return null;
                return new BuilderInstruction21t(op, i.getRegisterA(), builder.getLabel("i_" + tIdx));
            }
            case Format22b: {
                final Instruction22b i = (Instruction22b) insn;
                return new BuilderInstruction22b(op, i.getRegisterA(), i.getRegisterB(), i.getNarrowLiteral());
            }
            case Format22c: {
                final Instruction22c i = (Instruction22c) insn;
                return new BuilderInstruction22c(op, i.getRegisterA(), i.getRegisterB(), i.getReference());
            }
            case Format22s: {
                final Instruction22s i = (Instruction22s) insn;
                return new BuilderInstruction22s(op, i.getRegisterA(), i.getRegisterB(), i.getNarrowLiteral());
            }
            case Format22t: {
                final Instruction22t i = (Instruction22t) insn;
                final Integer tIdx = offsetToIndex.get(insnOff + i.getCodeOffset());
                if (tIdx == null) return null;
                return new BuilderInstruction22t(op, i.getRegisterA(), i.getRegisterB(), builder.getLabel("i_" + tIdx));
            }
            case Format22x: {
                final Instruction22x i = (Instruction22x) insn;
                return new BuilderInstruction22x(op, i.getRegisterA(), i.getRegisterB());
            }
            case Format23x: {
                final Instruction23x i = (Instruction23x) insn;
                return new BuilderInstruction23x(op, i.getRegisterA(), i.getRegisterB(), i.getRegisterC());
            }
            case Format30t: {
                final Integer tIdx = offsetToIndex.get(insnOff + ((Instruction30t) insn).getCodeOffset());
                if (tIdx == null) return null;
                return new BuilderInstruction30t(op, builder.getLabel("i_" + tIdx));
            }
            case Format31c: {
                final Instruction31c i = (Instruction31c) insn;
                return new BuilderInstruction31c(op, i.getRegisterA(), i.getReference());
            }
            case Format31i: {
                final Instruction31i i = (Instruction31i) insn;
                return new BuilderInstruction31i(op, i.getRegisterA(), i.getNarrowLiteral());
            }
            case Format31t: {
                final Instruction31t i = (Instruction31t) insn;
                final Integer pIdx = offsetToIndex.get(insnOff + i.getCodeOffset());
                if (pIdx == null) return null;
                return new BuilderInstruction31t(op, i.getRegisterA(), builder.getLabel("payload_" + pIdx));
            }
            case Format32x: {
                final Instruction32x i = (Instruction32x) insn;
                return new BuilderInstruction32x(op, i.getRegisterA(), i.getRegisterB());
            }
            case Format35c: {
                final Instruction35c i = (Instruction35c) insn;
                return new BuilderInstruction35c(op, i.getRegisterCount(),
                        i.getRegisterC(), i.getRegisterD(), i.getRegisterE(), i.getRegisterF(), i.getRegisterG(),
                        i.getReference());
            }
            case Format3rc: {
                final Instruction3rc i = (Instruction3rc) insn;
                return new BuilderInstruction3rc(op, i.getStartRegister(), i.getRegisterCount(), i.getReference());
            }
            case Format51l: {
                final Instruction51l i = (Instruction51l) insn;
                return new BuilderInstruction51l(op, i.getRegisterA(), i.getWideLiteral());
            }
            default:
                return null;
        }
    }

    private static String findUniqueHelperName(ClassAnalyzer analyzer, ClassDef classDef, Method method) {
        final String base = method.getName();
        for (int idx = 0; idx < 0xFFFF; idx++) {
            final String candidate = base + "$nmmp$" + idx;
            if (analyzer.findMethod(classDef, candidate, method.getParameterTypes(), method.getReturnType()) == null) {
                boolean exists = false;
                for (Method existing : classDef.getMethods()) {
                    if (candidate.equals(existing.getName())
                            && existing.getParameterTypes().equals(method.getParameterTypes())
                            && existing.getReturnType().equals(method.getReturnType())) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    return candidate;
                }
            }
        }
        throw new IllegalStateException("Cannot allocate unique switch outline helper name");
    }

    private static List<? extends MethodParameter> stripAnnotations(List<? extends MethodParameter> parameters) {
        final List<EmptyAnnotationMethodParameter> result = new ArrayList<>(parameters.size());
        for (MethodParameter parameter : parameters) {
            result.add(new EmptyAnnotationMethodParameter(parameter.getType()));
        }
        return result;
    }
}
