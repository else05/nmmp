package com.nmmedit.apkprotect.dex2c.filters;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.immutable.*;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.nmmedit.apkprotect.deobfus.MappingReader;
import com.nmmedit.apkprotect.dex2c.converter.ClassAnalyzer;
import com.nmmedit.apkprotect.dex2c.converter.structs.SwitchCaseOutliner;
import com.nmmedit.apkprotect.util.Pair;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import org.junit.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.Assert.*;

public class CrossClassInlineTest {
    private ProguardMappingConfig filter(String rules) throws IOException {
        SimpleRules parsed = new SimpleRules();
        parsed.parse(new StringReader(rules));
        String mapping = "example.Caller -> x:\n"
                + "    1:2:void example.Source.b():10:10 -> a\n"
                + "    1:2:void example.Source.c():11:11 -> a\n"
                + "    1:2:void caller():20 -> a\n"
                + "    3:4:void example.Source.b():10:10 -> d\n"
                + "    3:4:void second():30 -> d\n"
                + "    void untouched() -> e\n";
        return new ProguardMappingConfig(new BasicKeepConfig(), new MappingReader(
                new ByteArrayInputStream(mapping.getBytes(StandardCharsets.UTF_8))), parsed);
    }

    private ImmutableMethod method(String name, int flags) {
        return new ImmutableMethod("Lx;", name, Collections.emptyList(), "V", flags,
                Collections.emptySet(), Collections.emptySet(),
                new ImmutableMethodImplementation(0, Arrays.asList(
                        new ImmutableInstruction10x(Opcode.NOP),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)),
                        Collections.emptyList(), Collections.emptyList()));
    }

    private ImmutableClassDef owner(ImmutableMethod... methods) {
        return new ImmutableClassDef("Lx;", 1, "Ljava/lang/Object;", Collections.emptyList(),
                null, Collections.emptyList(), Collections.emptyList(), Arrays.asList(methods));
    }

    @Test public void selectsOnlyCarriersWhenSourceClassWasRemoved() throws Exception {
        ProguardMappingConfig filter = filter("class example.Source { b; }");
        ImmutableMethod a = method("a", 9), d = method("d", 9), e = method("e", 9);
        assertTrue(filter.acceptClass(owner(a, d, e)));
        assertTrue(filter.acceptMethod(a));
        assertTrue(filter.acceptMethod(d));
        assertFalse(filter.acceptMethod(e));
        assertTrue(report(filter).contains("R8 cross-class inline: source methods=0, residual methods=0"));
        filter.onMethodConverted(a);
        filter.onMethodConverted(a);
        filter.onMethodConverted(d);
        assertTrue(report(filter).contains("R8 cross-class inline: source methods=1, residual methods=2"));
    }

    @Test public void multipleSourcesAndDirectRuleCountCarrierOnce() throws Exception {
        ProguardMappingConfig filter = filter("class example.Source { b;c; }\nclass example.Caller { caller; }");
        ImmutableMethod a = method("a", 9);
        assertTrue(filter.acceptClass(owner(a)));
        assertTrue(filter.acceptMethod(a));
        filter.onMethodConverted(a);
        filter.onMethodConverted(a);
        String log = report(filter);
        assertTrue(log.contains("R8 inline:     source methods=2, residual methods=1"));
        assertTrue(log.contains("R8 cross-class inline: source methods=2, residual methods=1"));
    }

    @Test public void doesNotUseUnrelatedOwnersRulesOrInventHierarchy() throws Exception {
        ImmutableMethod a = method("a", 9);
        assertFalse(filter("class example.Other { b; }").acceptClass(owner(a)));
        assertFalse(filter("class example.Source extends example.Base { b; }").acceptClass(owner(a)));
        assertTrue(filter("class example.S* { b; }").acceptClass(owner(a)));
    }

    @Test public void retainsBasicMethodExclusions() throws Exception {
        ImmutableMethod synthetic = method("a", 9 | AccessFlags.SYNTHETIC.getValue());
        ProguardMappingConfig filter = filter("class example.Source { b; }");
        assertFalse(filter.acceptClass(owner(synthetic)));
        assertFalse(filter.acceptMethod(synthetic));
    }

    @Test public void resolvesSourceHierarchyBeforeSourceClassIsVisited() throws Exception {
        final ImmutableClassDef source = new ImmutableClassDef("Lexample/Source;", 1,
                "Lexample/Base;", Collections.singletonList("Lexample/Interface;"), null,
                Collections.emptyList(), Collections.emptyList(), Collections.emptyList());
        ClassAnalyzer analyzer = new ClassAnalyzer() {
            @Override public ClassDef getClassDef(String type) {
                return source.getType().equals(type) ? source : null;
            }
        };
        for (String constraint : Arrays.asList("extends example.Base", "implements example.Interface")) {
            ProguardMappingConfig filter = filter("class example.Source " + constraint + " { b; }");
            filter.setClassAnalyzer(analyzer);
            ImmutableMethod a = method("a", 9);
            assertTrue(filter.acceptClass(owner(a)));
            assertTrue(filter.acceptMethod(a));
            filter.onMethodConverted(a);
            assertTrue(report(filter).contains("R8 cross-class inline: source methods=1, residual methods=1"));
        }
    }

    @Test public void outlinesOnlyMatchedSwitchCasesInMergedSyntheticClass() throws Exception {
        // Build a synthetic class with packed-switch(this.$r8$classId):
        // case 0 (protected): calls Secret.work() and returns
        // case 1 (unprotected UI): calls ComposeUi.tick() and returns
        // default (unprotected): returns
        ImmutableFieldReference idField = new ImmutableFieldReference("Lx;", "id", "I");
        ImmutableMethodReference secretCall = new ImmutableMethodReference("LSecret;", "work", Collections.emptyList(), "V");
        ImmutableMethodReference uiCall = new ImmutableMethodReference("LUi;", "tick", Collections.emptyList(), "V");

        MethodImplementationBuilder mb = new MethodImplementationBuilder(20); // v0..v18 locals, v19=this (>15 tests INVOKE_DIRECT_RANGE)
        mb.addInstruction(new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, 19));    // pc 0..1
        mb.addInstruction(new BuilderInstruction22c(Opcode.IGET, 1, 0, idField));          // pc 2..3
        mb.addInstruction(new BuilderInstruction31t(Opcode.PACKED_SWITCH, 1, mb.getLabel("sw"))); // pc 4..6
        mb.addLabel("def");
        mb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));                   // pc 7
        mb.addLabel("case0");
        mb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, secretCall)); // pc 8..10
        mb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));                   // pc 11
        mb.addLabel("case1");
        mb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, uiCall));     // pc 12..14
        mb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));                   // pc 15
        mb.addLabel("sw");
        mb.addInstruction(new BuilderPackedSwitchPayload(0, Arrays.asList(mb.getLabel("case0"), mb.getLabel("case1"))));

        MethodImplementation impl = mb.getMethodImplementation();
        ImmutableField finalIdField = new ImmutableField("Lx;", "id", "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Collections.emptySet(), Collections.emptySet());
        ImmutableMethod runMethod = new ImmutableMethod("Lx;", "run", Collections.emptyList(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue(),
                Collections.emptySet(), Collections.emptySet(), impl);
        ImmutableClassDef synthClass = new ImmutableClassDef("Lx;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue() | AccessFlags.SYNTHETIC.getValue(),
                "Ljava/lang/Object;", Collections.singletonList("Ljava/lang/Runnable;"),
                null, Collections.emptyList(), Collections.singletonList(finalIdField),
                Collections.singletonList(runMethod));

        String mapping = "# compiler: R8\n"
                + "androidx.UiLambda -> x:\n"
                + "  # {\"id\":\"com.android.tools.r8.synthesized\"}\n"
                + "    8:11:void example.Secret.work():10:10 -> run\n"
                + "    8:11:void run():0 -> run\n"
                + "    12:15:void androidx.compose.Ui.tick():20:20 -> run\n"
                + "    12:15:void run():0 -> run\n";
        SimpleRules rules = new SimpleRules();
        rules.parse(new StringReader("class example.Secret { work; }"));
        ProguardMappingConfig filter = new ProguardMappingConfig(new BasicKeepConfig(),
                new MappingReader(new ByteArrayInputStream(mapping.getBytes(StandardCharsets.UTF_8))), rules);

        assertTrue(filter.acceptClass(synthClass));
        assertTrue(filter.acceptMethod(runMethod));
        List<int[]> pcRanges = filter.getInlineOnlyMatchedPcRanges(runMethod);
        assertNotNull(pcRanges);
        assertEquals(1, pcRanges.size());

        SwitchCaseOutliner.OutlineResult outlined = SwitchCaseOutliner.tryOutline(
                synthClass, runMethod, pcRanges, new ClassAnalyzer());
        assertNotNull(outlined);
        assertEquals(1, outlined.protectedTargets);
        assertEquals(3, outlined.totalTargets);
        Pair<List<? extends Method>, Method> split = outlined.methods;
        assertEquals(2, split.first.size());
        Method shellRun = split.first.get(0);
        Method shellHelper = split.first.get(1);
        Method implHelper = split.second;

        // Shell run() must remain non-native, keep Ui.tick(), strip Secret.work(), and call private native helper.
        assertFalse(AccessFlags.NATIVE.isSet(shellRun.getAccessFlags()));
        assertTrue(AccessFlags.NATIVE.isSet(shellHelper.getAccessFlags()));
        assertTrue(AccessFlags.PRIVATE.isSet(shellHelper.getAccessFlags()));
        assertEquals(shellHelper.getName(), implHelper.getName());

        boolean shellCallsSecret = false, shellCallsUi = false, shellCallsHelper = false;
        for (Instruction insn : shellRun.getImplementation().getInstructions()) {
            if (insn instanceof com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) {
                Object ref = ((com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) insn).getReference();
                if (secretCall.equals(ref)) shellCallsSecret = true;
                if (uiCall.equals(ref)) shellCallsUi = true;
                if (ref instanceof com.android.tools.smali.dexlib2.iface.reference.MethodReference
                        && shellHelper.getName().equals(((com.android.tools.smali.dexlib2.iface.reference.MethodReference) ref).getName())) {
                    shellCallsHelper = true;
                }
            }
        }
        assertFalse("Protected bytecode must be stripped from shell DEX", shellCallsSecret);
        assertTrue("Unprotected UI case must stay native in DEX", shellCallsUi);
        assertTrue("Protected case must invoke private native helper", shellCallsHelper);

        // Impl helper must contain ONLY Secret.work() and NOT Ui.tick().
        boolean implCallsSecret = false, implCallsUi = false;
        for (Instruction insn : implHelper.getImplementation().getInstructions()) {
            if (insn instanceof com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) {
                Object ref = ((com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) insn).getReference();
                if (secretCall.equals(ref)) implCallsSecret = true;
                if (uiCall.equals(ref)) implCallsUi = true;
            }
        }
        assertTrue("Protected case must be present in VMP impl", implCallsSecret);
        assertFalse("Unprotected UI case must be stripped from VMP impl", implCallsUi);

        // Safety checks:
        // 1) Non-R8 mapping (missing R8 compiler/synthesized metadata) must not be treated as PC-mapped.
        String nonR8Mapping = "androidx.UiLambda -> x:\n"
                + "    8:11:void example.Secret.work():10:10 -> run\n"
                + "    8:11:void run():0 -> run\n";
        ProguardMappingConfig nonR8Filter = new ProguardMappingConfig(new BasicKeepConfig(),
                new MappingReader(new ByteArrayInputStream(nonR8Mapping.getBytes(StandardCharsets.UTF_8))), rules);
        assertNull(nonR8Filter.getInlineOnlyMatchedPcRanges(runMethod));

        // 2) Range not starting on an exact instruction boundary (e.g. pc 9 is inside 3-unit invoke at pc 8) must decline.
        assertNull(SwitchCaseOutliner.tryOutline(
                synthClass, runMethod, Collections.singletonList(new int[]{9, 11}), new ClassAnalyzer()));

        // 3) Mutable (non-final) switch field must decline (prevents splitting coroutine/state-machine classes).
        ImmutableField mutableIdField = new ImmutableField("Lx;", "id", "I",
                AccessFlags.PUBLIC.getValue(), null, Collections.emptySet(), Collections.emptySet());
        ImmutableClassDef mutableSynthClass = new ImmutableClassDef("Lx;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue() | AccessFlags.SYNTHETIC.getValue(),
                "Ljava/lang/Object;", Collections.singletonList("Ljava/lang/Runnable;"),
                null, Collections.emptyList(), Collections.singletonList(mutableIdField),
                Collections.singletonList(runMethod));
        assertNull(SwitchCaseOutliner.tryOutline(mutableSynthClass, runMethod, pcRanges, new ClassAnalyzer()));

        // 4) DEX with LineNumber debug items must decline.
        MethodImplementationBuilder withLine = new MethodImplementationBuilder(2);
        withLine.addLineNumber(10);
        withLine.addInstruction(new BuilderInstruction22c(Opcode.IGET, 0, 1, idField));
        withLine.addInstruction(new BuilderInstruction31t(Opcode.PACKED_SWITCH, 0, withLine.getLabel("sw")));
        withLine.addLabel("case0");
        withLine.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        withLine.addLabel("case1");
        withLine.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        withLine.addLabel("sw");
        withLine.addInstruction(new BuilderPackedSwitchPayload(0, Arrays.asList(withLine.getLabel("case0"), withLine.getLabel("case1"))));
        ImmutableMethod withLineMethod = new ImmutableMethod("Lx;", "run", Collections.emptyList(), "V",
                AccessFlags.PUBLIC.getValue(), Collections.emptySet(), Collections.emptySet(), withLine.getMethodImplementation());
        assertNull(SwitchCaseOutliner.tryOutline(synthClass, withLineMethod, pcRanges, new ClassAnalyzer()));
    }

    private String report(ProguardMappingConfig filter) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream previous = System.out;
        try (PrintStream output = new PrintStream(bytes, true, "UTF-8")) {
            System.setOut(output);
            filter.printReport();
        } finally {
            System.setOut(previous);
        }
        return bytes.toString("UTF-8");
    }
}
