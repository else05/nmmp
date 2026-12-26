package com.nmmedit.apkprotect.dex2c.converter.structs;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.AnnotationVisibility;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.nmmedit.apkprotect.dex2c.Dex2c;
import com.nmmedit.apkprotect.dex2c.DexConfig;
import com.nmmedit.apkprotect.dex2c.ProtectionContext;
import com.nmmedit.apkprotect.dex2c.converter.ClassAnalyzer;
import com.nmmedit.apkprotect.dex2c.converter.instructionrewriter.NoneInstructionRewriter;
import com.nmmedit.apkprotect.dex2c.filters.ClassAndMethodFilter;
import org.junit.Test;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.*;

public class ApplicationInitClassDefTest {
    private static final String UTIL = "Lcom/google/libc/ReactNative;";

    @Test
    public void generatedClassesCanBeWrittenAndRead() throws Exception {
        final DexPool pool = new DexPool(Opcodes.forApi(21));
        pool.internClass(new RegisterNativesUtilClassDef(
                UTIL, Collections.singletonList("js"), "nmmp"));
        pool.internClass(new ApplicationInitClassDef("Ltest/GeneratedApp;", UTIL, "js"));
        pool.internClass(new ApplicationInitClassDef(existingApplication(), UTIL, "js"));

        final File dexFile = Files.createTempFile("nmmp-application-init", ".dex").toFile();
        pool.writeTo(new FileDataStore(dexFile));
        final DexBackedDexFile dex = DexBackedDexFile.fromInputStream(
                null, new BufferedInputStream(Files.newInputStream(dexFile.toPath())));

        final ClassDef generatedApp = findClass(dex, "Ltest/GeneratedApp;");
        assertInitCall(generatedApp);
        final Method generatedAttach = findMethod(
                generatedApp, "attachBaseContext", RegisterNativesUtilClassDef.CONTEXT_TYPE);
        assertTrue(AccessFlags.PUBLIC.isSet(generatedAttach.getAccessFlags()));

        assertInitCall(findClass(dex, "Ltest/ExistingApp;"));
        assertUtilityClass(findClass(dex, UTIL));
    }

    @Test(expected = IllegalStateException.class)
    public void rejectsNativeAttachBaseContext() {
        final ImmutableMethod nativeAttach = new ImmutableMethod(
                "Ltest/BrokenApp;",
                "attachBaseContext",
                Collections.singletonList(new ImmutableMethodParameter(
                        RegisterNativesUtilClassDef.CONTEXT_TYPE,
                        Collections.emptySet(),
                        null)),
                "V",
                AccessFlags.PROTECTED.getValue() | AccessFlags.NATIVE.getValue(),
                Collections.emptySet(),
                Collections.emptySet(),
                null);
        final ImmutableClassDef broken = new ImmutableClassDef(
                "Ltest/BrokenApp;",
                AccessFlags.PUBLIC.getValue(),
                "Landroid/app/Application;",
                Collections.emptyList(),
                null,
                Collections.emptyList(),
                Collections.emptyList(),
                Collections.singletonList(nativeAttach));
        new ApplicationInitClassDef(broken, UTIL, "js").getVirtualMethods();
    }

    @Test
    public void dex2cSkipsApplicationAttachBaseContextAndPreservesParamAnnotations() throws Exception {
        final ImmutableAnnotation runtimeParamAnnotation = new ImmutableAnnotation(
                AnnotationVisibility.RUNTIME,
                "Ltest/ParamTag;",
                Collections.emptySet());
        final ImmutableMethod attach = new ImmutableMethod(
                "Ltest/MyApp;",
                "attachBaseContext",
                Collections.singletonList(new ImmutableMethodParameter(
                        RegisterNativesUtilClassDef.CONTEXT_TYPE,
                        Collections.emptySet(),
                        "base")),
                "V",
                AccessFlags.PROTECTED.getValue(),
                Collections.emptySet(),
                Collections.emptySet(),
                new ImmutableMethodImplementation(
                        2,
                        Arrays.asList(
                                new ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                                new ImmutableInstruction10x(Opcode.RETURN_VOID)),
                        Collections.emptyList(),
                        Collections.emptyList()));
        final ImmutableMethod annotated = new ImmutableMethod(
                "Ltest/MyApp;",
                "work",
                Collections.singletonList(new ImmutableMethodParameter(
                        "Ljava/lang/String;",
                        Collections.singleton(runtimeParamAnnotation),
                        "argName")),
                "I",
                AccessFlags.PUBLIC.getValue(),
                Collections.emptySet(),
                Collections.emptySet(),
                new ImmutableMethodImplementation(
                        2,
                        Arrays.asList(
                                new ImmutableInstruction11n(Opcode.CONST_4, 0, 7),
                                new ImmutableInstruction11x(Opcode.RETURN, 0)),
                        Collections.emptyList(),
                        Collections.emptyList()));
        final ImmutableClassDef appClass = new ImmutableClassDef(
                "Ltest/MyApp;",
                AccessFlags.PUBLIC.getValue(),
                "Landroid/app/Application;",
                Collections.emptyList(),
                null,
                Collections.emptyList(),
                Collections.emptyList(),
                Arrays.asList(attach, annotated));
        final DexPool inputPool = new DexPool(Opcodes.forApi(26));
        inputPool.internClass(appClass);
        final MemoryDataStore store = new MemoryDataStore();
        inputPool.writeTo(store);
        final byte[] dexBytes = store.getData();

        final ClassAnalyzer analyzer = new ClassAnalyzer();
        analyzer.loadDexFile(new DexBackedDexFile(Opcodes.forApi(26), dexBytes));
        final File outDir = Files.createTempDirectory("nmmp-dex2c-app-test").toFile();
        final ClassAndMethodFilter acceptAll = new ClassAndMethodFilter() {
            @Override public boolean acceptClass(ClassDef classDef) { return true; }
            @Override public boolean acceptMethod(Method method) { return true; }
        };
        final DexConfig config = Dex2c.handleDex(
                new ByteArrayInputStream(dexBytes),
                "classes.dex",
                acceptAll,
                analyzer,
                new NoneInstructionRewriter(),
                outDir,
                new ProtectionContext(0x123456789abcdef0L),
                "Ltest/MyApp;");

        final DexBackedDexFile shellDex = DexBackedDexFile.fromInputStream(
                null, new BufferedInputStream(Files.newInputStream(config.getShellDexFile().toPath())));
        final ClassDef outApp = findClass(shellDex, "Ltest/MyApp;");

        final Method outAttach = findMethod(
                outApp, "attachBaseContext", RegisterNativesUtilClassDef.CONTEXT_TYPE);
        assertFalse(AccessFlags.NATIVE.isSet(outAttach.getAccessFlags()));
        assertNotNull(outAttach.getImplementation());

        final Method outWork = findMethod(outApp, "work", "Ljava/lang/String;");
        assertTrue(AccessFlags.NATIVE.isSet(outWork.getAccessFlags()));
        assertNull(outWork.getImplementation());
        assertEquals(1, outWork.getParameters().size());
        final MethodParameter param = outWork.getParameters().get(0);
        assertNull(param.getName());
        final Set<? extends Annotation> annotations = param.getAnnotations();
        assertEquals(1, annotations.size());
        assertEquals("Ltest/ParamTag;", annotations.iterator().next().getType());
    }

    private static ImmutableClassDef existingApplication() {
        final ImmutableMethod attach = new ImmutableMethod(
                "Ltest/ExistingApp;",
                "attachBaseContext",
                Collections.singletonList(new ImmutableMethodParameter(
                        RegisterNativesUtilClassDef.CONTEXT_TYPE,
                        Collections.emptySet(),
                        null)),
                "V",
                AccessFlags.PROTECTED.getValue(),
                Collections.emptySet(),
                Collections.emptySet(),
                new ImmutableMethodImplementation(
                        2,
                        Collections.singletonList(new ImmutableInstruction10x(Opcode.RETURN_VOID)),
                        Collections.emptyList(),
                        Collections.emptyList()));
        return new ImmutableClassDef(
                "Ltest/ExistingApp;",
                AccessFlags.PUBLIC.getValue(),
                "Landroid/app/Application;",
                Collections.emptyList(),
                null,
                Collections.emptyList(),
                Collections.emptyList(),
                Collections.singletonList(attach));
    }

    private static void assertInitCall(ClassDef classDef) {
        final Method attach = findMethod(
                classDef, "attachBaseContext", RegisterNativesUtilClassDef.CONTEXT_TYPE);
        assertNotNull(attach.getImplementation());
        final Instruction first = attach.getImplementation().getInstructions().iterator().next();
        assertEquals(Opcode.INVOKE_STATIC_RANGE, first.getOpcode());
        final MethodReference reference = (MethodReference)
                ((ReferenceInstruction) first).getReference();
        assertEquals(UTIL, reference.getDefiningClass());
        assertEquals("js", reference.getName());
        assertEquals(Collections.singletonList(RegisterNativesUtilClassDef.CONTEXT_TYPE),
                reference.getParameterTypes());
    }

    private static void assertUtilityClass(ClassDef classDef) {
        assertEquals(RegisterNativesUtilClassDef.CONTEXT_TYPE,
                classDef.getStaticFields().iterator().next().getType());
        final Method nativeMethod = findMethod(classDef, "js", "I");
        final Method helperMethod = findMethod(
                classDef, "js", RegisterNativesUtilClassDef.CONTEXT_TYPE);
        assertTrue(AccessFlags.NATIVE.isSet(nativeMethod.getAccessFlags()));
        assertNull(nativeMethod.getImplementation());
        assertFalse(AccessFlags.NATIVE.isSet(helperMethod.getAccessFlags()));
        assertNotNull(helperMethod.getImplementation());
    }

    private static ClassDef findClass(DexBackedDexFile dex, String type) {
        for (ClassDef classDef : dex.getClasses()) {
            if (type.equals(classDef.getType())) return classDef;
        }
        throw new AssertionError("Class not found: " + type);
    }

    private static Method findMethod(ClassDef classDef, String name, String parameterType) {
        for (Method method : classDef.getMethods()) {
            if (name.equals(method.getName())
                    && method.getParameterTypes().equals(Collections.singletonList(parameterType))) {
                return method;
            }
        }
        throw new AssertionError("Method not found: " + name + parameterType);
    }
}
