package com.nmmedit.apkprotect.dex2c.filters;

import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.google.common.collect.HashMultimap;
import com.google.common.collect.Maps;
import com.google.common.collect.Sets;
import com.nmmedit.apkprotect.deobfus.MappingProcessor;
import com.nmmedit.apkprotect.deobfus.MappingReader;
import com.nmmedit.apkprotect.dex2c.converter.MyMethodUtil;
import com.nmmedit.apkprotect.dex2c.converter.ClassAnalyzer;
import org.objectweb.asm.Type;

import javax.annotation.Nonnull;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 读取proguard的mapping.txt文件,根据它得到class和方法名混淆前后映射关系,然后再执行过滤规则
 */

public class ProguardMappingConfig implements ClassAndMethodFilter, MappingProcessor, MethodConversionReporter {
    private final ClassAndMethodFilter filter;
    private final Map<String, String> newTypeOldTypeMap = Maps.newHashMap();
    private final Map<String, String> oldTypeNewTypeMap = Maps.newHashMap();
    private final List<MethodMapping> methodMappings = new ArrayList<>();
    private final Map<MethodReference, String> residualSignatures = Maps.newHashMap();
    private final HashMultimap<MethodReference, MethodReference> newMethodRefMap = HashMultimap.create();
    private final Map<MethodReference, List<MappedInlineRange>> newMethodInlineRanges = Maps.newHashMap();
    private final Map<MethodReference, MethodReference> newMethodResidualRefMap = Maps.newHashMap();
    private final HashMultimap<MethodReference, MethodReference> convertedInlineMatches = HashMultimap.create();
    private final Set<MethodReference> convertedInlineSourceMethods = Sets.newHashSet();
    private final Set<MethodReference> convertedInlineResidualMethods = Sets.newHashSet();
    private final SimpleRules simpleRules;
    private ClassAnalyzer classAnalyzer;
    private final Map<String, ClassDef> visitedClasses = Maps.newHashMap();
    private final Set<MethodReference> convertedCrossClassSources = Sets.newHashSet();
    private final Set<MethodReference> convertedCrossClassResiduals = Sets.newHashSet();
    private boolean r8Compiler;
    private final Set<String> r8SynthesizedClasses = Sets.newHashSet();

    public void setClassAnalyzer(ClassAnalyzer classAnalyzer) {
        this.classAnalyzer = classAnalyzer;
    }

    private boolean matchesOriginal(MethodReference reference) {
        if (simpleRules == null) return false;
        String owner = reference.getDefiningClass();
        String mappedOwner = oldTypeNewTypeMap.get(owner);
        String actualOwner = mappedOwner == null ? owner : mappedOwner;
        ClassDef definition = classAnalyzer == null ? null : classAnalyzer.getClassDef(actualOwner);
        if (definition == null) definition = visitedClasses.get(actualOwner);
        List<String> interfaces = new ArrayList<>();
        String superclass = null;
        // Mapping alone cannot recover the hierarchy of a removed source class.
        if (definition != null && owner.equals(getOriginClassType(definition.getType()))) {
            superclass = getOriginClassType(definition.getSuperclass());
            for (String type : definition.getInterfaces()) interfaces.add(getOriginClassType(type));
        }
        return simpleRules.matchMethod(owner, superclass, interfaces, reference.getName());
    }

    public ProguardMappingConfig(ClassAndMethodFilter filter,
                                 MappingReader mappingReader,
                                 SimpleRules simpleRules) throws IOException {
        this.filter = filter;
        this.simpleRules = simpleRules;
        mappingReader.parse(this);

        for (MethodMapping methodMapping : methodMappings) {
            if (methodMapping.residualSignature != null) {
                residualSignatures.put(rawResidualRef(methodMapping), methodMapping.residualSignature);
            }
        }

        List<MethodMapping> group = null;
        MethodGroupKey groupKey = null;
        for (MethodMapping methodMapping : methodMappings) {
            if (methodMapping.hasNewLineRange()) {
                final MethodGroupKey nextKey = new MethodGroupKey(methodMapping);
                if (group == null || !nextKey.equals(groupKey)) {
                    if (group != null) addMethodGroup(group);
                    group = new ArrayList<>();
                    groupKey = nextKey;
                }
                group.add(methodMapping);
            } else {
                if (group != null) {
                    addMethodGroup(group);
                    group = null;
                    groupKey = null;
                }
                addMethodMapping(methodMapping, methodMapping);
            }
        }
        if (group != null) addMethodGroup(group);
    }

    private void addMethodGroup(List<MethodMapping> group) {
        final MethodMapping residualMethod = group.get(group.size() - 1);
        for (MethodMapping originalMethod : group) {
            addMethodMapping(residualMethod, originalMethod);
        }
    }

    private ImmutableMethodReference rawResidualRef(MethodMapping methodMapping) {
        return new ImmutableMethodReference(javaType2jvm(methodMapping.newClassName),
                methodMapping.newMethodName, parseArgs(methodMapping.args),
                javaType2jvm(methodMapping.returnType));
    }

    private void addMethodMapping(MethodMapping residualMethod, MethodMapping originalMethod) {
        final List<String> originalArgs = parseArgs(originalMethod.args);
        final ImmutableMethodReference oldMethodRef = new ImmutableMethodReference(
                javaType2jvm(originalMethod.className),
                originalMethod.methodName,
                originalArgs,
                javaType2jvm(originalMethod.returnType));

        List<String> residualArgs = getNewArgs(parseArgs(residualMethod.args));
        final String oldRetType = javaType2jvm(residualMethod.returnType);
        String newRetType = oldTypeNewTypeMap.getOrDefault(oldRetType, oldRetType);
        final String signature = residualSignatures.get(rawResidualRef(residualMethod));
        if (signature != null) {
            final Type[] argumentTypes = Type.getArgumentTypes(signature);
            residualArgs = new ArrayList<>(argumentTypes.length);
            for (Type argumentType : argumentTypes) {
                residualArgs.add(argumentType.getDescriptor());
            }
            newRetType = Type.getReturnType(signature).getDescriptor();
        }
        final ImmutableMethodReference newMethodRef = new ImmutableMethodReference(
                javaType2jvm(residualMethod.newClassName),
                residualMethod.newMethodName,
                residualArgs,
                newRetType);
        newMethodRefMap.put(newMethodRef, oldMethodRef);
        newMethodInlineRanges.computeIfAbsent(newMethodRef, k -> new ArrayList<>())
                .add(new MappedInlineRange(
                        oldMethodRef,
                        originalMethod.newFirstLineNumber,
                        originalMethod.newLastLineNumber,
                        originalMethod.hasNewLineRange(),
                        residualMethod == originalMethod));
        if (residualMethod == originalMethod) {
            newMethodResidualRefMap.put(newMethodRef, oldMethodRef);
        }
    }

    private List<String> getNewArgs(List<String> args) {
        final ArrayList<String> newArgs = new ArrayList<>();
        for (String arg : args) {
            final String newType = oldTypeNewTypeMap.get(arg);
            newArgs.add(newType == null ? arg : newType);
        }
        return newArgs;
    }


    @Override
    public final boolean acceptClass(ClassDef classDef) {
        visitedClasses.put(classDef.getType(), classDef);
        //先处理上游的过滤规则,如果上游不通过则直接返回不再处理,如果上游通过再处理当前的过滤规则
        if (filter != null && !filter.acceptClass(classDef)) {
            return false;
        }
        //得到混淆之前的className
        final String oldType = getOriginClassType(classDef.getType());
        if (oldType == null) {
            return false;
        }
        final ArrayList<String> ifacs = new ArrayList<>();
        for (String ifac : classDef.getInterfaces()) {
            ifacs.add(getOriginClassType(ifac));
        }

        if (simpleRules != null && simpleRules.matchClass(
                oldType,
                getOriginClassType(classDef.getSuperclass()),
                ifacs)) return true;
        for (Method method : classDef.getMethods()) {
            if (acceptMethod(method)) return true;
        }
        return false;
    }


    private String getOriginClassType(String type) {
        final String oldType = newTypeOldTypeMap.get(type);
        if (oldType == null) {
            return type;
        }
        return oldType;
    }

    @Override
    public final boolean acceptMethod(Method method) {
        if (filter != null && !filter.acceptMethod(method)) {
            return false;
        }
        final String oldType = getOriginClassType(method.getDefiningClass());
        if (oldType == null) {
            return false;
        }
        final Set<MethodReference> oldMethodRefSet = newMethodRefMap.get(method);


        for (MethodReference reference : oldMethodRefSet) {
            if (matchesOriginal(reference)) return true;
        }

        return matchesOriginal(new ImmutableMethodReference(oldType, method.getName(),
                method.getParameterTypes(), method.getReturnType()));
    }

    /**
     * If method was matched ONLY via R8 inlined/merged source methods (not directly by its
     * residual class/method) and every matched source mapping carries a non-empty PC range,
     * returns those [firstPc, lastPc] ranges. Otherwise returns null.
     */
    public List<int[]> getInlineOnlyMatchedPcRanges(Method method) {
        if (simpleRules == null || method == null || !r8Compiler
                || !r8SynthesizedClasses.contains(method.getDefiningClass())) {
            return null;
        }
        final String oldType = getOriginClassType(method.getDefiningClass());
        if (oldType == null) {
            return null;
        }
        if (matchesOriginal(new ImmutableMethodReference(oldType, method.getName(),
                method.getParameterTypes(), method.getReturnType()))) {
            return null;
        }
        final MethodReference residualOriginal = newMethodResidualRefMap.get(method);
        if (residualOriginal != null && matchesOriginal(residualOriginal)) {
            return null;
        }
        final List<MappedInlineRange> entries = newMethodInlineRanges.get(method);
        if (entries == null || entries.isEmpty()) {
            return null;
        }
        final List<int[]> matchedRanges = new ArrayList<>();
        for (MappedInlineRange entry : entries) {
            if (!matchesOriginal(entry.originalRef)) {
                continue;
            }
            if (entry.isResidualSelf || !entry.hasRange) {
                return null;
            }
            matchedRanges.add(new int[]{entry.firstPc, entry.lastPc});
        }
        return matchedRanges.isEmpty() ? null : matchedRanges;
    }

    @Override
    public void onMethodConverted(Method method) {
        if (simpleRules == null) {
            return;
        }
        final MethodReference residualOriginalRef = newMethodResidualRefMap.get(method);
        if (residualOriginalRef == null) {
            return;
        }
        final ImmutableMethodReference residualRef = new ImmutableMethodReference(
                method.getDefiningClass(),
                method.getName(),
                method.getParameterTypes(),
                method.getReturnType());
        for (MethodReference originalRef : newMethodRefMap.get(method)) {
            if (residualOriginalRef.equals(originalRef) || !matchesOriginal(originalRef)) {
                continue;
            }
            if (convertedInlineMatches.put(residualRef, originalRef)) {
                convertedInlineSourceMethods.add(originalRef);
                convertedInlineResidualMethods.add(residualRef);
                boolean crossClass = !residualOriginalRef.getDefiningClass().equals(originalRef.getDefiningClass());
                if (crossClass) {
                    convertedCrossClassSources.add(originalRef);
                    convertedCrossClassResiduals.add(residualRef);
                }
                System.out.printf(crossClass ? "[nmmp] R8 cross-class inline match: %s => %s%n"
                                : "[nmmp] R8 inline match: %s => %s%n",
                        formatMethod(originalRef), formatMethod(residualRef));
            }
        }
    }

    @Override
    public void printReport() {
        System.out.printf("[nmmp] R8 inline:     source methods=%d, residual methods=%d%n",
                getInlineSourceMethodCount(), getInlineResidualMethodCount());
        System.out.printf("[nmmp] R8 cross-class inline: source methods=%d, residual methods=%d%n",
                convertedCrossClassSources.size(), convertedCrossClassResiduals.size());
    }

    int getInlineSourceMethodCount() {
        return convertedInlineSourceMethods.size();
    }

    int getInlineResidualMethodCount() {
        return convertedInlineResidualMethods.size();
    }

    private static String formatMethod(MethodReference method) {
        final String value = method.getDefiningClass()
                + "->"
                + method.getName()
                + MyMethodUtil.getMethodSignature(
                        method.getParameterTypes(), method.getReturnType());
        return escapeNonAscii(value);
    }

    private static String escapeNonAscii(String value) {
        final StringBuilder escaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            if (c >= 0x20 && c <= 0x7e) {
                escaped.append(c);
            } else {
                escaped.append("\\u")
                        .append(Character.forDigit(c >>> 12 & 0xf, 16))
                        .append(Character.forDigit(c >>> 8 & 0xf, 16))
                        .append(Character.forDigit(c >>> 4 & 0xf, 16))
                        .append(Character.forDigit(c & 0xf, 16));
            }
        }
        return escaped.toString();
    }

    private static String classNameToType(String className) {
        return "L" + className.replace('.', '/') + ";";
    }

    @Override
    public final void processClassMapping(String className, String newClassName) {
        newTypeOldTypeMap.put(classNameToType(newClassName), classNameToType(className));
        oldTypeNewTypeMap.put(classNameToType(className), classNameToType(newClassName));
    }

    @Override
    public void processCompiler(String compiler) {
        if ("R8".equals(compiler)) {
            r8Compiler = true;
        }
    }

    @Override
    public void processClassSynthesized(String newClassName) {
        if (newClassName != null && !newClassName.isEmpty()) {
            r8SynthesizedClasses.add(classNameToType(newClassName));
        }
    }

    @Override
    public final void processFieldMapping(String className, String fieldType, String fieldName, String newClassName, String newFieldName) {

    }

    @Nonnull
    private static String javaType2jvm(@Nonnull String type) {
        switch (type.trim()) {
            case "boolean":
                return "Z";
            case "byte":
                return "B";
            case "char":
                return "C";
            case "short":
                return "S";
            case "int":
                return "I";
            case "float":
                return "F";
            case "long":
                return "J";
            case "double":
                return "D";
            case "void":
                return "V";
            default:
                int i = type.indexOf('[');
                if (i != -1) {
                    String t = type.substring(0, i);
                    StringBuilder arr = new StringBuilder("[");
                    while ((i = type.indexOf('[', i + 1)) != -1) {
                        arr.append('[');
                    }
                    arr.append(javaType2jvm(t));
                    return arr.toString();
                } else {
                    return classNameToType(type);
                }

        }
    }

    @Nonnull
    private List<String> parseArgs(String methodArgs) {
        final ArrayList<String> args = new ArrayList<>();
        if ("".equals(methodArgs)) {
            return args;
        }
        final String[] split = methodArgs.split(",");
        for (String type : split) {
            args.add(javaType2jvm(type));
        }
        return args;
    }

    @Override
    public final void processMethodMapping(String className,
                                           int firstLineNumber, int lastLineNumber,
                                           String methodReturnType,
                                           String methodName,
                                           String methodArguments,
                                           String newClassName,
                                           int newFirstLineNumber, int newLastLineNumber,
                                           String newMethodName) {
        final MethodMapping mapping = new MethodMapping(
                className,
                methodName,
                newClassName,
                newMethodName,
                methodArguments,
                methodReturnType,
                newFirstLineNumber,
                newLastLineNumber);
        methodMappings.add(mapping);
    }

    @Override
    public void processMethodResidualSignature(String signature) {
        methodMappings.get(methodMappings.size() - 1).residualSignature = signature;
    }

    private static final class MethodMapping {
        private final String className;
        private final String methodName;
        private final String newClassName;
        private final String newMethodName;
        private final String args;
        private final String returnType;
        private final int newFirstLineNumber;
        private final int newLastLineNumber;
        private String residualSignature;

        private MethodMapping(String className, String methodName,
                              String newClassName, String newMethodName,
                              String args, String returnType,
                              int newFirstLineNumber, int newLastLineNumber) {
            this.className = className;
            this.methodName = methodName;
            this.newClassName = newClassName;
            this.newMethodName = newMethodName;
            this.args = args;
            this.returnType = returnType;
            this.newFirstLineNumber = newFirstLineNumber;
            this.newLastLineNumber = newLastLineNumber;
        }

        private boolean hasNewLineRange() {
            return newFirstLineNumber != 0 || newLastLineNumber != 0;
        }
    }

    private static final class MappedInlineRange {
        private final MethodReference originalRef;
        private final int firstPc;
        private final int lastPc;
        private final boolean hasRange;
        private final boolean isResidualSelf;

        private MappedInlineRange(MethodReference originalRef,
                                  int firstPc,
                                  int lastPc,
                                  boolean hasRange,
                                  boolean isResidualSelf) {
            this.originalRef = originalRef;
            this.firstPc = firstPc;
            this.lastPc = lastPc;
            this.hasRange = hasRange;
            this.isResidualSelf = isResidualSelf;
        }
    }

    private static final class MethodGroupKey {
        private final String newClassName;
        private final String newMethodName;
        private final int newFirstLineNumber;
        private final int newLastLineNumber;

        private MethodGroupKey(MethodMapping methodMapping) {
            this.newClassName = methodMapping.newClassName;
            this.newMethodName = methodMapping.newMethodName;
            this.newFirstLineNumber = methodMapping.newFirstLineNumber;
            this.newLastLineNumber = methodMapping.newLastLineNumber;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;

            MethodGroupKey that = (MethodGroupKey) o;

            if (newFirstLineNumber != that.newFirstLineNumber) return false;
            if (newLastLineNumber != that.newLastLineNumber) return false;
            if (!newClassName.equals(that.newClassName)) return false;
            return newMethodName.equals(that.newMethodName);
        }

        @Override
        public int hashCode() {
            int result = newClassName.hashCode();
            result = 31 * result + newMethodName.hashCode();
            result = 31 * result + newFirstLineNumber;
            result = 31 * result + newLastLineNumber;
            return result;
        }
    }
}
