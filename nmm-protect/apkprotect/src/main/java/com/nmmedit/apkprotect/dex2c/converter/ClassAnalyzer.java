package com.nmmedit.apkprotect.dex2c.converter;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.google.common.collect.Maps;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

//目前用于分析接口静态域，后面可能其他用途
//需要添加多个dex文件,以便完整分析class
public class ClassAnalyzer {
    private final Map<String, ClassDef> allClasses = Maps.newHashMap();

    private boolean hasJna;

    private int minSdk = 21;

    public ClassAnalyzer() {
    }

    public void setMinSdk(int minSdk) {
        this.minSdk = minSdk;
    }

    public void loadDexFile(@Nonnull File dexFile) throws IOException {
        try (InputStream input = new BufferedInputStream(new FileInputStream(dexFile))) {
            loadDexFile(DexBackedDexFile.fromInputStream(null, input));
        }
    }

    public void loadDexFile(@Nonnull DexBackedDexFile dexFile) {
        for (DexBackedClassDef classDef : dexFile.getClasses()) {
            allClasses.put(classDef.getType(), classDef);
        }
        //jna这个类有不少本地方法,不会被混淆,所以通过它是否存在来判断是否使用了jna
        //没发现jna相关类时,每次加载外部dex时判断,如果已经找到则不用再判断
        if(!hasJna) {
            hasJna = allClasses.containsKey("Lcom/sun/jna/Native;");
        }
    }

    public boolean hasJnaLib() {
        return hasJna;
    }

    // android6下直接通过jni调用jna方法会直接崩溃,所以需要判断是否有调用jna方法的指令.issue #31
    // 遍历方法字节码,判断是否有直接调用jna方法的指令,如果有返回true
    public boolean hasCallJnaMethod(@Nonnull Method method) {
        if (!hasJnaLib()) {
            return false;
        }
        final MethodImplementation implementation = method.getImplementation();
        if (implementation == null) {
            return false;
        }
        for (Instruction instruction : implementation.getInstructions()) {
            switch (instruction.getOpcode()) {
                //jna调用用的是调用接口方法,所以只需要检测这两个指令
                case INVOKE_INTERFACE:
                case INVOKE_INTERFACE_RANGE:
                    MethodReference methodReference = (MethodReference) ((ReferenceInstruction) instruction).getReference();
                    //如果调用的方法所在class实现接口中包含jna的Library则表示有直接调用jna的指令
                    if (matchInterface(allClasses.get(methodReference.getDefiningClass()), "Lcom/sun/jna/Library;")) {
                        return true;
                    }
            }
        }
        return false;
    }

    //判断class是否实现某个接口
    private boolean matchInterface(ClassDef classDef, String interfaceType) {
        return hasInterface(classDef, interfaceType, new HashSet<String>());
    }

    //处理接口中静态域无法通过子类获得值问题
    public FieldReference getDirectFieldRef(FieldReference reference) {
        final ClassDef classDef = allClasses.get(reference.getDefiningClass());
        if (classDef == null) {//不再当前dex中或者在系统库
            return null;
        }

        final String fieldName = reference.getName();
        final String fieldType = reference.getType();

        final ClassDef newClassDef = findFieldDefiningClass(classDef, fieldName, fieldType, new HashSet<String>());
        if (newClassDef != null) {
            return new ImmutableFieldReference(newClassDef.getType(), fieldName, fieldType);
        }


        return null;
    }

    private ClassDef findFieldDefiningClass(ClassDef classDef,
                                            String fieldName,
                                            String fieldType,
                                            Set<String> visited) {
        if (classDef == null || !visited.add(classDef.getType())) {
            return null;
        }
        //查找当前类的静态域，如果名称和类型匹配，则返回对应的classDef
        for (Field field : classDef.getStaticFields()) {
            if (field.getName().equals(fieldName) && field.getType().equals(fieldType)) {
                return classDef;
            }
        }
        //先查找直接及继承接口（遵循 JVM/DEX 字段解析顺序）
        for (String defInterface : classDef.getInterfaces()) {
            final ClassDef definingClass = findFieldDefiningClass(
                    allClasses.get(defInterface), fieldName, fieldType, visited);
            if (definingClass != null) {
                return definingClass;
            }
        }
        //再查找父类静态域
        final String superclass = classDef.getSuperclass();
        if (superclass != null) {
            return findFieldDefiningClass(allClasses.get(superclass), fieldName, fieldType, visited);
        }
        return null;
    }

    @Nullable
    public MethodReference findDirectMethod(@Nonnull MethodReference method) {
        if (minSdk < 23) {
            final ClassDef classDef = allClasses.get(method.getDefiningClass());
            if (classDef == null) {
                return null;
            }
            //从父类的direct method中查找名称和签名相同的方法
            final ClassDef superClass = allClasses.get(classDef.getSuperclass());
            return findDirectMethod(superClass,
                    method.getName(),
                    method.getParameterTypes(),
                    method.getReturnType());
        }
        return null;

    }

    @Nullable
    public ClassDef getClassDef(@Nonnull String className) {
        return allClasses.get(className);
    }

    public boolean isInterfaceInvokeSuper(@Nonnull String callerType,
                                          @Nonnull MethodReference reference) {
        final ClassDef targetClass = allClasses.get(reference.getDefiningClass());
        if (targetClass != null) {
            return AccessFlags.INTERFACE.isSet(targetClass.getAccessFlags());
        }

        final ClassDef callerClass = allClasses.get(callerType);
        if (callerClass == null) {
            return false;
        }
        if (AccessFlags.INTERFACE.isSet(callerClass.getAccessFlags())) {
            return true;
        }
        return hasInterface(callerClass, reference.getDefiningClass(), new HashSet<String>());
    }

    private boolean hasInterface(@Nullable ClassDef classDef,
                                 @Nonnull String interfaceType,
                                 @Nonnull Set<String> visited) {
        if (classDef == null || !visited.add(classDef.getType())) {
            return false;
        }
        for (String currentInterface : classDef.getInterfaces()) {
            if (interfaceType.equals(currentInterface)
                    || hasInterface(allClasses.get(currentInterface), interfaceType, visited)) {
                return true;
            }
        }
        return hasInterface(allClasses.get(classDef.getSuperclass()), interfaceType, visited);
    }

    @Nullable
    public MethodReference getInvokeSuperReference(@Nonnull String callerType,
                                                   @Nonnull MethodReference reference) {
        if (isInterfaceInvokeSuper(callerType, reference)) {
            return null;
        }
        final ClassDef callerClass = allClasses.get(callerType);
        if (callerClass == null || callerClass.getSuperclass() == null) {
            return null;
        }
        return createClassInvokeSuperReference(callerClass, reference);
    }

    @Nonnull
    public static MethodReference createClassInvokeSuperReference(
            @Nonnull ClassDef callerClass,
            @Nonnull MethodReference reference) {
        final String superclass = callerClass.getSuperclass();
        if (superclass == null) {
            throw new IllegalArgumentException("invoke-super caller has no superclass: "
                    + callerClass.getType());
        }
        return new ImmutableMethodReference(
                superclass,
                reference.getName(),
                reference.getParameterTypes(),
                reference.getReturnType());
    }

    //先查找当前类的direct method,找不到则查找超类的direct method
    @Nullable
    private MethodReference findDirectMethod(@Nonnull ClassDef thisClass,
                                             @Nonnull String name,
                                             @Nonnull List<? extends CharSequence> parameterTypes,
                                             @Nonnull String returnType
    ) {
        for (ClassDef classDef = thisClass; classDef != null; classDef = allClasses.get(classDef.getSuperclass())) {
            for (Method directMethod : classDef.getDirectMethods()) {
                //方法名及方法签名完全相等
                if (directMethod.getName().equals(name) &&
                        directMethod.getParameterTypes().equals(parameterTypes) &&
                        directMethod.getReturnType().equals(returnType)) {
                    return directMethod;
                }
            }
        }
        return null;
    }

    // 在当前类中查找方法,如果找不到则查找父类
    @Nullable
    public MethodReference findMethod(@Nonnull ClassDef thisClass,
                                      @Nonnull String name,
                                      @Nonnull List<? extends CharSequence> parameterTypes,
                                      @Nonnull String returnType
    ) {
        for (ClassDef classDef = thisClass; classDef != null; classDef = allClasses.get(classDef.getSuperclass())) {
            for (Method method : classDef.getMethods()) {
                //方法名及方法签名完全相等
                if (method.getName().equals(name) &&
                        method.getParameterTypes().equals(parameterTypes) &&
                        method.getReturnType().equals(returnType)) {
                    return method;
                }
            }
        }
        return null;
    }
}