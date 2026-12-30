package com.nmmedit.apkprotect.dex2c;

import com.android.tools.smali.dexlib2.iface.Method;
import com.google.common.collect.HashMultimap;
import com.nmmedit.apkprotect.dex2c.converter.JniCodeGenerator;

import javax.annotation.Nonnull;
import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * dex处理后生成新dex及c代码,文件名结构配置
 */
public class DexConfig {
    private final File outputDir;
    private final String dexName;

    //记录壳dex被处理过的类及处理后的方法, 因为可能新增方法所以壳dex方法跟需要转换的dex并不相等
    //单独记录下来,主要后面交给java-asm处理转换前的class文件
    private HashMultimap<String, List<? extends Method>> shellMethods;

    //jnicodegenerator 处理完成后,缓存已处理的类及方法
    private Set<String> handledNativeClasses;
    private Map<String, Integer> nativeMethodOffsets;

    private int matchedClassCount;
    private int matchedMethodCount;
    private int skippedEmptyMethodCount;
    private int outlinedSwitchMethodCount;
    private int outlinedProtectedTargetCount;
    private int outlinedTotalTargetCount;

    public DexConfig(File outputDir, String dexFileName) {
        this.outputDir = outputDir;
        int i = dexFileName.lastIndexOf('.');
        if (i != -1) {
            this.dexName = dexFileName.substring(0, i);
        } else {
            this.dexName = dexFileName;
        }
    }

    public File getOutputDir() {
        return outputDir;
    }

    public String getDexName() {
        return dexName;
    }

    // 每个处理过的类都通过这个类调用本地方法注册入口
    public String getRegisterNativesClassName() {
        return "com/google/libc/ReactNative";
    }

    public String getRegisterNativesMethodName() {
        final String dexName = getDexName();
        if (dexName.startsWith("classes")) {
            return "js" + dexName.substring("classes".length());
        }
        return "js" + dexName;
    }

    @Nonnull
    public Set<String> getHandledNativeClasses() {
        return handledNativeClasses;
    }

    public int getOffsetFromClassName(String className) {
        return nativeMethodOffsets.get(className);
    }

    public void setResult(JniCodeGenerator codeGenerator) {
        handledNativeClasses = codeGenerator.getHandledNativeClasses();
        nativeMethodOffsets = codeGenerator.getNativeMethodOffsets();
    }


    public void setShellMethods(HashMultimap<String, List<? extends Method>> shellMethods) {
        this.shellMethods = shellMethods;
    }

    public HashMultimap<String, List<? extends Method>> getShellMethods() {
        return shellMethods;
    }

    public void setMatchedStats(int matchedClassCount, int matchedMethodCount) {
        this.matchedClassCount = matchedClassCount;
        this.matchedMethodCount = matchedMethodCount;
    }

    public int getMatchedClassCount() {
        return matchedClassCount;
    }

    public int getMatchedMethodCount() {
        return matchedMethodCount;
    }

    public void setSkippedEmptyMethodCount(int skippedEmptyMethodCount) {
        this.skippedEmptyMethodCount = skippedEmptyMethodCount;
    }

    public int getSkippedEmptyMethodCount() {
        return skippedEmptyMethodCount;
    }

    public void setOutlinedSwitchStats(int outlinedSwitchMethodCount,
                                       int outlinedProtectedTargetCount,
                                       int outlinedTotalTargetCount) {
        this.outlinedSwitchMethodCount = outlinedSwitchMethodCount;
        this.outlinedProtectedTargetCount = outlinedProtectedTargetCount;
        this.outlinedTotalTargetCount = outlinedTotalTargetCount;
    }

    public int getOutlinedSwitchMethodCount() {
        return outlinedSwitchMethodCount;
    }

    public int getOutlinedProtectedTargetCount() {
        return outlinedProtectedTargetCount;
    }

    public int getOutlinedTotalTargetCount() {
        return outlinedTotalTargetCount;
    }

    /**
     * 方法被标识为native的dex,用于替换原dex
     */
    public File getShellDexFile() {
        return new File(outputDir, dexName + "_shell.dex");
    }

    /**
     * 符号及方法实现dex文件,用于生成c代码
     */
    public File getImplDexFile() {
        return new File(outputDir, dexName + "_impl.dex");
    }

    /**
     * 本地方法实现
     */
    public File getNativeFunctionsFile() {
        return new File(outputDir, dexName + "_native_functions.c");
    }

    /**
     * 初始化代码头文件及初始化函数名,提供函数给外部调用
     */
    public HeaderFileAndSetupFuncName getHeaderFileAndSetupFunc() {
        return new HeaderFileAndSetupFuncName(
                new File(outputDir, dexName + "_native_functions.h"),
                dexName + "_setup");

    }

    /**
     * 符号解析器代码文件
     */
    public File getResolverFile() {
        return new File(outputDir, dexName + "_resolver.c");
    }

    public static class HeaderFileAndSetupFuncName {
        public final File headerFile;
        public final String setupFunctionName;

        private HeaderFileAndSetupFuncName(File headerFile, String setupFunctionName) {
            this.headerFile = headerFile;
            this.setupFunctionName = setupFunctionName;
        }
    }
}
