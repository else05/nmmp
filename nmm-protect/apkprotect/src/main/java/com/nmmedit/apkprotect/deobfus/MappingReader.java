package com.nmmedit.apkprotect.deobfus;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.*;
import java.nio.charset.StandardCharsets;

public class MappingReader {
    private final File mappingFile;
    private final InputStream mappingInput;

    public MappingReader(File mappingFile) {
        this.mappingFile = mappingFile;
        this.mappingInput = null;
    }

    public MappingReader(InputStream mappingInput) {
        this.mappingInput = mappingInput;
        this.mappingFile = null;
    }

    private Reader getMappingReader() throws IOException {
        if (mappingFile != null) {
            return new InputStreamReader(new FileInputStream(mappingFile), StandardCharsets.UTF_8);
        }
        if (mappingInput != null) {
            return new InputStreamReader(mappingInput, StandardCharsets.UTF_8);
        }
        throw new IOException("No mapping");
    }

    public void parse(MappingProcessor processor) throws IOException {
        try (BufferedReader reader = new BufferedReader(getMappingReader())
        ) {
            ClassMapping classMapping = null;
            boolean inClassHeader = false;
            boolean previousWasMethod = false;
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.startsWith("#")) {
                    if (classMapping == null && line.startsWith("# compiler:")) {
                        final String compiler = line.substring("# compiler:".length()).trim();
                        if (!compiler.isEmpty()) {
                            processor.processCompiler(compiler);
                        }
                    } else if (classMapping != null && inClassHeader && line.contains("com.android.tools.r8.synthesized")) {
                        try {
                            JsonObject metadata = JsonParser.parseString(line.substring(1).trim()).getAsJsonObject();
                            if ("com.android.tools.r8.synthesized".equals(metadata.get("id").getAsString())) {
                                processor.processClassSynthesized(classMapping.newClassName);
                            }
                        } catch (RuntimeException ignored) {
                            // Optional metadata does not prevent parsing the mapping body.
                        }
                    } else if (previousWasMethod && line.contains("com.android.tools.r8.residualsignature")) {
                        String signature = null;
                        try {
                            JsonObject metadata = JsonParser.parseString(line.substring(1).trim()).getAsJsonObject();
                            if ("com.android.tools.r8.residualsignature".equals(metadata.get("id").getAsString())) {
                                signature = metadata.get("signature").getAsString();
                            }
                        } catch (RuntimeException ignored) {
                            // Optional metadata does not prevent parsing the mapping body.
                        }
                        if (signature != null && signature.startsWith("(")) {
                            processor.processMethodResidualSignature(signature);
                        }
                    }
                    continue;
                }
                if (line.endsWith(":")) {
                    classMapping = processClassMapping(line, processor);
                    inClassHeader = classMapping != null;
                    previousWasMethod = false;
                } else if (classMapping != null) {
                    inClassHeader = false;
                    previousWasMethod = processClassMemberMapping(
                            classMapping.className,
                            classMapping.newClassName,
                            line,
                            processor);
                } else {
                    inClassHeader = false;
                    previousWasMethod = false;
                }
            }

        }
    }

    /**
     * 解析类映射并保留原类名和混淆后类名；格式无效时返回 null。
     */
    private ClassMapping processClassMapping(String line,
                                             MappingProcessor mappingProcessor) {
        // See if we can parse "___ -> ___:", containing the original
        // class name and the new class name.

        int arrowIndex = line.indexOf("->");
        if (arrowIndex < 0) {
            return null;
        }

        int colonIndex = line.indexOf(':', arrowIndex + 2);
        if (colonIndex < 0) {
            return null;
        }

        // Extract the elements.
        String className = line.substring(0, arrowIndex).trim();
        String newClassName = line.substring(arrowIndex + 2, colonIndex).trim();

        // Process this class name mapping.
        mappingProcessor.processClassMapping(className, newClassName);

        return new ClassMapping(className, newClassName);
    }

    /**
     * Parses the given line with a class member mapping and processes the
     * results with the given mapping processor.
     */
    private boolean processClassMemberMapping(String className,
                                           String newClassName,
                                           String line,
                                           MappingProcessor mappingProcessor) {
        // See if we can parse one of
        //     ___ ___ -> ___
        //     ___:___:___ ___(___) -> ___
        //     ___:___:___ ___(___):___ -> ___
        //     ___:___:___ ___(___):___:___ -> ___
        // containing the optional line numbers, the return type, the original
        // field/method name, optional arguments, the optional original line
        // numbers, and the new field/method name. The original field/method
        // name may contain an original class name "___.___".

        int colonIndex1 = line.indexOf(':');
        int colonIndex2 = colonIndex1 < 0 ? -1 : line.indexOf(':', colonIndex1 + 1);
        int spaceIndex = line.indexOf(' ', colonIndex2 + 2);
        int argumentIndex1 = line.indexOf('(', spaceIndex + 1);
        int argumentIndex2 = argumentIndex1 < 0 ? -1 : line.indexOf(')', argumentIndex1 + 1);
        int colonIndex3 = argumentIndex2 < 0 ? -1 : line.indexOf(':', argumentIndex2 + 1);
        int colonIndex4 = colonIndex3 < 0 ? -1 : line.indexOf(':', colonIndex3 + 1);
        int arrowIndex = line.indexOf("->", (colonIndex4 >= 0 ? colonIndex4 :
                colonIndex3 >= 0 ? colonIndex3 :
                        argumentIndex2 >= 0 ? argumentIndex2 :
                                spaceIndex) + 1);

        if (spaceIndex < 0 ||
                arrowIndex < 0) {
            return false;
        }

        // Extract the elements.
        String type = line.substring(colonIndex2 + 1, spaceIndex).trim();
        String name = line.substring(spaceIndex + 1, argumentIndex1 >= 0 ? argumentIndex1 : arrowIndex).trim();
        String newName = line.substring(arrowIndex + 2).trim();

        // Does the method name contain an explicit original class name?
        int dotIndex = name.lastIndexOf('.');
        if (dotIndex >= 0) {
            className = name.substring(0, dotIndex);
            name = name.substring(dotIndex + 1);
        }

        // Process this class member mapping.
        if (type.length() > 0 &&
                name.length() > 0 &&
                newName.length() > 0) {
            // Is it a field or a method?
            if (argumentIndex2 < 0) {
                mappingProcessor.processFieldMapping(className,
                        type,
                        name,
                        newClassName,
                        newName);
            } else {
                int firstLineNumber = 0;
                int lastLineNumber = 0;
                int newFirstLineNumber = 0;
                int newLastLineNumber = 0;

                if (colonIndex2 >= 0) {
                    firstLineNumber = newFirstLineNumber = Integer.parseInt(line.substring(0, colonIndex1).trim());
                    lastLineNumber = newLastLineNumber = Integer.parseInt(line.substring(colonIndex1 + 1, colonIndex2).trim());
                }

                if (colonIndex3 >= 0) {
                    firstLineNumber = Integer.parseInt(line.substring(colonIndex3 + 1, colonIndex4 > 0 ? colonIndex4 : arrowIndex).trim());
                    lastLineNumber = colonIndex4 < 0 ? firstLineNumber :
                            Integer.parseInt(line.substring(colonIndex4 + 1, arrowIndex).trim());
                }

                String arguments = line.substring(argumentIndex1 + 1, argumentIndex2).trim();

                mappingProcessor.processMethodMapping(className,
                        firstLineNumber,
                        lastLineNumber,
                        type,
                        name,
                        arguments,
                        newClassName,
                        newFirstLineNumber,
                        newLastLineNumber,
                        newName);
                return true;
            }
        }
        return false;
    }

    private static final class ClassMapping {
        private final String className;
        private final String newClassName;

        private ClassMapping(String className, String newClassName) {
            this.className = className;
            this.newClassName = newClassName;
        }
    }
}
