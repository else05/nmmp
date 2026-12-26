package com.nmmedit.apkprotect.dex2c.converter.structs;

import com.android.tools.smali.dexlib2.base.BaseMethodParameter;
import com.android.tools.smali.dexlib2.iface.Annotation;
import org.jetbrains.annotations.Nullable;

import javax.annotation.Nonnull;
import java.util.Collections;
import java.util.Set;

public class EmptyAnnotationMethodParameter extends BaseMethodParameter {
    // Native methods have no debug_info_item/code_item, so drop debug parameter names
    // while optionally preserving runtime parameter annotations.
    @Nullable
    private final String name = null;
    @Nonnull
    private final String type;
    @Nonnull
    private final Set<? extends Annotation> annotations;

    public EmptyAnnotationMethodParameter(@Nonnull String type) {
        this(type, Collections.emptySet());
    }

    public EmptyAnnotationMethodParameter(@Nonnull String type,
                                          @Nonnull Set<? extends Annotation> annotations) {
        this.type = type;
        this.annotations = annotations;
    }

    @Nonnull
    @Override
    public Set<? extends Annotation> getAnnotations() {
        return annotations;
    }

    @Nullable
    @Override
    public String getName() {
        return name;
    }

    @Nonnull
    @Override
    public String getType() {
        return type;
    }
}
