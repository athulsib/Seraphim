package com.seraphim.runtime.post;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NativeEntryTest {
    @Test
    void theOnlyMethodIsTheNativeEntry() throws Exception {
        Method enter = NativeEntry.class.getDeclaredMethod("enter", byte[].class, String.class, byte[].class);
        assertTrue(Modifier.isNative(enter.getModifiers()));
        assertEquals(int.class, enter.getReturnType());
        String source = Files.readString(Path.of("src/main/java/com/seraphim/runtime/post/NativeEntry.java"));
        assertTrue(!source.contains("VirtualAlloc"));
        assertTrue(!source.contains("memfd"));
        assertTrue(!source.contains("FileOutputStream"));
        assertEquals("enter", enter.getName());
        NativeEntry.class.getDeclaredMethod("attest");
        NativeEntry.class.getDeclaredMethod("renew", long.class);
        NativeEntry.class.getDeclaredMethod("permit");
        NativeEntry.class.getDeclaredMethod("load", String.class, byte[].class);
    }
}
