package com.seraphim.runtime.pre.stage;

import com.seraphim.runtime.pre.loader.IsolatedLoader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class NativeBundle {
    static String entryPath() {
        return "com/seraphim/runtime/post/" + word() + ".class";
    }

    static String entryClass() {
        return "com.seraphim.runtime.post." + word();
    }

    private static String word() {
        return new String(new char[] {'N', 'a', 't', 'i', 'v', 'e', 'E', 'n', 't', 'r', 'y'});
    }

    private NativeBundle() {
    }

    public static boolean isBundle(byte[] bytes) {
        return bytes != null && bytes.length > 4 && bytes[0] == 'P' && bytes[1] == 'K' && bytes[2] == 3 && bytes[3] == 4;
    }

    public static Map<String, byte[]> entries(byte[] zip, boolean windows) throws IOException {
        String stubName = windows ? "stub/windows-x86_64.dll" : "stub/linux-x86_64.so";
        Map<String, byte[]> files = new LinkedHashMap<>();
        int total = 0;
        try (ZipInputStream stream = new ZipInputStream(new ByteArrayInputStream(zip))) {
            ZipEntry entry;
            while ((entry = stream.getNextEntry()) != null) {
                String name = entry.getName();
                if (files.size() == 8 || name.contains("..") || name.startsWith("/") || name.indexOf('\\') >= 0) {
                    throw new IllegalArgumentException("native-bundle");
                }
                int cap = stubName.equals(name) ? StubInstall.MAX_STUB : 64 * 1024;
                byte[] data = stream.readNBytes(cap + 1);
                if (data.length > cap) {
                    throw new IllegalArgumentException("native-bundle");
                }
                total += data.length;
                if (total > StubInstall.MAX_STUB + 64 * 1024) {
                    throw new IllegalArgumentException("native-bundle");
                }
                if (data.length >= 4 && data[0] == 'S' && data[1] == 'R' && data[2] == 'P' && data[3] == 'H') {
                    throw new IllegalArgumentException("stub-image");
                }
                files.put(name, data);
            }
        }
        if (files.size() != 2 || !files.containsKey(entryPath()) || !files.containsKey(stubName)) {
            throw new IllegalArgumentException("native-bundle");
        }
        return files;
    }

    public static Class<?> install(IsolatedLoader loader, byte[] zip, boolean windows) throws Exception {
        Map<String, byte[]> files = entries(zip, windows);
        String stubName = windows ? "stub/windows-x86_64.dll" : "stub/linux-x86_64.so";
        byte[] classBytes = files.get(entryPath());
        byte[] stub = files.get(stubName);
        try {
            Class<?> type = loader.define(entryClass(), classBytes);
            Path file = StubInstall.materialize(stub);
            type.getMethod("load", String.class, byte[].class).invoke(null, file.toAbsolutePath().toString(), StubInstall.sha256(stub));
            return type;
        } finally {
            Arrays.fill(classBytes, (byte) 0);
            Arrays.fill(stub, (byte) 0);
        }
    }
}
