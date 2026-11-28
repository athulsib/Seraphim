package com.seraphim.runtime.pre.loader;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

public final class ProductLoader extends ClassLoader {
    public static final int PRODUCT_MAX = 16 * 1024 * 1024;
    private static volatile ProductLoader latest;

    private final Map<String, byte[]> resources = new LinkedHashMap<>();
    private String entryName;

    public ProductLoader(ClassLoader parent) {
        super(parent);
    }

    public static ProductLoader latest() {
        return latest;
    }

    public String entryName() {
        return entryName;
    }

    public Class<?> define(String name, byte[] bytes) {
        try {
            if (bytes.length > PRODUCT_MAX) {
                throw new IllegalArgumentException("size");
            }
            return defineClass(name, bytes, 0, bytes.length);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public String install(byte[] jar) {
        latest = this;
        try {
            if (jar == null || jar.length == 0 || jar.length > PRODUCT_MAX) {
                throw new IllegalArgumentException("size");
            }
            Map<String, byte[]> files = readZip(jar);
            byte[] manifest = files.get("META-INF/MANIFEST.MF");
            if (manifest != null) {
                entryName = manifestEntry(new String(manifest, StandardCharsets.UTF_8));
            }
            List<Map.Entry<String, byte[]>> pending = new ArrayList<>();
            for (Map.Entry<String, byte[]> file : files.entrySet()) {
                String name = file.getKey();
                if (!name.endsWith(".class") || name.endsWith("module-info.class")) {
                    resources.put(name, file.getValue());
                    continue;
                }
                pending.add(file);
            }
            NoClassDefFoundError blocked = null;
            while (!pending.isEmpty()) {
                List<Map.Entry<String, byte[]>> later = new ArrayList<>();
                int defined = 0;
                for (Map.Entry<String, byte[]> file : pending) {
                    String binary = file.getKey().substring(0, file.getKey().length() - ".class".length()).replace('/', '.');
                    byte[] bytes = file.getValue();
                    try {
                        defineClass(binary, bytes, 0, bytes.length);
                        Arrays.fill(bytes, (byte) 0);
                        defined++;
                    } catch (NoClassDefFoundError ex) {
                        blocked = ex;
                        later.add(file);
                    }
                }
                if (defined == 0) {
                    throw blocked == null ? new NoClassDefFoundError("cycle") : blocked;
                }
                pending = later;
            }
            return entryName;
        } finally {
            Arrays.fill(jar, (byte) 0);
        }
    }

    @Override
    public InputStream getResourceAsStream(String name) {
        byte[] bytes = resources.get(name);
        if (bytes != null) {
            return new ByteArrayInputStream(bytes);
        }
        return super.getResourceAsStream(name);
    }

    private static String manifestEntry(String text) {
        for (String line : text.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Seraphim-Entry:")) {
                String name = trimmed.substring("Seraphim-Entry:".length()).trim();
                if (!name.isEmpty() && name.length() <= 256 && !name.contains("..")) {
                    return name;
                }
            }
        }
        return null;
    }

    static Map<String, byte[]> readZip(byte[] bytes) {
        if (bytes.length > PRODUCT_MAX) {
            throw new IllegalArgumentException("size");
        }
        Map<String, byte[]> files = new LinkedHashMap<>();
        int inflated = 0;
        int off = 0;
        while (off + 4 <= bytes.length && u32(bytes, off) == 0x04034b50) {
            if (files.size() >= 4096 || off + 30 > bytes.length) {
                throw new IllegalArgumentException("zip");
            }
            int flags = u16(bytes, off + 6);
            int method = u16(bytes, off + 8);
            int compressed = u32(bytes, off + 18);
            int nameLen = u16(bytes, off + 26);
            int extra = u16(bytes, off + 28);
            if ((flags & 0x8) != 0 || (method != 0 && method != 8) || compressed < 0 || nameLen < 1) {
                throw new IllegalArgumentException("zip");
            }
            int start = off + 30 + nameLen + extra;
            if (start < 0 || start > bytes.length || compressed > bytes.length - start) {
                throw new IllegalArgumentException("zip");
            }
            String name = new String(bytes, off + 30, nameLen, StandardCharsets.UTF_8);
            if (!safeName(name)) {
                throw new IllegalArgumentException("zip");
            }
            byte[] data = Arrays.copyOfRange(bytes, start, start + compressed);
            byte[] plain = method == 8 ? inflate(data) : data;
            if (plain.length > PRODUCT_MAX) {
                throw new IllegalArgumentException("size");
            }
            inflated += plain.length;
            if (inflated > PRODUCT_MAX) {
                throw new IllegalArgumentException("size");
            }
            files.put(name, plain);
            off = start + compressed;
        }
        if (files.isEmpty()) {
            throw new IllegalArgumentException("zip");
        }
        return files;
    }

    private static boolean safeName(String name) {
        if (name.isEmpty() || name.length() > 512 || name.startsWith("/") || name.startsWith("\\") || name.indexOf(':') >= 0) {
            return false;
        }
        for (String part : name.split("[/\\\\]")) {
            if ("..".equals(part)) {
                return false;
            }
        }
        return true;
    }

    private static byte[] inflate(byte[] compressed) {
        Inflater inflater = new Inflater(true);
        inflater.setInput(compressed);
        byte[] out = new byte[PRODUCT_MAX + 1];
        try {
            int len = inflater.inflate(out);
            if (!inflater.finished() || len > PRODUCT_MAX) {
                throw new IllegalArgumentException("size");
            }
            return Arrays.copyOf(out, len);
        } catch (DataFormatException ex) {
            throw new IllegalArgumentException("zip");
        } finally {
            inflater.end();
            Arrays.fill(out, (byte) 0);
        }
    }

    private static int u16(byte[] bytes, int off) {
        return ((bytes[off] & 0xff) | ((bytes[off + 1] & 0xff) << 8));
    }

    private static int u32(byte[] bytes, int off) {
        return (bytes[off] & 0xff)
                | ((bytes[off + 1] & 0xff) << 8)
                | ((bytes[off + 2] & 0xff) << 16)
                | ((bytes[off + 3] & 0xff) << 24);
    }
}
