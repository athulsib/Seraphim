package com.seraphim.runtime.pre.loader;

import org.junit.jupiter.api.Test;

import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.zip.CRC32;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProductLoaderTest {
    @Test
    void installsTwoClassesAndNamesTheEntry() throws Exception {
        byte[] entry = compile("pkg.Entry", "package pkg; public class Entry { public static Object seen; public void enable(Object host) { seen = host; } }");
        byte[] other = compile("pkg.Other", "package pkg; public class Other {}");
        byte[] manifest = "Manifest-Version: 1.0\nSeraphim-Entry: pkg.Entry\n".getBytes(StandardCharsets.UTF_8);
        byte[] jar = concat(stored("pkg/Entry.class", entry), stored("pkg/Other.class", other), stored("META-INF/MANIFEST.MF", manifest));
        ProductLoader loader = new ProductLoader(ProductLoaderTest.class.getClassLoader());
        assertEquals("pkg.Entry", loader.install(jar));
        assertTrue(jar[0] == 0, "jar bytes stay in the caller buffer only after they are wiped");
        Object host = new Object();
        Class<?> type = loader.loadClass("pkg.Entry");
        Object instance = type.getDeclaredConstructor().newInstance();
        type.getMethod("enable", Object.class).invoke(instance, host);
        assertEquals(host, type.getField("seen").get(null));
        assertNotNull(loader.loadClass("pkg.Other"));
        assertNotNull(loader.getResourceAsStream("META-INF/MANIFEST.MF"));
    }

    @Test
    void definesAChildStoredBeforeItsParent() throws Exception {
        Path dir = Files.createTempDirectory("seraphim-loader");
        try {
            byte[] parent = compile("pkg.Parent", "package pkg; public class Parent {}");
            Files.createDirectories(dir.resolve("pkg"));
            Files.write(dir.resolve("pkg").resolve("Parent.class"), parent);
            byte[] child = compile("pkg.Child", "package pkg; public class Child extends Parent {}", dir);
            byte[] jar = concat(stored("pkg/Child.class", child), stored("pkg/Parent.class", parent));
            ProductLoader loader = new ProductLoader(ProductLoaderTest.class.getClassLoader());
            loader.install(jar);
            assertEquals("pkg.Parent", loader.loadClass("pkg.Child").getSuperclass().getName());
        } finally {
            try (var paths = Files.walk(dir)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (java.io.IOException ignored) {
                    }
                });
            }
        }
    }

    @Test
    void rejectsAJarPastTheCapAndASlippedName() {
        byte[] huge = new byte[ProductLoader.PRODUCT_MAX + 1];
        huge[0] = 'P';
        huge[1] = 'K';
        assertThrows(IllegalArgumentException.class, () -> new ProductLoader(null).install(huge));
        byte[] slipped = stored("../Evil.class", new byte[] { 1, 2, 3, 4 });
        assertThrows(IllegalArgumentException.class, () -> ProductLoader.readZip(slipped));
        byte[] descriptor = stored("a.class", new byte[] { 1, 2, 3, 4 });
        descriptor[6] = 8;
        assertThrows(IllegalArgumentException.class, () -> ProductLoader.readZip(descriptor));
    }

    private static byte[] stored(String name, byte[] data) {
        byte[] named = name.getBytes(StandardCharsets.UTF_8);
        CRC32 crc = new CRC32();
        crc.update(data);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x50);
        out.write(0x4b);
        out.write(0x03);
        out.write(0x04);
        write16(out, 20);
        write16(out, 0);
        write16(out, 0);
        write16(out, 0);
        write16(out, 0);
        write32(out, (int) crc.getValue());
        write32(out, data.length);
        write32(out, data.length);
        write16(out, named.length);
        write16(out, 0);
        out.writeBytes(named);
        out.writeBytes(data);
        return out.toByteArray();
    }

    private static void write16(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write((value >> 8) & 0xff);
    }

    private static void write32(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write((value >> 8) & 0xff);
        out.write((value >> 16) & 0xff);
        out.write((value >> 24) & 0xff);
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static byte[] compile(String name, String source) {
        return compile(name, source, null);
    }

    private static byte[] compile(String name, String source, Path classpath) {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        var manager = new javax.tools.ForwardingJavaFileManager<javax.tools.JavaFileManager>(compiler.getStandardFileManager(null, null, null)) {
            byte[] bytes;

            @Override
            public JavaFileObject getJavaFileForOutput(javax.tools.JavaFileManager.Location location, String className, JavaFileObject.Kind kind, javax.tools.FileObject sibling) {
                return new SimpleJavaFileObject(URI.create("mem:///" + className), kind) {
                    @Override
                    public java.io.OutputStream openOutputStream() {
                        return new ByteArrayOutputStream() {
                            @Override
                            public void close() {
                                bytes = toByteArray();
                            }
                        };
                    }
                };
            }
        };
        JavaFileObject file = new SimpleJavaFileObject(URI.create("string:///" + name.replace('.', '/') + ".java"), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return source;
            }
        };
        List<String> options = classpath == null ? List.of() : List.of("-classpath", classpath.toString());
        if (!Boolean.TRUE.equals(compiler.getTask(null, manager, null, options, null, List.of(file)).call())) {
            throw new IllegalStateException("compile failed");
        }
        try {
            var field = manager.getClass().getDeclaredField("bytes");
            field.setAccessible(true);
            return (byte[]) field.get(manager);
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
