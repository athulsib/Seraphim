package me.athishh.seraphim;

import org.junit.jupiter.api.Test;

import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;

class BytesLoaderTest {
    @Test
    void definesAClassFromBytesWithoutWritingAFile() throws Exception {
        byte[] bytecode = compile("fixture.Ping", "package fixture; public class Ping { public String ping() { return \"ok\"; } }");
        ClassLoader loader = BytesLoader.open(getClass().getClassLoader(), bytecode);
        Object value = loader.loadClass("fixture.Ping").getMethod("ping").invoke(loader.loadClass("fixture.Ping").getDeclaredConstructor().newInstance());
        assertEquals("ok", value);
    }

    @Test
    void definesClassesFromAnInMemoryJar() throws Exception {
        byte[] bytecode = compile("fixture.JarPing", "package fixture; public class JarPing { public String ping() { return \"jar\"; } }");
        ByteArrayOutputStream jarBytes = new ByteArrayOutputStream();
        try (JarOutputStream jar = new JarOutputStream(jarBytes)) {
            jar.putNextEntry(new JarEntry("fixture/JarPing.class"));
            jar.write(bytecode);
            jar.closeEntry();
        }
        ClassLoader loader = BytesLoader.open(getClass().getClassLoader(), jarBytes.toByteArray());
        Class<?> type = loader.loadClass("fixture.JarPing");
        assertEquals("jar", type.getMethod("ping").invoke(type.getDeclaredConstructor().newInstance()));
    }

    private static byte[] compile(String name, String source) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        ByteArrayJavaFile file = new ByteArrayJavaFile(name, source);
        CapturingFileManager manager = new CapturingFileManager(compiler.getStandardFileManager(null, null, null));
        Boolean ok = compiler.getTask(null, manager, null, null, null, List.of(file)).call();
        if (!Boolean.TRUE.equals(ok)) {
            throw new IllegalStateException("compile failed");
        }
        return manager.bytes;
    }

    private static final class ByteArrayJavaFile extends SimpleJavaFileObject {
        private final String source;

        ByteArrayJavaFile(String name, String source) {
            super(URI.create("string:///" + name.replace('.', '/') + ".java"), Kind.SOURCE);
            this.source = source;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return source;
        }
    }

    private static final class CapturingFileManager extends javax.tools.ForwardingJavaFileManager<javax.tools.JavaFileManager> {
        private byte[] bytes;

        CapturingFileManager(javax.tools.JavaFileManager manager) {
            super(manager);
        }

        @Override
        public JavaFileObject getJavaFileForOutput(Location location, String className, JavaFileObject.Kind kind, javax.tools.FileObject sibling) {
            return new SimpleJavaFileObject(URI.create("mem:///" + className), kind) {
                @Override
                public java.io.OutputStream openOutputStream() {
                    return new java.io.ByteArrayOutputStream() {
                        @Override
                        public void close() {
                            bytes = toByteArray();
                        }
                    };
                }
            };
        }
    }
}
