package me.athishh.seraphim;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class BytesLoader {
    private static final int MAX_VERSION = 21;

    private BytesLoader() {
    }

    public static byte[] image(ClassLoader loader) {
        if (loader instanceof MemoryLoader memory) {
            return memory.image;
        }
        return new byte[0];
    }

    public static ClassLoader open(ClassLoader parent, byte[] blob) throws IOException {
        if (blob.length >= 4 && (blob[0] & 0xff) == 0xca && (blob[1] & 0xff) == 0xfe) {
            MemoryLoader loader = new MemoryLoader(parent);
            loader.add(blob);
            return loader;
        }
        Map<String, byte[]> classes = new HashMap<>();
        Map<String, byte[]> resources = new HashMap<>();
        Map<String, Integer> versions = new HashMap<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(blob))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                String path = entry.getName();
                if (path.endsWith("/")) {
                    continue;
                }
                int version = 8;
                if (path.startsWith("META-INF/versions/")) {
                    int slash = path.indexOf('/', "META-INF/versions/".length());
                    if (slash < 0) {
                        continue;
                    }
                    try {
                        version = Integer.parseInt(path.substring("META-INF/versions/".length(), slash));
                    } catch (NumberFormatException ignored) {
                        continue;
                    }
                    if (version > MAX_VERSION) {
                        continue;
                    }
                    path = path.substring(slash + 1);
                }
                byte[] bytes = zip.readAllBytes();
                if (!path.endsWith(".class") || path.endsWith("module-info.class")) {
                    resources.put(path, bytes);
                    continue;
                }
                String name = path.substring(0, path.length() - ".class".length()).replace('/', '.');
                Integer seen = versions.get(name);
                if (seen != null && seen > version) {
                    continue;
                }
                classes.put(name, bytes);
                versions.put(name, version);
            }
        }
        return new MemoryLoader(parent, classes, resources, canonical(classes));
    }

    static byte[] canonical(Map<String, byte[]> classes) throws IOException {
        List<String> names = new ArrayList<>(classes.keySet());
        Collections.sort(names);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String name : names) {
            byte[] named = name.getBytes(StandardCharsets.UTF_8);
            byte[] body = classes.get(name);
            if (named.length > 65535 || body == null) {
                throw new IOException("image");
            }
            out.write((named.length >> 8) & 0xff);
            out.write(named.length & 0xff);
            out.write(named);
            out.write((body.length >>> 24) & 0xff);
            out.write((body.length >>> 16) & 0xff);
            out.write((body.length >>> 8) & 0xff);
            out.write(body.length & 0xff);
            out.write(body);
        }
        return out.toByteArray();
    }

    static final class MemoryLoader extends ClassLoader {
        private final Map<String, byte[]> classes;
        private final Map<String, byte[]> resources;
        private final byte[] image;

        MemoryLoader(ClassLoader parent) {
            this(parent, new HashMap<>(), new HashMap<>(), new byte[0]);
        }

        MemoryLoader(ClassLoader parent, Map<String, byte[]> classes, Map<String, byte[]> resources, byte[] image) {
            super(parent);
            this.classes = classes;
            this.resources = resources;
            this.image = image;
        }

        public byte[] image() {
            return image;
        }

        @Override
        public URL getResource(String name) {
            byte[] bytes = resources.get(name);
            if (bytes == null) {
                return super.getResource(name);
            }
            try {
                return new URL(null, "seraphim:/" + name, new URLStreamHandler() {
                    @Override
                    protected URLConnection openConnection(URL url) {
                        return new URLConnection(url) {
                            @Override
                            public void connect() {
                            }

                            @Override
                            public InputStream getInputStream() {
                                return new ByteArrayInputStream(bytes);
                            }
                        };
                    }
                });
            } catch (IOException ex) {
                return null;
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

        void add(byte[] bytes) {
            defineClass(null, bytes, 0, bytes.length);
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            synchronized (getClassLoadingLock(name)) {
                Class<?> type = findLoadedClass(name);
                if (type == null && classes.containsKey(name)) {
                    byte[] bytes = classes.remove(name);
                    type = defineClass(name, bytes, 0, bytes.length);
                }
                if (type == null) {
                    type = super.loadClass(name, resolve);
                    return type;
                }
                if (resolve) {
                    resolveClass(type);
                }
                return type;
            }
        }
    }
}
