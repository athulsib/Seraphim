package com.seraphim.runtime.pre.transport;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

public final class Cbor {
    public static final int MAX_BYTES = 16 * 1024 * 1024 + 256 * 1024;
    private static final int MAX_DEPTH = 8;
    private static final int MAX_ITEMS = 32;
    private static final int MAX_TEXT = 8192;

    private Cbor() {
    }

    public static byte[] encode(Map<String, Object> map) {
        ByteBuffer buffer = ByteBuffer.allocate(Math.min(MAX_BYTES, Math.max(64, estimate(map))));
        buffer = write(buffer, map, 0);
        byte[] out = new byte[buffer.position()];
        buffer.flip();
        buffer.get(out);
        return out;
    }

    public static Map<String, Object> decodeMap(byte[] data, String... allowed) {
        ByteBuffer buffer = ByteBuffer.wrap(data);
        Object value = read(buffer, 0);
        if (buffer.hasRemaining() || !(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("cbor");
        }
        Map<String, Object> typed = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!(entry.getKey() instanceof String key) || !allowed(key, allowed)) {
                throw new IllegalArgumentException("cbor");
            }
            typed.put(key, entry.getValue());
        }
        if (typed.size() != map.size()) {
            throw new IllegalArgumentException("cbor");
        }
        return typed;
    }

    public static byte[] frame(byte[] cbor) {
        if (cbor.length > MAX_BYTES) {
            throw new IllegalArgumentException("cbor");
        }
        ByteBuffer buffer = ByteBuffer.allocate(4 + cbor.length);
        buffer.putInt(cbor.length);
        buffer.put(cbor);
        return buffer.array();
    }

    public static byte[] unframe(byte[] body) {
        if (body.length < 4) {
            throw new IllegalArgumentException("cbor");
        }
        ByteBuffer buffer = ByteBuffer.wrap(body);
        int length = buffer.getInt();
        if (length < 0 || length > MAX_BYTES || body.length != 4 + length) {
            throw new IllegalArgumentException("cbor");
        }
        byte[] cbor = new byte[length];
        buffer.get(cbor);
        return cbor;
    }

    private static boolean allowed(String key, String[] allowed) {
        for (String candidate : allowed) {
            if (candidate.equals(key)) {
                return true;
            }
        }
        return false;
    }

    private static int estimate(Object value) {
        if (value instanceof byte[] bytes) {
            return bytes.length + 8;
        }
        if (value instanceof String text) {
            return text.length() + 8;
        }
        if (value instanceof Map<?, ?> map) {
            int size = 8;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                size += estimate(entry.getKey()) + estimate(entry.getValue());
            }
            return size;
        }
        return 16;
    }

    private static ByteBuffer write(ByteBuffer buffer, Object value, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("cbor");
        }
        if (value == null) {
            return put(buffer, (byte) 0xf6);
        }
        if (value instanceof Boolean flag) {
            return put(buffer, (byte) (flag ? 0xf5 : 0xf4));
        }
        if (value instanceof Integer number) {
            return writeArgument(buffer, 0, number.longValue());
        }
        if (value instanceof Long number) {
            if (number < 0) {
                throw new IllegalArgumentException("cbor");
            }
            return writeArgument(buffer, 0, number);
        }
        if (value instanceof byte[] bytes) {
            if (bytes.length > MAX_BYTES) {
                throw new IllegalArgumentException("cbor");
            }
            buffer = writeArgument(buffer, 2, bytes.length);
            buffer = grow(buffer, bytes.length);
            buffer.put(bytes);
            return buffer;
        }
        if (value instanceof String text) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > MAX_TEXT) {
                throw new IllegalArgumentException("cbor");
            }
            buffer = writeArgument(buffer, 3, bytes.length);
            buffer = grow(buffer, bytes.length);
            buffer.put(bytes);
            return buffer;
        }
        if (value instanceof Map<?, ?> map) {
            if (map.size() > MAX_ITEMS) {
                throw new IllegalArgumentException("cbor");
            }
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new IllegalArgumentException("cbor");
                }
                sorted.put(key, entry.getValue());
            }
            buffer = writeArgument(buffer, 5, sorted.size());
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                buffer = write(buffer, entry.getKey(), depth + 1);
                buffer = write(buffer, entry.getValue(), depth + 1);
            }
            return buffer;
        }
        throw new IllegalArgumentException("cbor");
    }

    private static ByteBuffer writeArgument(ByteBuffer buffer, int major, long value) {
        int head = major << 5;
        if (value < 24) {
            return put(buffer, (byte) (head | value));
        }
        if (value < 256) {
            buffer = grow(buffer, 2);
            buffer.put((byte) (head | 24));
            buffer.put((byte) value);
            return buffer;
        }
        if (value < 65536) {
            buffer = grow(buffer, 3);
            buffer.put((byte) (head | 25));
            buffer.putShort((short) value);
            return buffer;
        }
        if (value <= 0xffffffffL) {
            buffer = grow(buffer, 5);
            buffer.put((byte) (head | 26));
            buffer.putInt((int) value);
            return buffer;
        }
        throw new IllegalArgumentException("cbor");
    }

    private static Object read(ByteBuffer buffer, int depth) {
        if (depth > MAX_DEPTH || !buffer.hasRemaining()) {
            throw new IllegalArgumentException("cbor");
        }
        int head = buffer.get() & 0xff;
        int major = head >>> 5;
        int ai = head & 0x1f;
        if (ai == 31) {
            throw new IllegalArgumentException("cbor");
        }
        if (major == 7) {
            if (ai == 20) {
                return Boolean.FALSE;
            }
            if (ai == 21) {
                return Boolean.TRUE;
            }
            if (ai == 22) {
                return null;
            }
            throw new IllegalArgumentException("cbor");
        }
        long argument = argument(buffer, ai);
        if (major == 0) {
            if (argument > Integer.MAX_VALUE && argument > 0xffffffffL) {
                throw new IllegalArgumentException("cbor");
            }
            return argument;
        }
        if (major == 2 || major == 3) {
            int limit = major == 2 ? MAX_BYTES : MAX_TEXT;
            if (argument > limit || argument > buffer.remaining()) {
                throw new IllegalArgumentException("cbor");
            }
            byte[] bytes = new byte[(int) argument];
            buffer.get(bytes);
            return major == 2 ? bytes : new String(bytes, StandardCharsets.UTF_8);
        }
        if (major == 5) {
            if (argument > MAX_ITEMS) {
                throw new IllegalArgumentException("cbor");
            }
            Map<String, Object> map = new LinkedHashMap<>();
            for (long i = 0; i < argument; i++) {
                Object key = read(buffer, depth + 1);
                if (!(key instanceof String name) || map.containsKey(name)) {
                    throw new IllegalArgumentException("cbor");
                }
                map.put(name, read(buffer, depth + 1));
            }
            return map;
        }
        throw new IllegalArgumentException("cbor");
    }

    private static long argument(ByteBuffer buffer, int ai) {
        if (ai < 24) {
            return ai;
        }
        if (ai == 24) {
            if (!buffer.hasRemaining()) {
                throw new IllegalArgumentException("cbor");
            }
            int value = buffer.get() & 0xff;
            if (value < 24) {
                throw new IllegalArgumentException("cbor");
            }
            return value;
        }
        if (ai == 25) {
            if (buffer.remaining() < 2) {
                throw new IllegalArgumentException("cbor");
            }
            int value = buffer.getShort() & 0xffff;
            if (value < 256) {
                throw new IllegalArgumentException("cbor");
            }
            return value;
        }
        if (ai == 26) {
            if (buffer.remaining() < 4) {
                throw new IllegalArgumentException("cbor");
            }
            long value = buffer.getInt() & 0xffffffffL;
            if (value < 65536) {
                throw new IllegalArgumentException("cbor");
            }
            return value;
        }
        throw new IllegalArgumentException("cbor");
    }

    private static ByteBuffer put(ByteBuffer buffer, byte value) {
        buffer = grow(buffer, 1);
        buffer.put(value);
        return buffer;
    }

    private static ByteBuffer grow(ByteBuffer buffer, int needed) {
        if (buffer.remaining() >= needed) {
            return buffer;
        }
        ByteBuffer larger = ByteBuffer.allocate(Math.max(buffer.capacity() * 2, buffer.position() + needed));
        buffer.flip();
        larger.put(buffer);
        return larger;
    }
}
