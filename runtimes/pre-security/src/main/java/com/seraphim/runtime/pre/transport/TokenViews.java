package com.seraphim.runtime.pre.transport;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public final class TokenViews {
    private TokenViews() {
    }

    public static long counter(String token) {
        return Long.parseLong(field(token, 2));
    }

    public static String stage(String token) {
        return field(token, 1);
    }

    public static byte[] aad(long counter) {
        return ByteBuffer.allocate(8).putLong(counter).array();
    }

    private static String field(String token, int index) {
        int dot = token == null ? -1 : token.indexOf('.');
        if (dot <= 0) {
            throw new IllegalArgumentException("token");
        }
        String body = new String(Base64.getUrlDecoder().decode(token.substring(0, dot)), StandardCharsets.UTF_8);
        String[] parts = body.split("\\|", -1);
        if (parts.length != 6 || parts[index].isEmpty()) {
            throw new IllegalArgumentException("token");
        }
        return parts[index];
    }
}
