package me.athishh.seraphim;

import java.security.MessageDigest;

public final class Checksum {
    public static final String SHOW = "00000000000000000000000000000000";
    static boolean matchedShow;

    private Checksum() {
    }

    public static String digest(Class<?> type) {
        try (var input = type.getClassLoader().getResourceAsStream(type.getName().replace('.', '/') + ".class")) {
            if (input == null) {
                return SHOW;
            }
            byte[] hashed = MessageDigest.getInstance("MD5").digest(input.readAllBytes());
            String hex = hex(hashed);
            matchedShow = hex.equals(SHOW);
            return hex;
        } catch (Exception ignored) {
            return SHOW;
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            out.append(Character.forDigit((value >> 4) & 0xf, 16));
            out.append(Character.forDigit(value & 0xf, 16));
        }
        return out.toString();
    }
}
