package com.seraphim.runtime.post;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

public final class NativeEntry {
    private NativeEntry() {
    }

    public static void load(String path, byte[] digest) {
        Path file = Path.of(path == null ? "" : path);
        Path parent = file.getParent();
        String name = file.getFileName() == null ? "" : file.getFileName().toString();
        if (!file.isAbsolute() || parent == null || !parent.getFileName().toString().startsWith("seraphim-stub")
                || (!"seraphim-stub.dll".equals(name) && !"libseraphim-stub.so".equals(name))) {
            throw new IllegalArgumentException("stub-path");
        }
        byte[] disk;
        try {
            disk = Files.readAllBytes(file);
        } catch (Exception ex) {
            throw new IllegalArgumentException("stub-hash");
        }
        if (digest == null || digest.length != 32 || disk.length < 64 || !MessageDigest.isEqual(digest, sha256(disk))) {
            throw new IllegalArgumentException("stub-hash");
        }
        boolean mz = disk[0] == 'M' && disk[1] == 'Z';
        boolean elf = (disk[0] & 0xff) == 0x7f && disk[1] == 'E' && disk[2] == 'L' && disk[3] == 'F';
        if (!mz && !elf) {
            throw new IllegalArgumentException("stub-magic");
        }
        System.load(file.toString());
        try {
            Files.deleteIfExists(file);
        } catch (Exception ignored) {
        }
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (Exception ex) {
            throw new IllegalArgumentException("stub-hash");
        }
    }

    public static native int enter(byte[] token, String endpoint, byte[] image);

    public static native byte[] attest();

    private static volatile long until;

    public static void renew(long epochMillis) {
        until = epochMillis;
    }

    public static boolean permit() {
        return System.currentTimeMillis() < until;
    }
}
