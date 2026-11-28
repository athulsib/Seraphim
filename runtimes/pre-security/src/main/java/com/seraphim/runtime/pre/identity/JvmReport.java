package com.seraphim.runtime.pre.identity;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class JvmReport {
    private JvmReport() {
    }

    public static String vendor() {
        return bounded(System.getProperty("java.vendor", ""));
    }

    public static String version() {
        return bounded(System.getProperty("java.version", ""));
    }

    public static String hash() {
        try {
            Path modules = Path.of(System.getProperty("java.home", ""), "lib", "modules");
            if (!Files.isRegularFile(modules)) {
                return "";
            }
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream input = Files.newInputStream(modules)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = input.read(buffer)) > 0) {
                    digest.update(buffer, 0, read);
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String bounded(String value) {
        return value.length() > 128 ? value.substring(0, 128) : value;
    }
}
