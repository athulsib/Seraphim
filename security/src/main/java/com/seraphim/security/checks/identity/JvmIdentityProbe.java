package com.seraphim.security.checks.identity;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class JvmIdentityProbe implements Check {
    @Override
    public Signal run() {
        String vendor = System.getProperty("java.vendor", "");
        String version = System.getProperty("java.version", "");
        String home = System.getProperty("java.home", "");
        String hash = "unreadable";
        try {
            Path release = Path.of(home, "release");
            if (Files.isRegularFile(release)) {
                hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(release)));
            }
        } catch (Exception ignored) {
            hash = "unreadable";
        }
        return new Signal("jvm", 0, new Evidence().put("vendor", vendor).put("version", version).put("hash", hash).map());
    }
}
