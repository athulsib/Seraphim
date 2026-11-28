package com.seraphim.security.checks.integrity;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class PreloaderDigestProbe implements Check {
    @Override
    public Signal run() {
        String hash = "unreadable";
        try (InputStream input = ClassLoader.getSystemResourceAsStream("me/athishh/seraphim/Load.class")) {
            if (input != null) {
                hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
            }
        } catch (Exception ignored) {
            hash = "unreadable";
        }
        return new Signal("preloader-digest", 0, new Evidence().put("sha256", hash).map());
    }
}
