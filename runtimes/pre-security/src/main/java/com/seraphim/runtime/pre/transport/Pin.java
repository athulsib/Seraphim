package com.seraphim.runtime.pre.transport;

import java.io.InputStream;
import java.util.Arrays;

public final class Pin {
    private Pin() {
    }

    public static byte[] identity() {
        return resource("/seraphim-identity.pin");
    }

    public static byte[] tls() {
        return resource("/seraphim-tls.pin");
    }

    public static boolean matches(byte[] expected, byte[] actual) {
        return expected != null && actual != null && Arrays.equals(expected, actual);
    }

    private static byte[] resource(String name) {
        try (InputStream in = Pin.class.getResourceAsStream(name)) {
            if (in == null) {
                return null;
            }
            byte[] pin = in.readNBytes(33);
            if (pin.length == 32) {
                return pin;
            }
        } catch (Exception ignored) {
        }
        return null;
    }
}
