package com.seraphim.runtime.pre.crypto.kex;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

public final class Hkdf {
    private Hkdf() {
    }

    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int length) {
        try {
            byte[] realSalt = salt == null || salt.length == 0 ? new byte[32] : salt;
            Mac extract = Mac.getInstance("HmacSHA256");
            extract.init(new SecretKeySpec(realSalt, "HmacSHA256"));
            byte[] prk = extract.doFinal(ikm);
            Mac expand = Mac.getInstance("HmacSHA256");
            expand.init(new SecretKeySpec(prk, "HmacSHA256"));
            byte[] okm = new byte[length];
            byte[] previous = new byte[0];
            int offset = 0;
            int counter = 1;
            while (offset < length) {
                expand.update(previous);
                expand.update(info);
                expand.update((byte) counter);
                previous = expand.doFinal();
                int take = Math.min(previous.length, length - offset);
                System.arraycopy(previous, 0, okm, offset, take);
                offset += take;
                counter++;
            }
            Arrays.fill(prk, (byte) 0);
            return okm;
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
