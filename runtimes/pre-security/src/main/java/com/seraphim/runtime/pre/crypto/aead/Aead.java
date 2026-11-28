package com.seraphim.runtime.pre.crypto.aead;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public final class Aead {
    private Aead() {
    }

    public static byte[] seal(byte[] key, byte[] plaintext) {
        return seal(key, plaintext, new byte[0]);
    }

    public static byte[] seal(byte[] key, byte[] plaintext, byte[] aad) {
        try {
            byte[] nonce = new byte[12];
            new SecureRandom().nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            byte[] body = cipher.doFinal(plaintext);
            byte[] packed = new byte[nonce.length + body.length];
            System.arraycopy(nonce, 0, packed, 0, nonce.length);
            System.arraycopy(body, 0, packed, nonce.length, body.length);
            return packed;
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static byte[] open(byte[] key, byte[] packed) {
        return open(key, packed, new byte[0]);
    }

    public static byte[] open(byte[] key, byte[] packed, byte[] aad) {
        try {
            if (packed.length < 28) {
                throw new IllegalArgumentException("aead");
            }
            byte[] nonce = new byte[12];
            System.arraycopy(packed, 0, nonce, 0, 12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(packed, 12, packed.length - 12);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
