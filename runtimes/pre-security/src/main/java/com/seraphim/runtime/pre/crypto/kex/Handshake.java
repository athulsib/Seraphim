package com.seraphim.runtime.pre.crypto.kex;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

public final class Handshake {
    public static final String JAVA_INFO = "seraphim-java-v3";
    public static final String NATIVE_INFO = "seraphim-native-v3";
    private static final byte[] X25519_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00
    };
    private static final byte[] ED25519_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private Handshake() {
    }

    public static KeyPair ephemeral() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("X25519");
            generator.initialize(NamedParameterSpec.X25519);
            return generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static KeyPair identity() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static byte[] rawPublic(PublicKey key) {
        byte[] encoded = key.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    public static byte[] shared(PrivateKey ours, byte[] peerRaw) {
        try {
            byte[] spki = new byte[X25519_PREFIX.length + peerRaw.length];
            System.arraycopy(X25519_PREFIX, 0, spki, 0, X25519_PREFIX.length);
            System.arraycopy(peerRaw, 0, spki, X25519_PREFIX.length, peerRaw.length);
            PublicKey peer = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(spki));
            javax.crypto.KeyAgreement agreement = javax.crypto.KeyAgreement.getInstance("X25519");
            agreement.init(ours);
            agreement.doPhase(peer, true);
            return agreement.generateSecret();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static byte[] transcript(String... fields) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\n", fields).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static byte[] sign(PrivateKey key, byte[] message) {
        try {
            Signature signature = Signature.getInstance("Ed25519");
            signature.initSign(key);
            signature.update(message);
            return signature.sign();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static boolean verify(byte[] rawPublic, byte[] message, byte[] signature) {
        try {
            byte[] spki = new byte[ED25519_PREFIX.length + rawPublic.length];
            System.arraycopy(ED25519_PREFIX, 0, spki, 0, ED25519_PREFIX.length);
            System.arraycopy(rawPublic, 0, spki, ED25519_PREFIX.length, rawPublic.length);
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (Exception ex) {
            return false;
        }
    }

    public static byte[][] split(byte[] shared, byte[] nonceC, byte[] nonceS) {
        byte[] salt = new byte[nonceC.length + nonceS.length];
        System.arraycopy(nonceC, 0, salt, 0, nonceC.length);
        System.arraycopy(nonceS, 0, salt, nonceC.length, nonceS.length);
        return new byte[][] {
                Hkdf.derive(shared, salt, JAVA_INFO.getBytes(java.nio.charset.StandardCharsets.UTF_8), 32),
                Hkdf.derive(shared, salt, NATIVE_INFO.getBytes(java.nio.charset.StandardCharsets.UTF_8), 32)
        };
    }

    public static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    public static byte[] b64(String text) {
        return Base64.getDecoder().decode(text);
    }
}
