package me.athishh.seraphim;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CostumeTest {
    @Test
    void baitLinesLookLikeAReadyChecksumAndLicense() {
        String text = new String(Bait.request("abc", "license-key"), StandardCharsets.US_ASCII);
        assertEquals("READY\nabc\nlicense-key\n", text);
    }

    @Test
    void lengthPrefixCarriesASignature() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] encoded = pair.getPublic().getEncoded();
        byte[] raw = Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
        byte[] body = new byte[] {1, 2, 3};
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(body);
        byte[] signature = signer.sign();
        byte[] framed = new byte[4 + body.length + signature.length];
        framed[3] = 3;
        System.arraycopy(body, 0, framed, 4, body.length);
        System.arraycopy(signature, 0, framed, 7, signature.length);
        byte[] payload = Bait.payload(framed, raw);
        assertNotNull(payload);
        assertEquals(3, payload.length);
        assertEquals(1, payload[0]);
        framed[4] ^= 1;
        assertNull(Bait.payload(framed, raw));
        assertNull(Bait.payload(body, raw));
    }

    @Test
    void localChecksumDoesNotHaveToMatchTheShowConstant() {
        String hex = Checksum.digest(Checksum.class);
        assertEquals(32, hex.length());
        assertFalse(Checksum.matchedShow);
    }

    @Test
    void publicClassesDoNotCarryTheRealChannel() throws Exception {
        String load = Files.readString(Path.of("src/main/java/me/athishh/seraphim/Load.java"));
        assertTrue(load.contains("Checksum"));
        assertFalse(load.contains("loader-backup"));
        Path classes = Path.of("build/classes/java/main/me/athishh/seraphim");
        for (Path file : Files.list(classes).toList()) {
            if (file.getFileName().toString().equals("Honeypot.class")) {
                continue;
            }
            String latin = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
            assertFalse(latin.contains("X25519"), file.getFileName().toString());
            assertFalse(latin.contains("NativeEntry"), file.getFileName().toString());
            assertFalse(latin.contains("JNI"), file.getFileName().toString());
            assertFalse(latin.contains("AgentProbe"), file.getFileName().toString());
            assertFalse(latin.contains("ObjectInputStream"), file.getFileName().toString());
            assertFalse(latin.contains("loader-backup"), file.getFileName().toString());
        }
        String honeypot = new String(Files.readAllBytes(classes.resolve("Honeypot.class")), StandardCharsets.ISO_8859_1);
        assertTrue(honeypot.contains("loader-backup"));
    }
}
