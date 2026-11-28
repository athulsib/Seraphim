package com.seraphim.runtime.pre;

import com.seraphim.runtime.pre.crypto.aead.Aead;
import com.seraphim.runtime.pre.crypto.kex.Handshake;
import com.seraphim.runtime.pre.crypto.kex.Hkdf;
import com.seraphim.runtime.pre.secret.SecretHolder;
import com.seraphim.runtime.pre.stage.SessionRunner;
import com.seraphim.runtime.pre.transport.Cbor;
import com.seraphim.runtime.pre.transport.ClientHello;
import com.seraphim.runtime.pre.transport.HttpChannel;
import com.seraphim.runtime.pre.transport.StageMessage;
import com.seraphim.runtime.pre.transport.TokenViews;
import org.junit.jupiter.api.Test;

import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuntimePreTest {
    @Test
    void ed25519SignatureRoundTrips() {
        java.security.KeyPair keys = Handshake.identity();
        byte[] message = Handshake.transcript("3", "team-1", "prod");
        byte[] signature = Handshake.sign(keys.getPrivate(), message);
        assertTrue(Handshake.verify(Handshake.rawPublic(keys.getPublic()), message, signature));
    }

    @Test
    void hkdfMatchesTheRfcVector() {
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] salt = HexFormat.of().parseHex("000102030405060708090a0b0c");
        byte[] info = HexFormat.of().parseHex("f0f1f2f3f4f5f6f7f8f9");
        byte[] okm = Hkdf.derive(ikm, salt, info, 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", HexFormat.of().formatHex(okm));
    }

    @Test
    void aeadRoundTripRejectsTheOtherSessionKey() {
        byte[] plain = "class-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] keyA = new byte[32];
        byte[] keyB = new byte[32];
        Arrays.fill(keyA, (byte) 3);
        Arrays.fill(keyB, (byte) 4);
        byte[] sealed = Aead.seal(keyA, plain);
        assertArrayEquals(plain, Aead.open(keyA, sealed));
        assertThrows(IllegalStateException.class, () -> Aead.open(keyB, sealed));
    }

    @Test
    void holderWipesAndDoesNotTouchSystemProperties() throws Exception {
        SecretHolder holder = new SecretHolder();
        holder.put(new byte[] {1, 2, 3, 4});
        assertEquals(4, holder.use().length);
        holder.wipe();
        assertEquals(0, holder.use().length);
        String source = Files.readString(Path.of("src/main/java/com/seraphim/runtime/pre/secret/SecretHolder.java"));
        assertFalse(source.contains("System.setProperty"));
        assertFalse(source.contains("System.getenv"));
    }

    @Test
    void constantPoolDoesNotNameChecks() throws Exception {
        Path root = Path.of("build/classes/java/main");
        StringBuilder all = new StringBuilder();
        try (var files = Files.walk(root)) {
            for (Path file : files.filter(path -> path.toString().endsWith(".class")).toList()) {
                all.append(new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1));
            }
        }
        for (String name : List.of("AgentProbe", "DebugProbe", "DumpFlagProbe", "GcFlagProbe", "JvmIdentityProbe", "PreloaderDigestProbe", "NativeEntry")) {
            assertFalse(all.toString().contains(name), name);
        }
    }

    @Test
    void cursorRunsAServerNamedClassThenDisableWipesTheKey() throws Exception {
        byte[] bytecode = compile("fixture.Ping", "package fixture; public class Ping { public String run() { return \"ran\"; } }");
        KeyPair serverIdentity = Handshake.identity();
        KeyPair serverEphemeral = Handshake.ephemeral();
        byte[] nonceS = new byte[32];
        Arrays.fill(nonceS, (byte) 4);
        AtomicReference<byte[]> sessionKey = new AtomicReference<>();
        AtomicReference<String> stageBody = new AtomicReference<>();
        SessionRunner.Pipe pipe = new SessionRunner.Pipe() {
            @Override
            public StageMessage hello(ClientHello hello) {
                byte[] shared = Handshake.shared(serverEphemeral.getPrivate(), hello.ephPub());
                byte[][] keys = Handshake.split(shared, hello.nonce(), nonceS);
                sessionKey.set(keys[0]);
                String token = token("sess", "SecurityStreaming", 1);
                byte[] sealed = Aead.seal(keys[0], bytecode, TokenViews.aad(1));
                byte[] signature = Handshake.sign(serverIdentity.getPrivate(), Handshake.transcript(
                        "3", "team-1", "prod", "lic", Handshake.b64(hello.ephPub()), Handshake.b64(hello.nonce()),
                        Handshake.b64(Handshake.rawPublic(serverEphemeral.getPublic())),
                        Handshake.b64(nonceS)));
                return new StageMessage(
                        "SecurityStreaming",
                        "continue",
                        token,
                        "fixture.Ping",
                        sealed,
                        "sess",
                        Handshake.rawPublic(serverEphemeral.getPublic()),
                        nonceS,
                        signature,
                        null);
            }

            @Override
            public StageMessage stage(String sessionId, String token, String evidence, byte[] key) {
                stageBody.set(evidence);
                return new StageMessage("Revoked", "disable", null, null, null, null, null, null, null, "preloader checksum mismatch");
            }
        };
        boolean[] disabled = {false};
        Object host = new Object() {
            @SuppressWarnings("unused")
            public void disable() {
                disabled[0] = true;
            }
        };
        SessionRunner runner = new SessionRunner(pipe, () -> "hw", Handshake.rawPublic(serverIdentity.getPublic()));
        runner.run("https://example/api/v1/client/teams/team-1", "lic", "prod", "weak", getClass().getClassLoader(), host);
        assertTrue(disabled[0]);
        assertTrue(stageBody.get().startsWith("ran\njdwp="));
        assertEquals(0, runner.secrets().use().length);
        assertTrue(sessionKey.get().length == 32);
    }

    @Test
    void cborFrameRejectsUnknownFieldsAndCleartextOffLoopback() {
        LinkedHashMap<String, Object> map = new LinkedHashMap<>();
        map.put("ver", 3L);
        map.put("type", "client_hello");
        byte[] encoded = Cbor.encode(map);
        assertEquals("a264747970656c636c69656e745f68656c6c6f6376657203", HexFormat.of().formatHex(encoded));
        assertArrayEquals(encoded, Cbor.unframe(Cbor.frame(encoded)));
        LinkedHashMap<String, Object> extra = new LinkedHashMap<>();
        extra.put("type", "client_hello");
        extra.put("extra", 1L);
        assertThrows(IllegalArgumentException.class, () -> Cbor.decodeMap(Cbor.encode(extra), "type"));
        assertThrows(IllegalArgumentException.class, () -> Cbor.unframe(new byte[] {0, 0, 0, 8, 1}));
        assertFalse(HttpChannel.allows(URI.create("http://example.com/seraphim/hello")));
        assertFalse(HttpChannel.allows(URI.create("https://user@license.example/seraphim/hello")));
        assertTrue(HttpChannel.allows(URI.create("http://127.0.0.1:18080/seraphim/hello")));
        assertTrue(HttpChannel.allows(URI.create("https://license.example/seraphim/hello")));
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 3);
        byte[] sealed = Aead.seal(key, "class".getBytes(StandardCharsets.UTF_8), TokenViews.aad(1));
        assertThrows(IllegalStateException.class, () -> Aead.open(key, sealed, TokenViews.aad(2)));
    }

    private static String token(String session, String stage, int counter) {
        String body = session + "|" + stage + "|" + counter + "|abc|hw|9999999999999";
        return Base64.getUrlEncoder().withoutPadding().encodeToString(body.getBytes(StandardCharsets.UTF_8))
                + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[64]);
    }

    private static byte[] compile(String name, String source) {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        var manager = new javax.tools.ForwardingJavaFileManager<javax.tools.JavaFileManager>(compiler.getStandardFileManager(null, null, null)) {
            byte[] bytes;

            @Override
            public JavaFileObject getJavaFileForOutput(Location location, String className, JavaFileObject.Kind kind, javax.tools.FileObject sibling) {
                return new SimpleJavaFileObject(URI.create("mem:///" + className), kind) {
                    @Override
                    public java.io.OutputStream openOutputStream() {
                        return new java.io.ByteArrayOutputStream() {
                            @Override
                            public void close() {
                                bytes = toByteArray();
                            }
                        };
                    }
                };
            }
        };
        JavaFileObject file = new SimpleJavaFileObject(URI.create("string:///" + name.replace('.', '/') + ".java"), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return source;
            }
        };
        if (!Boolean.TRUE.equals(compiler.getTask(null, manager, null, null, null, List.of(file)).call())) {
            throw new IllegalStateException("compile failed");
        }
        try {
            var field = manager.getClass().getDeclaredField("bytes");
            field.setAccessible(true);
            return (byte[]) field.get(manager);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
