package com.seraphim.runtime.pre.stage;

import com.seraphim.runtime.pre.crypto.aead.Aead;
import com.seraphim.runtime.pre.crypto.kex.Handshake;
import com.seraphim.runtime.pre.identity.JvmReport;
import com.seraphim.runtime.pre.loader.IsolatedLoader;
import com.seraphim.runtime.pre.loader.ProductLoader;
import com.seraphim.runtime.pre.secret.SecretHolder;
import com.seraphim.runtime.pre.transport.ClientHello;
import com.seraphim.runtime.pre.transport.NativeRelay;
import com.seraphim.runtime.pre.transport.StageMessage;
import com.seraphim.runtime.pre.transport.TokenViews;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

public final class SessionRunner {
    public interface Pipe {
        StageMessage hello(ClientHello hello);

        StageMessage stage(String sessionId, String token, String evidence, byte[] key);

        default StageMessage heartbeat(String sessionId, String token, String license, String product, String hwid, byte[] key) {
            return new StageMessage("Terminal", "disable", null, null, null, null, null, null, null, null);
        }

        default StageMessage heartbeat(String sessionId, String token, String license, String product, String hwid, byte[] key, byte[] attest) {
            return heartbeat(sessionId, token, license, product, hwid, key);
        }
    }

    private final Pipe pipe;
    private final Supplier<String> hwid;
    private final byte[] identityPin;
    private final SecretHolder secrets = new SecretHolder();
    private final Cursor cursor = new Cursor();
    private byte[] serverNonce = new byte[0];

    public SessionRunner(Pipe pipe, Supplier<String> hwid, byte[] identityPin) {
        this.pipe = pipe;
        this.hwid = hwid;
        this.identityPin = identityPin;
    }

    public SecretHolder secrets() {
        return secrets;
    }

    public void run(String endpoint, String license, String product, String weakHash, ClassLoader parent, Object host) {
        try {
            walk(endpoint, license, product, weakHash, parent, host);
        } catch (Exception ex) {
            secrets.wipe();
            stop(host, "error " + ex.getClass().getSimpleName() + " " + ex.getMessage());
        }
    }

    private void walk(String endpoint, String license, String product, String weakHash, ClassLoader parent, Object host) throws Exception {
        if (identityPin == null || identityPin.length != 32) {
            stop(host, "pin");
            return;
        }
        if (VmGuard.deny()) {
            stop(host, "guard " + VmGuard.report());
            return;
        }
        KeyPair ephemeral = Handshake.ephemeral();
        byte[] nonceC = new byte[32];
        new SecureRandom().nextBytes(nonceC);
        byte[] ephPub = Handshake.rawPublic(ephemeral.getPublic());
        String os = System.getProperty("os.name", "").toLowerCase().contains("win") ? "windows" : "linux";
        StageMessage message = pipe.hello(new ClientHello(product, license, ephPub, nonceC, hwid.get(), weakHash, os,
                JvmReport.vendor(), JvmReport.version(), JvmReport.hash(), preloaderDigest(host)));
        if (message.sig() == null || message.ephPubS() == null || message.nonceS() == null) {
            stop(host, "hello");
            return;
        }
        byte[] transcript = Handshake.transcript("3", team(endpoint), product, license, Handshake.b64(ephPub), Handshake.b64(nonceC),
                Handshake.b64(message.ephPubS()), Handshake.b64(message.nonceS()));
        if (!Handshake.verify(identityPin, transcript, message.sig())) {
            stop(host, "signature");
            return;
        }
        serverNonce = message.nonceS() == null ? new byte[0] : Arrays.copyOf(message.nonceS(), message.nonceS().length);
        if (message.token() == null || "Terminal".equals(message.state()) || "Revoked".equals(message.state()) || "disable".equals(message.directive())) {
            stop(host, named("token", message));
            return;
        }
        byte[] shared = Handshake.shared(ephemeral.getPrivate(), message.ephPubS());
        byte[][] keys = Handshake.split(shared, nonceC, message.nonceS());
        secrets.put(keys[0]);
        Arrays.fill(keys[1], (byte) 0);
        Arrays.fill(shared, (byte) 0);

        IsolatedLoader loader = new IsolatedLoader(parent);
        String sessionId = message.sessionId();
        String evidence = "";
        while (message != null) {
            if ("disable".equals(message.directive()) || "Terminal".equals(message.state()) || "Revoked".equals(message.state())) {
                secrets.wipe();
                stop(host, named("stage", message));
                return;
            }
            if (message.payload() != null && message.className() != null && message.token() != null) {
                byte[] plain = Aead.open(secrets.use(), message.payload(), TokenViews.aad(TokenViews.counter(message.token())));
                try {
                    if (nativeEntryName().equals(message.className())) {
                        handoff(loader, plain, message.token(), sessionId, endpoint, license, product, "windows".equals(os), host);
                        return;
                    }
                    Object defined = cursor.invoke(loader, message.className(), plain);
                    evidence = String.valueOf(defined) + "\n" + VmGuard.report() + macLine();
                } finally {
                    Arrays.fill(plain, (byte) 0);
                }
                if (evidence.length() > 4096) {
                    evidence = evidence.substring(0, 4096);
                }
            }
            if (message.token() == null) {
                secrets.wipe();
                stop(host, "null-token");
                return;
            }
            String token = message.token();
            message = pipe.stage(sessionId, token, evidence, secrets.use());
            evidence = "";
        }
    }

    private void handoff(IsolatedLoader loader, byte[] plain, String token, String sessionId, String endpoint, String license, String product, boolean windows, Object host) throws Exception {
        Class<?> type = NativeBundle.install(loader, plain, windows);
        StageMessage image = pipe.stage(sessionId, token, "native-entry" + macLine(), secrets.use());
        if (image.payload() == null || image.token() == null || !"continue".equals(image.directive())) {
            secrets.wipe();
            stop(host, named("handoff", image));
            return;
        }
        byte[] imageBytes = image.payload();
        int code;
        try (NativeRelay relay = NativeRelay.open(endpoint)) {
            renew(type, System.currentTimeMillis() + 30_000L);
            code = (Integer) type.getMethod("enter", byte[].class, String.class, byte[].class)
                    .invoke(null, image.token().getBytes(StandardCharsets.UTF_8), relay.local(), imageBytes);
        } finally {
            Arrays.fill(imageBytes, (byte) 0);
        }
        if (code != 0) {
            secrets.wipe();
            stop(host, "enter " + code);
            return;
        }
        if (!startEntry(host)) {
            secrets.wipe();
            stop(host, "entry");
            return;
        }
        renew(type, System.currentTimeMillis() + 30_000L);
        StageMessage beat = pipe.heartbeat(sessionId, image.token(), license, product, hwid.get(), secrets.use(), liveAttest(type));
        if (beat == null || beat.token() == null || "disable".equals(beat.directive()) || "Revoked".equals(beat.state()) || "Terminal".equals(beat.state())) {
            secrets.wipe();
            stop(host, beat == null ? "beat closed" : named("beat", beat));
            return;
        }
        String next = beat.token();
        AtomicLong lease = new AtomicLong(System.nanoTime());
        AtomicBoolean stopped = new AtomicBoolean(false);
        Thread pump = new Thread(() -> heartbeats(type, sessionId, next, license, product, host, lease, stopped), "seraphim-heartbeat");
        pump.setDaemon(true);
        pump.start();
        Thread guard = new Thread(() -> watch(host, lease, stopped), "seraphim-lease");
        guard.setDaemon(true);
        guard.start();
    }

    private void watch(Object host, AtomicLong lease, AtomicBoolean stopped) {
        try {
            while (!stopped.get()) {
                Thread.sleep(1000L);
                if (!stopped.get() && System.nanoTime() - lease.get() > 30_000_000_000L) {
                    secrets.wipe();
                    stop(host, "lease");
                    return;
                }
            }
        } catch (Exception ex) {
            secrets.wipe();
            stop(host, "lease-error");
        }
    }

    private void heartbeats(Class<?> type, String sessionId, String token, String license, String product, Object host, AtomicLong lease, AtomicBoolean stopped) {
        String current = token;
        try {
            while (current != null) {
                renew(type, System.currentTimeMillis() + 30_000L);
                lease.set(System.nanoTime());
                Thread.sleep(3000L);
                StageMessage beat = pipe.heartbeat(sessionId, current, license, product, hwid.get(), secrets.use(), liveAttest(type));
                if (beat == null || beat.token() == null || "disable".equals(beat.directive()) || "Revoked".equals(beat.state()) || "Terminal".equals(beat.state())) {
                    secrets.wipe();
                    stop(host, beat == null ? "beat closed" : named("beat", beat));
                    return;
                }
                current = beat.token();
            }
        } catch (Exception ex) {
            secrets.wipe();
            stop(host, "beat-error");
        } finally {
            stopped.set(true);
        }
    }

    private String macLine() {
        try {
            if (serverNonce.length != 32 || secrets.use().length != 32) {
                return "\nmac=mismatch";
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secrets.use(), "HmacSHA256"));
            mac.update(serverNonce);
            mac.update(imageOf(SessionRunner.class.getClassLoader()));
            return "\nmac=" + Base64.getEncoder().encodeToString(mac.doFinal());
        } catch (Exception ex) {
            return "\nmac=mismatch";
        }
    }

    private static byte[] imageOf(ClassLoader loader) {
        try {
            Class<?> type = Class.forName("me.athishh.seraphim.BytesLoader", false, loader);
            Object value = type.getMethod("image", ClassLoader.class).invoke(null, loader);
            if (value instanceof byte[] bytes) {
                return bytes;
            }
        } catch (ReflectiveOperationException ignored) {
        }
        return new byte[0];
    }

    private static boolean startEntry(Object host) {
        ProductLoader product = ProductLoader.latest();
        if (product == null || product.entryName() == null) {
            return true;
        }
        try {
            Class<?> type = product.loadClass(product.entryName());
            Object instance = type.getDeclaredConstructor().newInstance();
            type.getMethod("enable", Object.class).invoke(instance, host);
            return true;
        } catch (ReflectiveOperationException ex) {
            return false;
        }
    }

    static String preloaderDigest(Object host) {
        String hashed = digestFrom(host == null ? null : host.getClass().getClassLoader());
        if (hashed != null) {
            return hashed;
        }
        hashed = digestFrom(Thread.currentThread().getContextClassLoader());
        if (hashed != null) {
            return hashed;
        }
        hashed = digestFrom(SessionRunner.class.getClassLoader());
        return hashed == null ? "" : hashed;
    }

    private static String digestFrom(ClassLoader loader) {
        for (ClassLoader current = loader; current != null; current = current.getParent()) {
            try (InputStream input = current.getResourceAsStream("me/athishh/seraphim/Load.class")) {
                if (input == null) {
                    continue;
                }
                byte[] bytes = input.readAllBytes();
                if (bytes.length == 0) {
                    continue;
                }
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private static String named(String kind, StageMessage message) {
        String state = message.state() == null ? "closed" : message.state();
        String reason = message.reason();
        if (reason == null || reason.isBlank()) {
            return kind + " " + state;
        }
        return kind + " " + state + " " + reason;
    }

    private static void stop(Object host, String reason) {
        System.err.println("seraphim-stop " + reason);
        disable(host);
    }

    private static void renew(Class<?> type, long until) {
        try {
            type.getMethod("renew", long.class).invoke(null, until);
        } catch (ReflectiveOperationException ignored) {
        }
    }

    private static byte[] liveAttest(Class<?> type) {
        byte[] sample = attest(type);
        if (sample.length == 33 && VmGuard.deny()) {
            sample = sample.clone();
            sample[32] = 1;
        }
        return sample;
    }

    private static byte[] attest(Class<?> type) {
        try {
            Object value = type.getMethod("attest").invoke(null);
            if (value instanceof byte[] bytes && bytes.length == 33) {
                return bytes;
            }
        } catch (ReflectiveOperationException ignored) {
        }
        byte[] dirty = new byte[33];
        dirty[32] = 1;
        return dirty;
    }

    private static String nativeEntryName() {
        return "com.seraphim.runtime.post." + new String(new char[] {'N', 'a', 't', 'i', 'v', 'e', 'E', 'n', 't', 'r', 'y'});
    }

    static String team(String endpoint) {
        int at = endpoint.indexOf("/teams/");
        if (at < 0) {
            return "";
        }
        int start = at + "/teams/".length();
        int end = endpoint.indexOf('/', start);
        return end < 0 ? endpoint.substring(start) : endpoint.substring(start, end);
    }

    private static void disable(Object host) {
        try {
            java.lang.reflect.Method method = null;
            for (Class<?> type = host.getClass(); type != null && method == null; type = type.getSuperclass()) {
                for (Class<?> face : type.getInterfaces()) {
                    try {
                        method = face.getMethod("disable");
                        break;
                    } catch (NoSuchMethodException ignored) {
                    }
                }
            }
            if (method == null) {
                method = host.getClass().getDeclaredMethod("disable");
                method.setAccessible(true);
            }
            method.invoke(host);
        } catch (ReflectiveOperationException ignored) {
        }
    }
}
