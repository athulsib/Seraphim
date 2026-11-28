package com.seraphim.runtime.pre.transport;

import com.seraphim.runtime.pre.crypto.aead.Aead;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

public final class HttpChannel {
    private static final StageMessage CLOSED = new StageMessage("Terminal", "disable", null, null, null, null, null, null, null, null);
    private final String endpoint;

    public HttpChannel(String endpoint) {
        this.endpoint = endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
    }

    public static boolean allows(URI uri) {
        if (uri == null || uri.getScheme() == null || uri.getHost() == null || uri.getUserInfo() != null) {
            return false;
        }
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return true;
        }
        return "http".equalsIgnoreCase(uri.getScheme()) && "127.0.0.1".equals(uri.getHost());
    }

    public StageMessage hello(ClientHello hello) {
        try {
            Map<String, Object> jvm = new LinkedHashMap<>();
            jvm.put("vendor", hello.vendor());
            jvm.put("version", hello.version());
            jvm.put("hash", hello.jvmHash());
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("type", "client_hello");
            map.put("ver", 3L);
            map.put("team_id", team(endpoint));
            map.put("product_id", hello.product());
            map.put("license_key", hello.license());
            map.put("eph_pub_c", hello.ephPub());
            map.put("nonce_c", hello.nonce());
            map.put("strong_hwid", hello.hwid());
            map.put("weak_hash", hello.weak());
            map.put("os", hello.os());
            map.put("jvm", jvm);
            if (hello.preloaderSha256() != null && hello.preloaderSha256().matches("[0-9a-fA-F]{64}")) {
                map.put("preloader_sha256", hello.preloaderSha256().toLowerCase(java.util.Locale.ROOT));
            }
            return serverHello(exchange("/seraphim/hello", Cbor.frame(Cbor.encode(map))));
        } catch (RuntimeException ex) {
            return CLOSED;
        }
    }

    public StageMessage stage(String sessionId, String token, String evidence, byte[] key) {
        try {
            if (key == null || key.length != 32) {
                return CLOSED;
            }
            long counter = TokenViews.counter(token);
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("token", token);
            inner.put("stage", TokenViews.stage(token));
            inner.put("evidence", evidence == null ? "" : evidence);
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("type", "stage_request");
            envelope.put("session_id", sessionId);
            envelope.put("counter", counter);
            envelope.put("body", Aead.seal(key, Cbor.encode(inner), TokenViews.aad(counter)));
            return stageReply(exchange("/seraphim/stage", Cbor.frame(Cbor.encode(envelope))), key, counter);
        } catch (RuntimeException ex) {
            return CLOSED;
        }
    }

    public StageMessage heartbeat(String sessionId, String token, String license, String product, String hwid, byte[] key) {
        return heartbeat(sessionId, token, license, product, hwid, key, null);
    }

    public StageMessage heartbeat(String sessionId, String token, String license, String product, String hwid, byte[] key, byte[] attest) {
        try {
            if (key == null || key.length != 32 || token == null || sessionId == null) {
                return CLOSED;
            }
            long counter = TokenViews.counter(token);
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("token", token);
            inner.put("license_key", license == null ? "" : license);
            inner.put("product_id", product == null ? "" : product);
            inner.put("hardware_identifier", hwid == null ? "" : hwid);
            if (attest != null && attest.length == 33) {
                byte[] digest = new byte[32];
                System.arraycopy(attest, 0, digest, 0, 32);
                inner.put("prologue", digest);
                inner.put("sample", attest[32] & 0xff);
            }
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("type", "heartbeat");
            envelope.put("session_id", sessionId);
            envelope.put("counter", counter);
            envelope.put("body", Aead.seal(key, Cbor.encode(inner), TokenViews.aad(counter)));
            return stageReply(exchange("/seraphim/heartbeat", Cbor.frame(Cbor.encode(envelope))), key, counter);
        } catch (RuntimeException ex) {
            return CLOSED;
        }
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

    private byte[] exchange(String path, byte[] frame) {
        HttpURLConnection connection = null;
        try {
            URI uri = URI.create(endpoint + path);
            if (!allows(uri)) {
                return null;
            }
            connection = (HttpURLConnection) uri.toURL().openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(15000);
            if (connection instanceof HttpsURLConnection https) {
                byte[] pin = Pin.tls();
                if (pin == null) {
                    return null;
                }
                https.setSSLSocketFactory(tls(new PinnedTrust(pin)));
                https.setHostnameVerifier((host, session) -> HttpsURLConnection.getDefaultHostnameVerifier().verify(uri.getHost(), session));
            }
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("content-type", "application/cbor");
            try (OutputStream output = connection.getOutputStream()) {
                output.write(frame);
            }
            int status = connection.getResponseCode();
            InputStream input = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            if (input == null) {
                return null;
            }
            byte[] body = input.readNBytes(Cbor.MAX_BYTES + 5);
            if (body.length == 0 || body.length > Cbor.MAX_BYTES + 4) {
                return null;
            }
            return body;
        } catch (Exception ex) {
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    byte[] postOctets(String path, byte[] body) {
        HttpURLConnection connection = null;
        try {
            if (body == null || body.length == 0 || body.length > 8192) {
                return null;
            }
            URI uri = URI.create(endpoint + path);
            if (!allows(uri)) {
                return null;
            }
            connection = (HttpURLConnection) uri.toURL().openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(15000);
            if (connection instanceof HttpsURLConnection https) {
                byte[] pin = Pin.tls();
                if (pin == null) {
                    return null;
                }
                https.setSSLSocketFactory(tls(new PinnedTrust(pin)));
                https.setHostnameVerifier((host, session) -> HttpsURLConnection.getDefaultHostnameVerifier().verify(uri.getHost(), session));
            }
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("content-type", "application/octet-stream");
            try (OutputStream output = connection.getOutputStream()) {
                output.write(body);
            }
            int status = connection.getResponseCode();
            if (status != 200) {
                return null;
            }
            try (InputStream input = connection.getInputStream()) {
                byte[] reply = input.readNBytes(193);
                if (reply.length != 192) {
                    return null;
                }
                return reply;
            }
        } catch (Exception ex) {
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static StageMessage serverHello(byte[] body) {
        if (body == null) {
            return CLOSED;
        }
        Map<String, Object> map = Cbor.decodeMap(Cbor.unframe(body),
                "type", "eph_pub_s", "nonce_s", "sig", "token", "class_name", "payload", "state", "directive", "session_id", "reason");
        if (!"server_hello".equals(map.get("type")) || !closed(map)) {
            return CLOSED;
        }
        return new StageMessage(text(map.get("state")), text(map.get("directive")), tokenText(map.get("token")),
                textOrNull(map.get("class_name")), bytesOrNull(map.get("payload")), textOrNull(map.get("session_id")),
                exact(map.get("eph_pub_s"), 32), exact(map.get("nonce_s"), 32), exact(map.get("sig"), 64),
                map.containsKey("reason") ? textOrNull(map.get("reason")) : null);
    }

    private static StageMessage stageReply(byte[] body, byte[] key, long counter) {
        if (body == null) {
            return CLOSED;
        }
        Map<String, Object> map = Cbor.decodeMap(Cbor.unframe(body),
                "type", "counter", "body", "state", "directive", "next_token", "class_name", "payload");
        if (!"stage_response".equals(map.get("type"))) {
            return CLOSED;
        }
        if (!map.containsKey("body")) {
            if ("Terminal".equals(map.get("state")) && "disable".equals(map.get("directive"))) {
                return CLOSED;
            }
            return CLOSED;
        }
        if (!(map.get("counter") instanceof Long) || ((Long) map.get("counter")) != counter) {
            return CLOSED;
        }
        Map<String, Object> inner = Cbor.decodeMap(Aead.open(key, exact(map.get("body"), Cbor.MAX_BYTES), TokenViews.aad(counter)),
                "next_token", "class_name", "payload", "state", "directive", "reason");
        if (!closed(inner)) {
            return CLOSED;
        }
        return new StageMessage(text(inner.get("state")), text(inner.get("directive")), tokenText(inner.get("next_token")),
                textOrNull(inner.get("class_name")), bytesOrNull(inner.get("payload")), null, null, null, null,
                inner.containsKey("reason") ? textOrNull(inner.get("reason")) : null);
    }

    private static boolean closed(Map<String, Object> map) {
        String state = text(map.get("state"));
        String directive = text(map.get("directive"));
        boolean knownState = "SecurityStreaming".equals(state) || "RuntimePost".equals(state) || "NativeDelivery".equals(state)
                || "MutualVerify".equals(state) || "ArtifactDelivery".equals(state) || "Running".equals(state)
                || "Terminal".equals(state) || "Revoked".equals(state);
        return knownState && ("continue".equals(directive) || "disable".equals(directive));
    }

    private static String text(Object value) {
        if (!(value instanceof String text) || text.length() > 256) {
            throw new IllegalArgumentException("cbor");
        }
        return text;
    }

    private static String textOrNull(Object value) {
        if (value == null) {
            return null;
        }
        return text(value);
    }

    static String tokenText(Object value) {
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text) || text.isEmpty() || text.length() > 4096) {
            throw new IllegalArgumentException("cbor");
        }
        return text;
    }

    private static byte[] bytesOrNull(Object value) {
        if (value == null) {
            return null;
        }
        if (!(value instanceof byte[] bytes) || bytes.length > Cbor.MAX_BYTES) {
            throw new IllegalArgumentException("cbor");
        }
        return bytes;
    }

    private static byte[] exact(Object value, int length) {
        if (!(value instanceof byte[] bytes) || (length != Cbor.MAX_BYTES && bytes.length != length) || bytes.length > length) {
            throw new IllegalArgumentException("cbor");
        }
        return bytes;
    }

    private static SSLSocketFactory tls(TrustManager trust) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(null, new TrustManager[] { trust }, null);
        SSLSocketFactory delegate = context.getSocketFactory();
        return new SSLSocketFactory() {
            @Override
            public String[] getDefaultCipherSuites() {
                return delegate.getDefaultCipherSuites();
            }

            @Override
            public String[] getSupportedCipherSuites() {
                return delegate.getSupportedCipherSuites();
            }

            @Override
            public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
                return limit(delegate.createSocket(socket, host, port, autoClose));
            }

            @Override
            public Socket createSocket(String host, int port) throws IOException {
                return limit(delegate.createSocket(host, port));
            }

            @Override
            public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
                return limit(delegate.createSocket(host, port, local, localPort));
            }

            @Override
            public Socket createSocket(InetAddress host, int port) throws IOException {
                return limit(delegate.createSocket(host, port));
            }

            @Override
            public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
                return limit(delegate.createSocket(host, port, local, localPort));
            }

            private Socket limit(Socket socket) {
                if (socket instanceof SSLSocket ssl) {
                    ssl.setEnabledProtocols(new String[] { "TLSv1.3" });
                }
                return socket;
            }
        };
    }
}
