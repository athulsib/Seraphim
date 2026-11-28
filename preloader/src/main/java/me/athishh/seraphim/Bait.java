package me.athishh.seraphim;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

public final class Bait {
    private static final byte[] ED_PREFIX = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private Bait() {
    }

    public static byte[] request(String checksum, String license) {
        String body = "READY\n" + checksum + "\n" + license + "\n";
        return body.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] payload(byte[] framed) {
        return payload(framed, identity());
    }

    public static byte[] payload(byte[] framed, byte[] publicKey) {
        if (framed == null || publicKey == null || publicKey.length != 32 || framed.length < 4 + 64) {
            return null;
        }
        int length = ((framed[0] & 0xff) << 24)
                | ((framed[1] & 0xff) << 16)
                | ((framed[2] & 0xff) << 8)
                | (framed[3] & 0xff);
        if (length < 0 || length > 8_000_000 || framed.length != 4 + length + 64) {
            return null;
        }
        byte[] body = new byte[length];
        byte[] signature = new byte[64];
        System.arraycopy(framed, 4, body, 0, length);
        System.arraycopy(framed, 4 + length, signature, 0, 64);
        if (!verify(publicKey, body, signature)) {
            return null;
        }
        return body;
    }

    public static byte[] exchange(String endpoint, String product, byte[] body) {
        HttpURLConnection connection = null;
        try {
            URI uri = URI.create(endpoint + "/seraphim/bait?productId=" + product);
            if (uri.getUserInfo() != null || uri.getHost() == null) {
                return null;
            }
            boolean loopback = "127.0.0.1".equals(uri.getHost());
            if (!loopback && !"https".equalsIgnoreCase(uri.getScheme())) {
                return null;
            }
            connection = (HttpURLConnection) uri.toURL().openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(20_000);
            if (!loopback) {
                HttpsURLConnection https = (HttpsURLConnection) connection;
                https.setSSLSocketFactory(pinned(tlsPin()));
            }
            try (OutputStream output = connection.getOutputStream()) {
                output.write(body);
            }
            if (connection.getResponseCode() != 200) {
                return null;
            }
            return connection.getInputStream().readAllBytes();
        } catch (Exception ignored) {
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    static byte[] identity() {
        byte[] pin = resource("/seraphim-identity.pin");
        if (pin != null && pin.length == 32) {
            return pin;
        }
        byte[] placeholder = new byte[32];
        Arrays.fill(placeholder, 0, 16, (byte) 7);
        Arrays.fill(placeholder, 16, 32, (byte) 9);
        return placeholder;
    }

    private static byte[] tlsPin() {
        byte[] pin = resource("/seraphim-tls.pin");
        if (pin != null && pin.length == 32) {
            return pin;
        }
        byte[] placeholder = new byte[32];
        Arrays.fill(placeholder, 0, 16, (byte) 3);
        Arrays.fill(placeholder, 16, 32, (byte) 5);
        return placeholder;
    }

    private static byte[] resource(String name) {
        try (InputStream in = Bait.class.getResourceAsStream(name)) {
            if (in == null) {
                return null;
            }
            byte[] pin = in.readNBytes(33);
            return pin.length == 32 ? pin : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean verify(byte[] publicKey, byte[] body, byte[] signature) {
        try {
            byte[] encoded = new byte[ED_PREFIX.length + publicKey.length];
            System.arraycopy(ED_PREFIX, 0, encoded, 0, ED_PREFIX.length);
            System.arraycopy(publicKey, 0, encoded, ED_PREFIX.length, publicKey.length);
            java.security.PublicKey key = java.security.KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(encoded));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(body);
            return verifier.verify(signature);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static javax.net.ssl.SSLSocketFactory pinned(byte[] pin) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] { new PinTrust(pin) }, null);
        return context.getSocketFactory();
    }

    private static final class PinTrust implements X509TrustManager {
        private final byte[] pin;

        private PinTrust(byte[] pin) {
            this.pin = pin;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0 || !Arrays.equals(pin, spki(chain[0]))) {
                throw new CertificateException("pin");
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }

        private static byte[] spki(X509Certificate certificate) {
            try {
                return MessageDigest.getInstance("SHA-256").digest(certificate.getPublicKey().getEncoded());
            } catch (Exception ex) {
                return new byte[0];
            }
        }
    }
}
