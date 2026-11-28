package com.seraphim.runtime.pre.transport;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NativeRelayTest {
    @Test
    void aLoopbackTeamUrlIsPassedThrough() throws Exception {
        String endpoint = "http://127.0.0.1:9/api/v1/client/teams/team";
        try (NativeRelay relay = NativeRelay.open(endpoint)) {
            assertEquals(endpoint, relay.local());
        }
    }

    @Test
    void aPublicTeamUrlIsRewrittenToLoopback() throws Exception {
        try (NativeRelay relay = NativeRelay.open("https://example.com/api/v1/client/teams/team")) {
            assertTrue(relay.local().startsWith("http://127.0.0.1:"));
            assertTrue(relay.local().endsWith("/api/v1/client/teams/team"));
            assertFalse(relay.local().contains("example.com"));
        }
    }

    @Test
    void forwardsOnlyTheNativePost() throws Exception {
        AtomicReference<byte[]> got = new AtomicReference<>();
        HttpServer upstream = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        upstream.createContext("/api/v1/client/teams/team/seraphim/native", exchange -> {
            got.set(exchange.getRequestBody().readAllBytes());
            byte[] body = new byte[192];
            body[0] = 'N';
            body[1] = 'R';
            body[2] = 'E';
            body[3] = 'S';
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        upstream.start();
        try {
            String endpoint = "http://127.0.0.1:" + upstream.getAddress().getPort() + "/api/v1/client/teams/team";
            try (NativeRelay relay = NativeRelay.bind(endpoint)) {
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
                byte[] hello = "native-hello".getBytes(StandardCharsets.US_ASCII);
                HttpResponse<byte[]> forwarded = client.send(
                        HttpRequest.newBuilder(URI.create(relay.local() + "/seraphim/native"))
                                .timeout(Duration.ofSeconds(3))
                                .POST(HttpRequest.BodyPublishers.ofByteArray(hello))
                                .build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                assertEquals(200, forwarded.statusCode());
                assertEquals(192, forwarded.body().length);
                assertEquals("NRES", new String(forwarded.body(), 0, 4, StandardCharsets.US_ASCII));
                assertArrayEquals(hello, got.get());
                HttpResponse<byte[]> other = client.send(
                        HttpRequest.newBuilder(URI.create(relay.local() + "/seraphim/hello"))
                                .timeout(Duration.ofSeconds(3))
                                .POST(HttpRequest.BodyPublishers.ofByteArray(hello))
                                .build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                assertEquals(192, other.body().length);
                assertEquals(0, other.body()[0]);
            }
        } finally {
            upstream.stop(0);
        }
        assertThrows(java.io.IOException.class, () -> NativeRelay.open("http://example.com/api"));
    }
}
