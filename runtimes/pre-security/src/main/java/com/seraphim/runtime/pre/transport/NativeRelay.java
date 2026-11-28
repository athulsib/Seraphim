package com.seraphim.runtime.pre.transport;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;

public final class NativeRelay implements AutoCloseable {
    private final String local;
    private final ServerSocket socket;

    private NativeRelay(String local, ServerSocket socket) {
        this.local = local;
        this.socket = socket;
    }

    public static NativeRelay open(String endpoint) throws IOException {
        String trimmed = trim(endpoint);
        if (!HttpChannel.allows(URI.create(trimmed))) {
            throw new IOException("endpoint");
        }
        if (direct(trimmed)) {
            return new NativeRelay(trimmed, null);
        }
        return bind(trimmed);
    }

    public String local() {
        return local;
    }

    @Override
    public void close() {
        if (socket == null) {
            return;
        }
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    static boolean direct(String endpoint) {
        URI uri = URI.create(endpoint);
        if (!"http".equalsIgnoreCase(uri.getScheme()) || !"127.0.0.1".equals(uri.getHost())) {
            return false;
        }
        int port = uri.getPort();
        String path = uri.getRawPath();
        return port > 0 && port <= 65535 && path != null && path.startsWith("/") && uri.getUserInfo() == null && uri.getRawQuery() == null;
    }

    static NativeRelay bind(String endpoint) throws IOException {
        String trimmed = trim(endpoint);
        URI uri = URI.create(trimmed);
        if (!HttpChannel.allows(uri) || uri.getRawQuery() != null) {
            throw new IOException("endpoint");
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        if (path.contains("..")) {
            throw new IOException("endpoint");
        }
        ServerSocket server = new ServerSocket();
        server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 8);
        String local = "http://127.0.0.1:" + server.getLocalPort() + path;
        HttpChannel upstream = new HttpChannel(trimmed);
        Thread thread = new Thread(() -> serve(server, upstream, path), "seraphim-native-relay");
        thread.setDaemon(true);
        thread.start();
        return new NativeRelay(local, server);
    }

    private static void serve(ServerSocket server, HttpChannel upstream, String path) {
        while (!server.isClosed()) {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5000);
                byte[] reply = forward(socket, upstream, path);
                OutputStream out = socket.getOutputStream();
                out.write("HTTP/1.1 200 OK\r\nContent-Length: 192\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                out.write(reply);
                out.flush();
            } catch (IOException ex) {
                if (server.isClosed()) {
                    return;
                }
            }
        }
    }

    private static byte[] forward(Socket socket, HttpChannel upstream, String path) {
        byte[] zeros = new byte[192];
        try {
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream header = new ByteArrayOutputStream();
            int a = 0;
            int b = 0;
            int c = 0;
            while (header.size() < 4096) {
                int next = in.read();
                if (next < 0) {
                    return zeros;
                }
                header.write(next);
                if (a == '\r' && b == '\n' && c == '\r' && next == '\n') {
                    break;
                }
                a = b;
                b = c;
                c = next;
            }
            String text = header.toString(StandardCharsets.US_ASCII);
            int lineEnd = text.indexOf("\r\n");
            if (lineEnd < 0) {
                return zeros;
            }
            String request = text.substring(0, lineEnd);
            String expected = "POST " + path + "/seraphim/native ";
            if (!request.startsWith(expected) || (!request.endsWith("HTTP/1.1") && !request.endsWith("HTTP/1.0"))) {
                return zeros;
            }
            int length = contentLength(text);
            if (length < 1 || length > 8192) {
                return zeros;
            }
            byte[] body = in.readNBytes(length);
            if (body.length != length) {
                return zeros;
            }
            byte[] reply = upstream.postOctets("/seraphim/native", body);
            if (reply == null || reply.length != 192) {
                return zeros;
            }
            return reply;
        } catch (IOException ex) {
            return zeros;
        }
    }

    private static int contentLength(String header) {
        String lower = header.toLowerCase();
        int at = lower.indexOf("\r\ncontent-length:");
        if (at < 0) {
            return -1;
        }
        int start = at + "\r\ncontent-length:".length();
        int end = lower.indexOf("\r\n", start);
        if (end < 0) {
            return -1;
        }
        try {
            return Integer.parseInt(header.substring(start, end).trim());
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    private static String trim(String endpoint) {
        if (endpoint == null) {
            return "";
        }
        return endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
    }
}
