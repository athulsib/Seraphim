package me.athishh.seraphim.server;

import me.athishh.seraphim.data.Checksums;
import me.athishh.seraphim.utils.FileUtils;
import me.athishh.seraphim.Main;
import me.athishh.seraphim.utils.Logger;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class BackendServer {

    private final ServerSocket serverSocket;
    private final List<Map<String, String>> products;
    private final ConcurrentHashMap<String, ObjectOutputStream> clients = new ConcurrentHashMap<>();
    private final Checksums checksums;

    private String loaderChecksum;

    public BackendServer(final int bindingPort, final List<Map<String, String>> products, String initialChecksum) throws IOException {
        this.serverSocket  = new ServerSocket(bindingPort);
        this.products      = products;
        this.checksums = new Checksums("checksums.yml");
        this.loaderChecksum = initialChecksum;
    }

    public void startListener() {
        try {
            setKnownChecksum(loaderChecksum);
        } catch (IOException e) {
            log("&4[ERROR] FAILED TO SET KNOWN CHECKSUM");
            e.printStackTrace(System.err);
        }

        while (!serverSocket.isClosed()) {
            try {
                Socket socket = serverSocket.accept();
                handleClient(socket);
            } catch (SocketException e) {
                if (serverSocket.isClosed()) {
                    // Ignore the exception if the server is shutting down
                    log("&cServer socket closed, stopping listener...");
                } else {
                    log("&c[ERROR] An error occurred with the Socket Connection! " + e.getMessage());
                    e.printStackTrace(System.err);
                }
            } catch (Exception e) {
                log("&c[ERROR] An error occurred while handling the client!");
               // e.printStackTrace(System.err);
            }
        }
    }

    private void handleClient(Socket socket) throws Exception {
        boolean tampered = false;
        log("&e[&fSeraphim&e] &aAccepted a new connection", socket);
        // Create ObjectOutputStream first
        ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());

        // Create ObjectInputStream before writing any data to the stream
        ObjectInputStream in = new ObjectInputStream(socket.getInputStream());

        // Wait for handshake message from the client
        String clientMessage = (String) in.readObject();
        if (!"READY".equals(clientMessage)) {
            log("&7[&6WARN&7] &6Handshake failed. Aborting...", socket);
            socket.close();
            return;
        }

        // Send handshake message back to the client
        out.writeObject("READY");

        // Receive the checksum from the client
        String receivedChecksum = (String) in.readObject();

        // Compare the received checksum with the known value
        if (!receivedChecksum.equals(loaderChecksum)) {
            // If the received checksum does not match the known checksum, check if it matches any of the previous known checksums
            if (checksums.getPreviousChecksums().contains(receivedChecksum)) {
                log("&7[&6WARN&7] &6The file matches a previous version, Outdated loader!", socket);
                //destroyLoader(socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
            } else {
                log("&7[&4SECURITY&7] &4The file has been tampered with!", socket);
                tampered = true;
            }
        }

        String requestedProduct = in.readUTF();
        Map<String, String> product = findProduct(requestedProduct);
        if (product == null) {
            log("&e[UNKNOWN_PRODUCT] Requested product not found: " + requestedProduct, socket);
            socket.close();
            return;
        }

        String fileName = product.get("file");
        String mainClassName = product.get("mainClass");

        String vmVendor = (String) in.readObject();
        String jvmArguments = (String) in.readObject();

        if (unsafeEnvironment(jvmArguments, vmVendor, socket)) {
            destroyLoader(socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
            socket.close();
            return;
        }

        byte[] bytes = FileUtils.toByteArray(new File(fileName));
        log("&7[INFO] Read file bytes", socket);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp256r1");
        kpg.initialize(ecSpec);
        KeyPair keyPair = kpg.generateKeyPair();
        log("&7[INFO] Generated key pair", socket);

        PublicKey publicKey = keyPair.getPublic();

        KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
        keyAgreement.init(keyPair.getPrivate());

        out.writeObject(publicKey);
        log("&7[INFO] Sent public key", socket);

        PublicKey loaderPublicKey = (PublicKey) in.readObject();
        log("&7[INFO] Received client's public key", socket);

        keyAgreement.doPhase(loaderPublicKey, true);

        byte[] sharedSecretKey = keyAgreement.generateSecret();
        log("&7[INFO] Generated shared secret key", socket);

        SecretKeySpec aesKey = new SecretKeySpec(sharedSecretKey, 0, 16, "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, aesKey);

        byte[] encryptedBytes = cipher.doFinal(bytes);
        log("&7[INFO] Encrypted file bytes", socket);

        out.writeUTF(mainClassName);
        out.writeInt(encryptedBytes.length);
        out.write(encryptedBytes);
        out.flush();
        log("&7[INFO] Sent main class name and encrypted file bytes", socket);

        // add client ip and port and output stream to the map
        String clientKey = socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
        clients.put(clientKey, out);

        if (tampered) {
            destroyLoader(clientKey);
        }
    }

    private Map<String, String> findProduct(String requestedProduct) {
        for (Map<String, String> product : products) {
            if (product.get("file").equals(requestedProduct)) {
                return product;
            }
        }
        return null;
    }

    private boolean unsafeEnvironment(String jvmArguments, String vmVendor, Socket socket) {
        if (jvmArguments.contains("-javaagent")) {
            log("&7[&4SECURITY&7] &4Detected a Java agent, aborting...", socket);
            return true;
        }
        if (vmVendor.contains("Oracle") || vmVendor.contains("Sun")) {
            log("&7[&4SECURITY&7] &4Detected a virtual machine, aborting...", socket);
            return true;
        }
        if (jvmArguments.contains("-agentlib:jdwp")) {
            log("&7[&4SECURITY&7] &4Detected a debugger, aborting...", socket);
            return true;
        }
        return false;
    }

    public void setKnownChecksum(String newChecksum) throws IOException {
        if (loaderChecksum != null) {
            checksums.addToPreviousChecksums(loaderChecksum);
        }
        this.loaderChecksum = newChecksum;
    }

    public void sendCommandToClient(String ipAndPort, String command) throws IOException {
        ObjectOutputStream clientOutputStream = clients.get(ipAndPort);
        if (clientOutputStream != null) {
            clientOutputStream.writeObject(command);
            clientOutputStream.flush();
        } else {
            Logger.log("&cNo client connected with IP and port: " + ipAndPort);
        }
    }

    public void destroyLoader(String client) throws IOException {
        sendCommandToClient(client, "selfdestruct");
    }

    public void removeClient(String ip, int port) {
        String clientKey = ip + ":" + port;
        clients.remove(clientKey);
    }

    public void sendCommandToAllClients(String command) throws IOException {
        for (ObjectOutputStream clientOutputStream : clients.values()) {
            clientOutputStream.writeObject(command);
            clientOutputStream.flush();
        }
    }

    public void shutdownServer() {
        try {
            setKnownChecksum(loaderChecksum);
            Logger.log("&aShutting down Seraphim server...");
            checksums.save();
            serverSocket.close();
        } catch (final Exception exception) {
            Logger.log("&cAn error occurred when trying to shut down Seraphim server");
            exception.printStackTrace(System.err);
        }
    }

    private void log(String message, Socket socket) {
        Logger.log(message + " -> " + socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
    }

    private void log(String message) {
        Logger.log("&e[&fSeraphim&e] &f " + message);
    }
}