package me.athishh.seraphim.server;

import me.athishh.seraphim.data.Config;
import me.athishh.seraphim.utils.FileUtils;
import me.athishh.seraphim.Backend;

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
import java.util.concurrent.ConcurrentHashMap;

public final class LoaderServer {

    private final ServerSocket serverSocket;
    private final String fileName, mainClassName;
    private final ConcurrentHashMap<String, ObjectOutputStream> clients = new ConcurrentHashMap<>();
    private final Config config;

    private String loaderChecksum;

    public LoaderServer(final int bindingPort, final String fileName, final String mainClass, String initialChecksum) throws IOException {
        this.serverSocket  = new ServerSocket(bindingPort);
        this.fileName      = fileName;
        this.mainClassName = mainClass;
        this.config = new Config("config.yml");
        this.loaderChecksum = initialChecksum;
    }

    public void startListener() {
        try {
            setKnownChecksum(loaderChecksum);
        } catch (IOException e) {
            Backend.getLogger().severe("[Server] An error occurred: " + e.getMessage());
            e.printStackTrace(System.err);
        }
        while (!serverSocket.isClosed()) {
            try {
                Socket socket = serverSocket.accept();
                handleClient(socket);
            } catch (SocketException e) {
                if (serverSocket.isClosed()) {
                    // Ignore the exception if the server is shutting down
                    Backend.getLogger().info("Server socket closed, stopping listener...");
                } else {
                    Backend.getLogger().severe("[Server] An error occurred: " + e.getMessage());
                    e.printStackTrace(System.err);
                }
            } catch (Exception e) {
                Backend.getLogger().severe("[Server] An error occurred: " + e.getMessage());
                e.printStackTrace(System.err);
            }
        }
    }


    private void handleClient(Socket socket) throws Exception {
        boolean tampered = false;
        boolean oldversion;
        log("Accepted a new connection", socket);
        // Create ObjectOutputStream first
        ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());

        // Create ObjectInputStream before writing any data to the stream
        ObjectInputStream in = new ObjectInputStream(socket.getInputStream());

        // Wait for handshake message from the client
        String clientMessage = (String) in.readObject();
        if (!"READY".equals(clientMessage)) {
            throw new IOException("Handshake failed");
        }

        // Send handshake message back to the client
        out.writeObject("READY");

        // Receive the checksum from the client
        String receivedChecksum = (String) in.readObject();

        // Compare the received checksum with the known value
        if (!receivedChecksum.equals(loaderChecksum)) {
            // If the received checksum does not match the known checksum, check if it matches any of the previous known checksums
            if (config.getPreviousChecksums().contains(receivedChecksum)) {
                log("The file matches a previous version!", socket);

                /*
                * Why destroy the loader when its just out of date?
                *
                * 1) Force the user to update to the latest version
                * 2) Prevents usage of a version that has vulnerabilities, flaws or exploits
                * 3) If someone attempts to overload the server by running many instances of an outdated version,
                *    the destroy method both encrypts the file & then shuts down the java environment.
                * */
                //destroyLoader(socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
            } else {
                log("The Clientside Loader has been tampered with, Aborting connection.", socket);
                tampered = true;
                // TODO: send dummy jar instead of normal
                // TODO: Unleash all of Hell's fury upon the client
                socket.close();
                return;
            }
        }

        String vmVendor = (String) in.readObject();
        String jvmArguments = (String) in.readObject();

        if (unsafeEnvironment(jvmArguments, vmVendor, socket)) {
            destroyLoader(socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
            socket.close();
            return;
        }

        byte[] bytes = FileUtils.toByteArray(new File(fileName));
        log("Preparing to handle client...", socket);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp256r1");
        kpg.initialize(ecSpec);
        KeyPair keyPair = kpg.generateKeyPair();
       // log("Generated key pair", socket);
        log("Auth [1/5]", socket);

        PublicKey publicKey = keyPair.getPublic();

        KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
        keyAgreement.init(keyPair.getPrivate());

        out.writeObject(publicKey);
        //log("Sent public key", socket);
        log("Auth [2/5]", socket);

        PublicKey loaderPublicKey = (PublicKey) in.readObject();
        //log("Received client's public key", socket);
        log("Auth [3/5]", socket);

        keyAgreement.doPhase(loaderPublicKey, true);

        byte[] sharedSecretKey = keyAgreement.generateSecret();
        //log("Generated shared secret key", socket);
        log("Auth [4/5]", socket);

        SecretKeySpec aesKey = new SecretKeySpec(sharedSecretKey, 0, 16, "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, aesKey);

        byte[] encryptedBytes = cipher.doFinal(bytes);
        //log("Encrypted file bytes", socket);
        log("Auth [5/5]", socket);

        out.writeUTF(mainClassName);
        out.writeInt(encryptedBytes.length);
        out.write(encryptedBytes);
        out.flush();
        log("Product sent to Client. Success.", socket);

        // add client ip and port and output stream to the map
        String clientKey = socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
        clients.put(clientKey, out);


        if (tampered) {
            destroyLoader(clientKey);
        }
    }

    private boolean unsafeEnvironment(String jvmArguments, String vmVendor, Socket socket) {
        if (jvmArguments.contains("-javaagent")) {
            log("Detected a Java agent, aborting...", socket);
            return true;
        }
        if (vmVendor.contains("Oracle") || vmVendor.contains("Sun")) {
            log("Detected a virtual machine, aborting...", socket);
            return true;
        }
        if (jvmArguments.contains("-agentlib:jdwp")) {
            log("Detected a debugger, aborting...", socket);
            return true;
        }
        return false;
    }

    public void setKnownChecksum(String newChecksum) throws IOException {
        // Before updating the known checksum, add the current known checksum to the config
        if (loaderChecksum != null) {
            config.addToPreviousChecksums(loaderChecksum);
        }
        this.loaderChecksum = newChecksum;
    }

    public void sendCommandToClient(String ipAndPort, String command) throws IOException {
        ObjectOutputStream clientOutputStream = clients.get(ipAndPort);
        if (clientOutputStream != null) {
            clientOutputStream.writeObject(command);
            clientOutputStream.flush();  // Flush the output stream
        } else {
            log("No client connected with IP and port: " + ipAndPort);
        }
    }

    // sends selfdestruct command to the client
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
            clientOutputStream.flush();  // Flush the output stream
        }
    }

    public void shutdownServer() {
        try {
            setKnownChecksum(loaderChecksum);
            Backend.getLogger().info("Shutting down server...");
            config.save();
            serverSocket.close();
        } catch (final Exception exception) {
            Backend.getLogger().severe("An error occurred when trying to shut down Seraphim server");
            exception.printStackTrace(System.err);
        }
    }

    private void log(String message, Socket socket) {
        Backend.getLogger().info("[Server] " + message + " -> " + socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
    }
    private void log(String message) {
        Backend.getLogger().info("[Server] " + message);
    }
}