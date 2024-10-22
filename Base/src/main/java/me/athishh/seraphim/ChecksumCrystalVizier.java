package me.athishh.seraphim;

import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * @Author: Athishh
 * Package: me.athishh.seraphim
 * Created on: 2/16/2024
 */
public class ChecksumCrystalVizier {

    public static void main(String[] args) throws Exception {
        // just for me to calculate and put in server after compiling
        String filePath = "C:\\Users\\Athishh\\Documents\\Github\\Seraphim\\Loader-CrystalVizier\\target\\Loader-CrystalVizier-1.0-SNAPSHOT.jar-out.jar";
        System.out.println("Checksum (SHA-256): " + calculateChecksum(filePath));
    }

    public static String calculateChecksum(String filePath) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream fis = new FileInputStream(filePath)) {
            byte[] buffer = new byte[1024];
            int nread;
            while ((nread = fis.read(buffer)) != -1) {
                md.update(buffer, 0, nread);
            }
        }
        byte[] mdBytes = md.digest();

        // Convert the bytes to hexadecimal
        StringBuilder sb = new StringBuilder();
        for (byte b : mdBytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}