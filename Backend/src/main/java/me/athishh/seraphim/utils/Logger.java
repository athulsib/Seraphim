package me.athishh.seraphim.utils;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

public class Logger {

    private static BufferedWriter writer;

    // ANSI escape codes for colors
    private static final String RESET = "\u001B[0m";
    private static final Map<Character, String> colorMap = new HashMap<>();

    static {
        try {
            // Ensure the logs directory exists
            Files.createDirectories(Paths.get("logs"));

            // Create a new log file with a timestamp
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
            String logFileName = "logs/log_" + timestamp + ".txt";
            writer = new BufferedWriter(new FileWriter(logFileName, true));
        } catch (IOException e) {
            e.printStackTrace();
        }

        // Initialize color map with Minecraft color codes
        colorMap.put('0', "\u001B[30m"); // Black
        colorMap.put('1', "\u001B[34m"); // Dark Blue
        colorMap.put('2', "\u001B[32m"); // Dark Green
        colorMap.put('3', "\u001B[36m"); // Dark Aqua
        colorMap.put('4', "\u001B[31m"); // Dark Red
        colorMap.put('5', "\u001B[35m"); // Dark Purple
        colorMap.put('6', "\u001B[33m"); // Gold
        colorMap.put('7', "\u001B[37m"); // Gray
        colorMap.put('8', "\u001B[90m"); // Dark Gray
        colorMap.put('9', "\u001B[94m"); // Blue
        colorMap.put('a', "\u001B[92m"); // Green
        colorMap.put('b', "\u001B[96m"); // Aqua
        colorMap.put('c', "\u001B[91m"); // Red
        colorMap.put('d', "\u001B[95m"); // Light Purple
        colorMap.put('e', "\u001B[93m"); // Yellow
        colorMap.put('f', "\u001B[97m"); // White
        colorMap.put('r', RESET);        // Reset
    }

    public static void log(String message) {
        log(message, "INFO");
    }

    public static void log(String message, String level) {
        try {
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            String coloredMessage = convertColorCodes(timestamp + " - " + message);
            writer.write(coloredMessage);
            writer.newLine();
            writer.flush();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    private static String convertColorCodes(String message) {
        StringBuilder result = new StringBuilder();
        boolean colorCode = false;

        for (char c : message.toCharArray()) {
            if (colorCode) {
                String ansiCode = colorMap.getOrDefault(c, "");
                result.append(ansiCode);
                colorCode = false;
            } else if (c == '&') {
                colorCode = true;
            } else {
                result.append(c);
            }
        }

        result.append(RESET); // Reset at the end of the message
        return result.toString();
    }

    public static void close() {
        try {
            if (writer != null) {
                writer.close();
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}