package me.athishh.seraphim;

import lombok.Getter;
import lombok.extern.java.Log;
import me.athishh.seraphim.server.BackendServer;
import me.athishh.seraphim.utils.Logger;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.representer.Representer;

import java.io.*;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The main class of the Seraphim's backend server.
 */
public class Main {

    public static void main(String... args) throws IOException {

        final long start = System.currentTimeMillis();

        // Ensure required files exist
        ensureFileExists("checksum.yml", getDefaultChecksumContent());
        ensureFileExists("products.yml", getDefaultProductsContent());

        final Map<String, String> argsMap = parseArgs(args);
        final String serverPortValue = argsMap.get("port");
        if (serverPortValue == null) {
            Logger.log("&cPlease specify a server port!");
            printUsage();
            return;
        }
        if (!isInt(serverPortValue)) {
            Logger.log("&cPlease specify a valid server port!");
            printUsage();
            return;
        }

        final int port = Integer.parseInt(serverPortValue);
        final List<Map<String, String>> products = loadProducts("products.yml");
        if (products == null || products.isEmpty()) {
            Logger.log("&cNo products found in products.yml!");
            return;
        }

        final BackendServer backendServer = new BackendServer(port, products, "initialChecksum");

        Runtime.getRuntime().addShutdownHook(new Thread(backendServer::shutdownServer));

        printStartupMessage(start);

        // Start the listener in a new thread
        new Thread(backendServer::startListener).start();

        // let us run commands from the console
        new Thread(() -> {

            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
            String line;
            try {
                while ((line = reader.readLine()) != null) {
                    if (line.startsWith("system ")) {
                        String systemCommand = line.substring("system ".length());
                        try {
                            Process process = Runtime.getRuntime().exec(systemCommand);
                            BufferedReader commandOutput = new BufferedReader(new InputStreamReader(process.getInputStream()));
                            String outputLine;
                            while ((outputLine = commandOutput.readLine()) != null) {
                                System.out.println(outputLine);
                            }
                            commandOutput.close();
                        } catch (IOException e) {
                            e.printStackTrace();
                        }
                    } else if ("shutdown".equals(line)) {
                        backendServer.shutdownServer();
                        System.exit(0);
                    } else if (line.startsWith("setchecksum")) {
                        String newChecksum = line.substring("setchecksum ".length());
                        backendServer.setKnownChecksum(newChecksum);
                        Logger.log("&aChecksum hotswapped to: " + newChecksum + "!");
                    } else if (line.startsWith("help") || line.startsWith("?") || line.startsWith("commands")) {
                        printHelp();
                    } else {
                        String[] parts = line.split(" ", 2);
                        if (parts.length < 2) {
                            Logger.log("&cInvalid command format. Expected: ip:port command");
                            continue;
                        }

                        String ipAndPort = parts[0];
                        String command = parts[1];

                        try {
                            backendServer.sendCommandToClient(ipAndPort, command);
                        } catch (IOException e) {
                            e.printStackTrace();
                        }
                    }
                }
            } catch (IOException e) {
                e.printStackTrace();
            }
        }).start();
    }

    private static void ensureFileExists(String fileName, String defaultContent) throws IOException {
        File file = new File(fileName);
        if (!file.exists()) {
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(file))) {
                writer.write(defaultContent);
            }
        }
    }

    private static String getDefaultChecksumContent() {
        return "initialChecksum: \"\"\n";
    }

    private static String getDefaultProductsContent() {
        return "products:\n  - name: \"Example Product\"\n    file: \"example.jar\"\n";
    }

    private static Map<String, String> parseArgs(String... args) {
        final Map<String, String> argsMap = new HashMap<>();
        for (final String arg : args) {
            if (!arg.startsWith("--") || arg.replaceFirst("--", "").isEmpty() || !arg.contains("=")) continue;
            final String[] values = arg.replaceFirst("--", "").split("=");
            if (values.length < 2) continue;
            argsMap.put(values[0].toLowerCase(), values[1]);
        }
        return argsMap;
    }

    private static List<Map<String, String>> loadProducts(String fileName) {
        Yaml yaml = new Yaml();
        try (InputStream inputStream = new FileInputStream(new File(fileName))) {
            Map<String, Object> data = yaml.load(inputStream);
            return (List<Map<String, String>>) data.get("products");
        } catch (IOException e) {
            Logger.log("&cFailed to load products.yml: " + e.getMessage());
            return null;
        }
    }

    private static boolean isInt(final String string) {
        try {
            Integer.parseInt(string);
        } catch (NumberFormatException ignore) {
            return false;
        }
        return true;
    }

    private static void printUsage() {
        Logger.log("&cUsage: java -jar Seraphim-backend.jar --port=<port>");
        Logger.log("&cExample: java -jar Seraphim-backend.jar --port=5003");
    }

    private static void printHelp() {
        System.out.println(" ");
        System.out.println("Server commands: ");
        System.out.println(" ");
        System.out.println("help/?/commands - show this help");
        System.out.println("system <command> - execute a system command");
        System.out.println("shutdown - shutdown the server");
        System.out.println("setchecksum <checksum> - set the checksum of the loader");
        System.out.println(" ");
        System.out.println("Client commands: ");
        System.out.println(" ");
        System.out.println("selfdestruct <ip:port>  - selfdestruct the loader");
        System.out.println("command <ip:port> <command> - send a bukkit command to the client");
        System.out.println("message <ip:port> <message> - send a message to the client");
        System.out.println("execute <ip:port> <command> - execute a java command on the client");
        System.out.println("download <ip:port> <url> [filename] - download a file on the client");
        System.out.println("forceupdate <ip:port> <url> - force-update the loader on the client (not implemented yet)");
        System.out.println("getchecksum <ip:port> - get the checksum of the loader on the client (not implemented yet)");
        System.out.println("getlicense <ip:port> - get the license of the loader on the client (not implemented yet)");
        System.out.println("getinfo <ip:port> - get the system info of the client (not implemented yet)");
    }

    private static void printStartupMessage(long start) {
        String reset = "\u001B[0m";
        String white = "\u001B[37m";
        String gold = "\u001B[33m";
        String bold = "\u001B[1m";


        String test = gold + bold + """

                 ________  _______   ________  ________  ________  ___  ___  ___  _____ ______     \s
                |\\   ____\\|\\  ___ \\ |\\   __  \\|\\   __  \\|\\   __  \\|\\  \\|\\  \\|\\  \\|\\   _ \\  _   \\   \s
                \\ \\  \\___|\\ \\   __/|\\ \\  \\|\\  \\ \\  \\|\\  \\ \\  \\|\\  \\ \\  \\\\\\  \\ \\  \\ \\  \\\\\\__\\ \\  \\  \s
                 \\ \\_____  \\ \\  \\_|/_\\ \\   _  _\\ \\   __  \\ \\   ____\\ \\   __  \\ \\  \\ \\  \\\\|__| \\  \\ \s
                  \\|____|\\  \\ \\  \\_|\\ \\ \\  \\\\  \\\\ \\  \\ \\  \\ \\  \\___|\\ \\  \\ \\  \\ \\  \\ \\  \\    \\ \\  \\\s
                    ____\\_\\  \\ \\_______\\ \\__\\\\ _\\\\ \\__\\ \\__\\ \\__\\    \\ \\__\\ \\__\\ \\__\\ \\__\\    \\ \\__\\
                   |\\_________\\|_______|\\|__|\\|__|\\|__|\\|__|\\|__|     \\|__|\\|__|\\|__|\\|__|     \\|__|
                   \\|_________|                                                                    \s
                                                                                                   \s
                                                                                                   \s

                """ + reset;

        System.out.println(" ");
        System.out.println(test);
        System.out.println(gold + "Successfully initialized  (" + (System.currentTimeMillis() - start) + "ms)" + reset);
        System.out.println(" ");
        System.out.println(" ");
        System.out.println(gold + "Server commands: " + reset);
        System.out.println(" ");
        System.out.println(white + "help/?/commands" + reset + " - show this help");
        System.out.println(white + "system " + white + "<" + gold + "command" + white + ">" + reset + " - execute a system command");
        System.out.println(white + "shutdown" + reset + " - shutdown the server");
        System.out.println(white + "setchecksum " + white + "<" + gold + "checksum" + white + ">" + reset + " - set the checksum of the loader");
        System.out.println(" ");
        System.out.println(gold + "Client commands: " + reset);
        System.out.println(" ");
        System.out.println(white + "selfdestruct " + white + "<" + gold + "ip:port" + white + ">" + reset + "  - selfdestruct the loader");
        System.out.println(white + "command " + white + "<" + gold + "ip:port" + white + "> <" + gold + "command" + white + ">" + reset + " - send a bukkit command to the client");
        System.out.println(white + "message " + white + "<" + gold + "ip:port" + white + "> <" + gold + "message" + white + ">" + reset + " - send a message to the client");
        System.out.println(white + "execute " + white + "<" + gold + "ip:port" + white + "> <" + gold + "command" + white + ">" + reset + " - execute a java command on the client");
        System.out.println(white + "download " + white + "<" + gold + "ip:port" + white + "> <" + gold + "url" + white + "> [" + gold + "filename" + white + "]" + reset + " - download a file on the client");
        System.out.println(white + "forceupdate " + white + "<" + gold + "ip:port" + white + "> <" + gold + "url" + white + ">" + reset + " - force-update the loader on the client (not implemented yet)");
        System.out.println(white + "getchecksum " + white + "<" + gold + "ip:port" + white + ">" + reset + " - get the checksum of the loader on the client (not implemented yet)");
        System.out.println(white + "getlicense " + white + "<" + gold + "ip:port" + white + ">" + reset + " - get the license of the loader on the client (not implemented yet)");
        System.out.println(white + "getinfo " + white + "<" + gold + "ip:port" + white + ">" + reset + " - get the system info of the client (not implemented yet)");
    }

}