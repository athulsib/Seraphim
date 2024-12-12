package me.athishh.seraphim;

import lombok.Getter;
import me.athishh.seraphim.server.LoaderServer;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

/**
 * The main class of the Seraphim's backend server.
 */
public class Backend {

    @Getter
    private static final Logger logger = Logger.getLogger("main");

    public static void main(String... args) throws IOException {

        final long start = System.currentTimeMillis();


        final Map<String, String> argsMap = new HashMap<>();
        for (final String arg : args) {
            if (!arg.startsWith("--") || arg.replaceFirst("--", "").isEmpty() || !arg.contains("=")) continue;
            final String[] values = arg.replaceFirst("--", "").split("=");
            if (values.length < 2) continue;
            argsMap.put(values[0].toLowerCase(), values[1]);
        }
        final String serverPortValue = argsMap.get("port");
        if (serverPortValue == null) {
            logger.severe("Please specify a server port!");
            printUsage();
            return;
        }
        if (!isInt(serverPortValue)) {
            logger.severe("Please specify a valid server port!");
            printUsage();
            return;
        }
        final String fileName = argsMap.get("file");
        if (fileName == null) {
            logger.severe("Please specify a file!");
            printUsage();
            return;
        }
        if (!fileName.endsWith(".jar") || !new File(fileName).exists()) {
            logger.severe("Please specify a valid file!");
            printUsage();
            return;
        }
        final String mainClass = argsMap.get("main-class");
        if (mainClass == null) {
            logger.severe("Please specify a main class!");
            printUsage();
            return;
        }
        final String initialChecksum = argsMap.get("checksum");
        if (initialChecksum == null) {
            logger.severe("Please specify a checksum of loader!");
            printUsage();
            return;
        }

        final int port = Integer.parseInt(serverPortValue);
        final LoaderServer loaderServer = new LoaderServer(port, fileName, mainClass, initialChecksum);

        Runtime.getRuntime().addShutdownHook(new Thread(loaderServer::shutdownServer));

        printStartupMessage(start);

        // Start the listener in a new thread
        new Thread(loaderServer::startListener).start();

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
                        loaderServer.shutdownServer();
                        System.exit(0);
                    } else if (line.startsWith("setchecksum")) {
                        String newChecksum = line.substring("setchecksum ".length());
                        loaderServer.setKnownChecksum(newChecksum);
                        getLogger().info("Checksum hotswapped to: " + newChecksum);
                    }
                    else if (line.startsWith("help") || line.startsWith("?") || line.startsWith("commands")) {
                        String reset = "\u001B[0m";
                        String white = "\u001B[37m";
                        String gold = "\u001B[33m";

                        System.out.println(" ");
                        System.out.println(gold + "Server commands: " + reset);
                        System.out.println(" ");
                        System.out.println(white + "help/?/commands" + reset + " - show this help");
                        System.out.println(white + "system " + white + "<" + gold + "command" + white + ">" + reset + " - execute a system command");
                        System.out.println(white + "shutdown" + reset + " - shutdown the server");
                        System.out.println(white + "setchecksum " + white + "<" + gold + "checksum" + white + ">" + reset + " - hotswap the checksum of the loader");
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
                    } else {
                        String[] parts = line.split(" ", 2);
                        if (parts.length < 2) {
                            System.out.println("Invalid command format. Expected: ip:port command");
                            continue;
                        }

                        String ipAndPort = parts[0];
                        String command = parts[1];

                        try {
                            loaderServer.sendCommandToClient(ipAndPort, command);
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

    private static boolean isInt(final String string) {
        try {
            Integer.parseInt(string);
        } catch (NumberFormatException ignore) {
            return false;
        }
        return true;
    }

    private static void printUsage() {
        logger.info("Usage: java -jar Seraphim-backend.jar --port=<port> --file=<jar file> --main-class=<main class> --checksum=<checksum>");
        logger.info("Example: java -jar Seraphim-backend.jar --port=5003 --file=injected-plugin.jar --main-class=me.athishh.seraphim.ExampleInjectedPlugin --checksum=1234567890abcdef");
    }

    private static void printStartupMessage(long start) {
        String reset = "\u001B[0m";
        String white = "\u001B[37m";
        String gold = "\u001B[33m";
        String bold = "\u001B[1m";
        String red = "\u001B[31m";


        String test = gold + """
                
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
        System.out.println(red + """
                DISCLAIMER: THIS VERSION OF SERAPHIM IS CONSIDERED OUTDATED & INSECURE BUT STILL BETTER THAN RUNNING DIRECT JAR. V2 PROVIDES MINIMAL PROTECTION AGAINST PIRACY. 
                ONLY SELL TO TRUSTED BUYERS & DO NOT LEAK THE CLIENTSIDE LOADER. NO NEW FEATURES WILL BE ADDED AS SERAPHIM V3 IS IN DEVELOPMENT & GENERATIONS AHEAD OF ANY OTHER PRIVATE ANTILEAK SYSTEMS.
                UPGRADE TO V3 AS SOON AS ITS AVAILABLE LIKELY IN 2025, FREE ACCESS TO RESONOS DEVELOPERS & PARTNERS.
                """ + reset);
        System.out.println(" ");
        System.out.println(red + " LEAKING/MENTIONING ANY ASPECT OF THE WORKINGS OF SERAPHIM WILL RESULT IN A BLACKLIST FROM ALL FUTURE SERAPHIM VERSIONS." + reset);
        System.out.println(" ");
        System.out.println(gold + "Server commands: " + reset);
        System.out.println(" ");
        System.out.println(white + "help/?/commands" + reset + " - show this help");
        System.out.println(white + "system " + white + "<" + gold + "command" + white + ">" + reset + " - execute a system command");
        System.out.println(white + "shutdown" + reset + " - shutdown the server");
        System.out.println(white + "setchecksum " + white + "<" + gold + "checksum" + white + ">" + reset + " - hotswap the checksum of the loader");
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
