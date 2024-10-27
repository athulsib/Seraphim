package me.athishh.seraphim.command;

import me.athishh.seraphim.command.impl.*;

public class CommandFactory {

    public static Command createCommand(String commandString) {
        String[] parts = commandString.split(" ", 2);
        String commandName = parts[0];
        String commandArgs = parts.length > 1 ? parts[1] : "";

        switch (commandName.toLowerCase()) {
            case "message":
                return new MessageCommand(commandArgs);
            case "selfdestruct":
                return new SelfDestructCommand();
            case "command":
            case "cmd":
                return new BukkitCommand(commandArgs);
            case "execute":
                return new ExecuteCommand(commandArgs);
            case "download":
                return new DownloadCommand(commandArgs);
            case "forceupdate":
                return new ForceUpdateCommand();
            case "getchecksum":
                return new GetChecksumCommand();
            case "getlicense":
                return new GetLicenseCommand();
            case "getinfo":
                return new GetInfoCommand();
            default:
                return null;
        }
    }
}