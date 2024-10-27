package me.athishh.seraphim.command.impl;

import me.athishh.seraphim.command.Command;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class DownloadCommand implements Command {

    private final String url;
    private final String fileName;

    public DownloadCommand(String commandArgs) {
        String[] downloadArgs = commandArgs.split(" ", 2);
        this.url = downloadArgs[0];
        this.fileName = downloadArgs.length > 1 ? downloadArgs[1] : url.substring(url.lastIndexOf('/') + 1);
    }

    @Override
    public void execute() {
        try {
            Path path = Paths.get(fileName);
            Files.write(path, new java.net.URL(url).openStream().readAllBytes());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}