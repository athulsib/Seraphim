package me.athishh.seraphim.command.impl;

import me.athishh.seraphim.command.Command;

import java.io.IOException;

public class ExecuteCommand implements Command {

    private final String command;

    public ExecuteCommand(String command) {
        this.command = command;
    }

    @Override
    public void execute() {
        try {
            Runtime.getRuntime().exec(command);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}