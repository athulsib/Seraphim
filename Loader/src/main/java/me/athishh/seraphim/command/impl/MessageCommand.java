package me.athishh.seraphim.command.impl;

import me.athishh.seraphim.command.Command;

public class MessageCommand implements Command {

    private final String message;

    public MessageCommand(String message) {
        this.message = message;
    }

    @Override
    public void execute() {
        System.out.println("Received message: " + message);
    }
}