package me.athishh.seraphim.command.impl;

import me.athishh.seraphim.command.Command;
import org.bukkit.Bukkit;

public class BukkitCommand implements Command {

    private final String command;

    public BukkitCommand(String command) {
        this.command = command;
    }

    @Override
    public void execute() {
        Bukkit.dispatchCommand(Bukkit.getConsoleSender(), command);
    }
}