package me.athishh.seraphim.command.impl;

import me.athishh.seraphim.command.Command;
import me.athishh.seraphim.mechanism.Load;

public class SelfDestructCommand implements Command {

    @Override
    public void execute() {
        new Load("").SilentSelfDestruct();
    }
}