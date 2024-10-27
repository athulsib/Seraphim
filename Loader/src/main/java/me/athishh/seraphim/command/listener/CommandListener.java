package me.athishh.seraphim.command.listener;

import me.athishh.seraphim.command.Command;
import me.athishh.seraphim.command.CommandFactory;

import java.io.ObjectInputStream;
import java.net.Socket;

public class CommandListener implements Runnable {

    private final Socket socket;
    private final ObjectInputStream objectInputStream;

    public CommandListener(Socket socket, ObjectInputStream objectInputStream) {
        this.socket = socket;
        this.objectInputStream = objectInputStream;
    }

    @Override
    public void run() {
        try {
            while (!socket.isClosed()) {
                String commandString = (String) objectInputStream.readObject();
                Command command = CommandFactory.createCommand(commandString);
                if (command != null) {
                    command.execute();
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}