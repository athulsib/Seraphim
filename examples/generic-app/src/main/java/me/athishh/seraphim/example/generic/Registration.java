package me.athishh.seraphim.example.generic;

import java.util.ArrayList;
import java.util.List;

public final class Registration {
    private final List<String> listeners = new ArrayList<>();

    public void add(String name) {
        listeners.add(name);
    }

    public void disable() {
        listeners.clear();
    }

    public int size() {
        return listeners.size();
    }
}
