package me.athishh.seraphim.example.paper;

public final class ProtectedEntry {
    public void enable(Object host) {
        if (host instanceof SamplePlugin plugin) {
            plugin.registration().add("sample");
        }
    }
}
