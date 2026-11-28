package me.athishh.seraphim;

public final class Honeypot {
    private Honeypot() {
    }

    public static String backup() {
        return "http://loader-backup.invalid";
    }
}
