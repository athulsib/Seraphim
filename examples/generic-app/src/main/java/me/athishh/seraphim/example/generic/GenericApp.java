package me.athishh.seraphim.example.generic;

import me.athishh.seraphim.Host;
import me.athishh.seraphim.Load;

public final class GenericApp {
    private static final Registration REGISTRATION = new Registration();

    private GenericApp() {
    }

    public static void main(String[] args) {
        REGISTRATION.add("loop");
        String endpoint = args.length > 0 ? args[0] : "";
        String product = args.length > 1 ? args[1] : "";
        String license = args.length > 2 ? args[2] : "";
        Load.start(endpoint, product, license, new Host() {
            @Override
            public ClassLoader loader() {
                return GenericApp.class.getClassLoader();
            }

            @Override
            public void disable() {
                REGISTRATION.disable();
            }
        });
    }

    public static Registration registration() {
        return REGISTRATION;
    }
}
