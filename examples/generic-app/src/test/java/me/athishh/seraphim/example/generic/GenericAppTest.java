package me.athishh.seraphim.example.generic;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class GenericAppTest {
    @Test
    void heartbeatDisableStopsTheLoop() {
        Registration registration = new Registration();
        registration.add("loop");
        registration.disable();
        assertEquals(0, registration.size());
    }

    @Test
    void publicSourcesStayACostume() throws Exception {
        String app = Files.readString(Path.of("src/main/java/me/athishh/seraphim/example/generic/GenericApp.java"));
        String load = Files.readString(Path.of("../../preloader/src/main/java/me/athishh/seraphim/Load.java"));
        String text = app + load;
        assertFalse(text.contains("X25519"));
        assertFalse(text.contains("NativeEntry"));
        assertFalse(text.contains("JNI"));
    }
}
