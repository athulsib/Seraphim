package me.athishh.seraphim.example.paper;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RegistrationTest {
    @Test
    void heartbeatDisableClearsListeners() {
        Registration registration = new Registration();
        registration.add("sample");
        assertEquals(1, registration.size());
        registration.disable();
        assertEquals(0, registration.size());
    }
}
