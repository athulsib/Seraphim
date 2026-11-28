package com.seraphim.runtime.pre.transport;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class HttpChannelTest {
    @Test
    void aSeatTokenFitsAndAnOverlongTokenDoesNot() {
        String token = "t".repeat(306);
        assertEquals(token, HttpChannel.tokenText(token));
        assertThrows(IllegalArgumentException.class, () -> HttpChannel.tokenText("t".repeat(4097)));
        assertThrows(IllegalArgumentException.class, () -> HttpChannel.tokenText(""));
    }
}
