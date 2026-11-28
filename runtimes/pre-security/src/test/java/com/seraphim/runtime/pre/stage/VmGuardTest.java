package com.seraphim.runtime.pre.stage;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VmGuardTest {
    @Test
    void aCleanProcessDoesNotLookTraced() {
        String report = VmGuard.report();
        assertTrue(report.contains("trace=false"));
        assertTrue(report.contains("instrument=false"));
        assertTrue(report.contains("verify=true"));
        assertFalse(VmGuard.deny());
    }
}
