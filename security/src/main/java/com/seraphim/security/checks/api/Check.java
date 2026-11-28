package com.seraphim.security.checks.api;

public interface Check {
    Signal run();

    default Signal sample() {
        return run();
    }
}
