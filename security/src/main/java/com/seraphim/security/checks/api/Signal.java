package com.seraphim.security.checks.api;

import java.util.Map;

public record Signal(String id, int weight, Map<String, String> evidence) {
}
