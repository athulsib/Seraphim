package com.seraphim.security.report;

import java.util.LinkedHashMap;
import java.util.Map;

public final class Evidence {
    private final Map<String, String> values = new LinkedHashMap<>();

    public Evidence put(String key, String value) {
        values.put(key, value == null ? "" : value);
        return this;
    }

    public Map<String, String> map() {
        return Map.copyOf(values);
    }
}
