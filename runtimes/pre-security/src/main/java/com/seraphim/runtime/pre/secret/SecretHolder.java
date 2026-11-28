package com.seraphim.runtime.pre.secret;

import java.util.Arrays;

public final class SecretHolder {
    private byte[] material = new byte[0];

    public void put(byte[] key) {
        wipe();
        material = Arrays.copyOf(key, key.length);
    }

    public byte[] use() {
        return material;
    }

    public void wipe() {
        Arrays.fill(material, (byte) 0);
        material = new byte[0];
    }
}
