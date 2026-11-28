package com.seraphim.runtime.pre.transport;

public record ClientHello(
        String product,
        String license,
        byte[] ephPub,
        byte[] nonce,
        String hwid,
        String weak,
        String os,
        String vendor,
        String version,
        String jvmHash,
        String preloaderSha256) {
}
