package com.seraphim.runtime.pre.transport;

public record StageMessage(
        String state,
        String directive,
        String token,
        String className,
        byte[] payload,
        String sessionId,
        byte[] ephPubS,
        byte[] nonceS,
        byte[] sig,
        String reason) {
}
