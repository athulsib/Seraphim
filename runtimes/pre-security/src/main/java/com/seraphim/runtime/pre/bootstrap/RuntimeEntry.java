package com.seraphim.runtime.pre.bootstrap;

import com.seraphim.runtime.pre.identity.Fingerprint;
import com.seraphim.runtime.pre.stage.SessionRunner;
import com.seraphim.runtime.pre.transport.ClientHello;
import com.seraphim.runtime.pre.transport.HttpChannel;
import com.seraphim.runtime.pre.transport.Pin;
import com.seraphim.runtime.pre.transport.StageMessage;

public final class RuntimeEntry {
    private RuntimeEntry() {
    }

    public static void start(String endpoint, String license, String product, String weakHash, ClassLoader parent, Object host) {
        HttpChannel channel = new HttpChannel(endpoint);
        new SessionRunner(new SessionRunner.Pipe() {
            @Override
            public StageMessage hello(ClientHello hello) {
                return channel.hello(hello);
            }

            @Override
            public StageMessage stage(String sessionId, String token, String evidence, byte[] key) {
                return channel.stage(sessionId, token, evidence, key);
            }

            @Override
            public StageMessage heartbeat(String sessionId, String token, String license, String product, String hwid, byte[] key, byte[] attest) {
                return channel.heartbeat(sessionId, token, license, product, hwid, key, attest);
            }
        }, Fingerprint::strong, Pin.identity()).run(endpoint, license, product, weakHash, parent, host);
    }
}
