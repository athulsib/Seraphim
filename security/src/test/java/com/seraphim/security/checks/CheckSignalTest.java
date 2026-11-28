package com.seraphim.security.checks;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.checks.identity.JvmIdentityProbe;
import com.seraphim.security.checks.integrity.PreloaderDigestProbe;
import com.seraphim.security.checks.runtime.AgentProbe;
import com.seraphim.security.checks.runtime.DebugProbe;
import com.seraphim.security.checks.runtime.DumpFlagProbe;
import com.seraphim.security.checks.runtime.FrameProbe;
import com.seraphim.security.checks.runtime.GcFlagProbe;
import com.seraphim.security.checks.runtime.InstrumentProbe;
import com.seraphim.security.checks.runtime.ListenProbe;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class CheckSignalTest {
    @Test
    void eachCheckReturnsEvidenceAndSampleMatchesRun() {
        List<Check> checks = List.of(
                new AgentProbe(),
                new DebugProbe(),
                new DumpFlagProbe(),
                new FrameProbe(),
                new GcFlagProbe(),
                new InstrumentProbe(),
                new ListenProbe(),
                new JvmIdentityProbe(),
                new PreloaderDigestProbe());
        for (Check check : checks) {
            Signal signal = check.run();
            assertNotNull(signal.id());
            assertNotNull(signal.evidence());
            assertEquals(signal.id(), check.sample().id());
        }
    }

    @Test
    void checksDoNotExitOrDisableVerification() throws Exception {
        Path root = Path.of("src/main/java");
        StringBuilder source = new StringBuilder();
        try (var files = Files.walk(root)) {
            for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                source.append(Files.readString(file));
            }
        }
        String text = source.toString();
        assertFalse(text.contains("System.exit"));
        assertFalse(text.contains("Unsafe"));
        assertFalse(text.contains("BytecodeVerification"));
        assertFalse(text.contains("ObjectInputStream"));
    }
}
