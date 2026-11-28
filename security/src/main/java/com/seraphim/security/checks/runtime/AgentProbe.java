package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.management.ManagementFactory;

public final class AgentProbe implements Check {
    @Override
    public Signal run() {
        String args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments());
        boolean attached = args.contains("-javaagent") || args.contains("-agentpath") || args.contains("agentlib");
        return new Signal("agent", attached ? 20 : 0, new Evidence().put("args", args).put("attached", Boolean.toString(attached)).map());
    }
}
