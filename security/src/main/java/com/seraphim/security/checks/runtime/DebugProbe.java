package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.management.ManagementFactory;

public final class DebugProbe implements Check {
    @Override
    public Signal run() {
        String args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments());
        boolean debug = args.contains("jdwp") || args.contains("Xdebug") || args.contains("Xrunjdwp");
        return new Signal("debug", debug ? 20 : 0, new Evidence().put("args", args).put("debug", Boolean.toString(debug)).map());
    }
}
