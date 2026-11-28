package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.management.ManagementFactory;

public final class GcFlagProbe implements Check {
    @Override
    public Signal run() {
        String args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments());
        boolean gc = args.contains("PrintGC") || args.contains("verbose:gc");
        return new Signal("gc-flag", gc ? 5 : 0, new Evidence().put("args", args).put("gc", Boolean.toString(gc)).map());
    }
}
