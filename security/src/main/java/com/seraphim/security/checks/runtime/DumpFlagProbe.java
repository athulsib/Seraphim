package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.management.ManagementFactory;

public final class DumpFlagProbe implements Check {
    @Override
    public Signal run() {
        String args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments());
        boolean dump = args.contains("HeapDump") || args.contains("PrintClassHistogram");
        return new Signal("dump-flag", dump ? 10 : 0, new Evidence().put("args", args).put("dump", Boolean.toString(dump)).map());
    }
}
