package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.management.ManagementFactory;
import java.util.Map;

public final class ListenProbe implements Check {
    @Override
    public Signal run() {
        boolean listen = false;
        try {
            String args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments()).toLowerCase();
            if (args.contains("jdwp") || args.contains("xrunjdwp")) {
                listen = true;
            }
        } catch (Throwable ignored) {
            listen = false;
        }
        if (listen) {
            return new Signal("listen", 100, new Evidence().put("listen", "true").map());
        }
        try {
            for (Map.Entry<Thread, StackTraceElement[]> entry : Thread.getAllStackTraces().entrySet()) {
                if (entry.getKey().getName().toLowerCase().contains("jdwp")) {
                    listen = true;
                    break;
                }
                for (StackTraceElement frame : entry.getValue()) {
                    if (frame.getClassName().toLowerCase().contains("jdwp")) {
                        listen = true;
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
            listen = false;
        }
        return new Signal("listen", listen ? 100 : 0, new Evidence().put("listen", Boolean.toString(listen)).map());
    }
}
