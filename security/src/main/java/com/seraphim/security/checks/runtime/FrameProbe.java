package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.util.Map;

public final class FrameProbe implements Check {
    @Override
    public Signal run() {
        boolean hit = false;
        try {
            for (Map.Entry<Thread, StackTraceElement[]> entry : Thread.getAllStackTraces().entrySet()) {
                for (StackTraceElement frame : entry.getValue()) {
                    String name = frame.getClassName().toLowerCase();
                    String method = frame.getMethodName().toLowerCase();
                    if (name.contains("bytebuddy") || name.startsWith("sun.instrument.")
                            || name.startsWith("java.lang.instrument.") || name.contains("instrumentationimpl")
                            || method.contains("retransform")) {
                        hit = true;
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
            hit = false;
        }
        return new Signal("frames", hit ? 100 : 0, new Evidence().put("frames", Boolean.toString(hit)).map());
    }
}
