package com.seraphim.security.checks.runtime;

import com.seraphim.security.checks.api.Check;
import com.seraphim.security.checks.api.Signal;
import com.seraphim.security.report.Evidence;

import java.lang.reflect.Method;

public final class InstrumentProbe implements Check {
    @Override
    public Signal run() {
        boolean loaded = loaded("sun.instrument.InstrumentationImpl");
        return new Signal("instrument", loaded ? 100 : 0, new Evidence().put("instrument", Boolean.toString(loaded)).map());
    }

    private static boolean loaded(String binary) {
        try {
            Method find = ClassLoader.class.getDeclaredMethod("findLoadedClass", String.class);
            find.setAccessible(true);
            ClassLoader system = ClassLoader.getSystemClassLoader();
            if (system != null && find.invoke(system, binary) != null) {
                return true;
            }
            ClassLoader context = Thread.currentThread().getContextClassLoader();
            return context != null && find.invoke(context, binary) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
