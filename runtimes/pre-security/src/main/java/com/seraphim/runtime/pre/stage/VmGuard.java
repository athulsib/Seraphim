package com.seraphim.runtime.pre.stage;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public final class VmGuard {
    private VmGuard() {
    }

    public static boolean deny() {
        String report = report();
        return report.contains("instrument=true") || report.contains("listen=true") || report.contains("frames=true")
                || report.contains("trace=true") || report.contains("verify=false");
    }

    public static String report() {
        String args = "";
        try {
            args = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments()).toLowerCase();
        } catch (Throwable ignored) {
            args = "";
        }
        boolean jdwp = args.contains("jdwp") || args.contains("xdebug") || args.contains("xrunjdwp");
        boolean agent = args.contains("-javaagent") || args.contains("-agentpath") || args.contains("agentlib");
        hardenAttach();
        return "jdwp=" + jdwp + " agent=" + agent + " verify=" + verificationOn()
                + " instrument=" + instrumentLoaded() + " listen=" + jdwpLive(args) + " frames=" + agentFrames()
                + " trace=" + traced();
    }

    static boolean instrumentLoaded() {
        return loaded("sun.instrument.InstrumentationImpl");
    }

    static boolean jdwpLive(String args) {
        if (args.contains("jdwp") || args.contains("xrunjdwp")) {
            return true;
        }
        try {
            for (Map.Entry<Thread, StackTraceElement[]> entry : Thread.getAllStackTraces().entrySet()) {
                if (entry.getKey().getName().toLowerCase().contains("jdwp")) {
                    return true;
                }
                for (StackTraceElement frame : entry.getValue()) {
                    if (frame.getClassName().toLowerCase().contains("jdwp")) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean agentFrames() {
        try {
            for (Map.Entry<Thread, StackTraceElement[]> entry : Thread.getAllStackTraces().entrySet()) {
                for (StackTraceElement frame : entry.getValue()) {
                    if (agentFrame(frame)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean traced() {
        String os = System.getProperty("os.name", "");
        if (!os.toLowerCase().contains("linux")) {
            return false;
        }
        try {
            for (String line : Files.readString(Path.of("/proc/self/status")).split("\n")) {
                if (line.startsWith("TracerPid:")) {
                    return !"0".equals(line.substring("TracerPid:".length()).trim());
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean agentFrame(StackTraceElement frame) {
        String name = frame.getClassName().toLowerCase();
        String method = frame.getMethodName().toLowerCase();
        return name.contains("bytebuddy") || name.startsWith("sun.instrument.")
                || name.startsWith("java.lang.instrument.") || name.contains("instrumentationimpl")
                || method.contains("retransform");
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

    private static boolean verificationOn() {
        String local = option("BytecodeVerificationLocal");
        String remote = option("BytecodeVerificationRemote");
        if ("false".equals(local) || "false".equals(remote)) {
            return false;
        }
        return true;
    }

    private static void hardenAttach() {
        try {
            HotSpotDiagnosticMXBean bean = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            if (bean != null && "false".equalsIgnoreCase(bean.getVMOption("DisableAttachMechanism").getValue())) {
                bean.setVMOption("DisableAttachMechanism", "true");
            }
        } catch (Throwable ignored) {
        }
    }

    private static String option(String name) {
        try {
            HotSpotDiagnosticMXBean bean = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            if (bean == null) {
                return "";
            }
            return bean.getVMOption(name).getValue();
        } catch (Throwable ignored) {
            return "";
        }
    }
}
