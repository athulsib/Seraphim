package com.seraphim.runtime.pre.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class Fingerprint {
    private Fingerprint() {
    }

    public static String combine(String... parts) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(String.join("|", parts).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static String strong() {
        try {
            oshi.SystemInfo info = new oshi.SystemInfo();
            oshi.hardware.HardwareAbstractionLayer hardware = info.getHardware();
            String board = hardware.getComputerSystem().getBaseboard().getSerialNumber();
            String cpu = hardware.getProcessor().getProcessorIdentifier().getName();
            String disk = hardware.getDiskStores().isEmpty() ? "" : hardware.getDiskStores().get(0).getSerial();
            String mac = hardware.getNetworkIFs().stream()
                    .map(oshi.hardware.NetworkIF::getMacaddr)
                    .filter(value -> value != null && !value.isBlank())
                    .findFirst()
                    .orElse("");
            String os = info.getOperatingSystem().getFamily() + info.getOperatingSystem().getVersionInfo().getVersion();
            return combine(board, cpu, disk, mac, os);
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable ignored) {
            return combine("unavailable");
        }
    }
}
