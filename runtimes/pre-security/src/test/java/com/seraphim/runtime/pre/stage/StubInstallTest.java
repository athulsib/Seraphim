package com.seraphim.runtime.pre.stage;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StubInstallTest {
    private static final String EXPORT = "Java_com_seraphim_runtime_post_NativeEntry_enter";

    @Test
    void acceptsOnlyAPeThatExportsTheJniEntry() {
        StubInstall.validate(peWithExport(EXPORT));
        assertThrows(IllegalArgumentException.class, () -> StubInstall.validate(peWithExport("OtherExport")));
        assertThrows(IllegalArgumentException.class, () -> StubInstall.validate(new byte[16]));
        byte[] noise = new byte[80];
        noise[0] = 1;
        assertThrows(IllegalArgumentException.class, () -> StubInstall.validate(noise));
        byte[] image = new byte[64];
        image[0] = 'S';
        image[1] = 'R';
        image[2] = 'P';
        image[3] = 'H';
        assertThrows(IllegalArgumentException.class, () -> StubInstall.validate(image));
    }

    @Test
    void bundleIsExactlyTheEntryClassAndThePlatformStub() throws Exception {
        byte[] entry = new byte[] { 1, 2, 3, 4 };
        byte[] stub = new byte[] { 'M', 'Z', 0, 0 };
        Map<String, byte[]> accepted = NativeBundle.entries(zip(new String[] {
                "com/seraphim/runtime/post/NativeEntry.class",
                "stub/windows-x86_64.dll"
        }, new byte[][] { entry, stub }), true);
        assertEquals(2, accepted.size());
        assertTrue(accepted.containsKey("com/seraphim/runtime/post/NativeEntry.class"));
        byte[] image = new byte[] { 'S', 'R', 'P', 'H', 0 };
        assertThrows(IllegalArgumentException.class, () -> NativeBundle.entries(zip(new String[] {
                "com/seraphim/runtime/post/NativeEntry.class",
                "stub/windows-x86_64.dll"
        }, new byte[][] { entry, image }), true));
        assertThrows(IllegalArgumentException.class, () -> NativeBundle.entries(zip(new String[] {
                "com/seraphim/runtime/post/NativeEntry.class",
                "stub/windows-x86_64.dll",
                "extra.txt"
        }, new byte[][] { entry, stub, new byte[] { 1 } }), true));
    }

    private static byte[] peWithExport(String name) {
        byte[] file = new byte[0x320];
        file[0] = 'M';
        file[1] = 'Z';
        put32(file, 0x3c, 0x40);
        put32(file, 0x40, 0x4550);
        put16(file, 0x44, 0x8664);
        put16(file, 0x46, 1);
        put16(file, 0x54, 240);
        put16(file, 0x58, 0x20b);
        put32(file, 0x58 + 112, 0x200);
        put32(file, 0x58 + 116, 40);
        put32(file, 0x148 + 12, 0x200);
        put32(file, 0x148 + 16, 0x120);
        put32(file, 0x148 + 20, 0x200);
        put32(file, 0x214, 1);
        put32(file, 0x218, 1);
        put32(file, 0x21c, 0x228);
        put32(file, 0x220, 0x22c);
        put32(file, 0x224, 0x230);
        put32(file, 0x228, 0x300);
        put32(file, 0x22c, 0x234);
        byte[] text = (name + "\0").getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(text, 0, file, 0x234, text.length);
        return file;
    }

    private static byte[] zip(String[] names, byte[][] files) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(out)) {
            for (int i = 0; i < names.length; i++) {
                zip.putNextEntry(new ZipEntry(names[i]));
                zip.write(files[i]);
                zip.closeEntry();
            }
        }
        return out.toByteArray();
    }

    private static void put16(byte[] file, int offset, int value) {
        file[offset] = (byte) value;
        file[offset + 1] = (byte) (value >>> 8);
    }

    private static void put32(byte[] file, int offset, int value) {
        put16(file, offset, value);
        put16(file, offset + 2, value >>> 16);
    }
}
