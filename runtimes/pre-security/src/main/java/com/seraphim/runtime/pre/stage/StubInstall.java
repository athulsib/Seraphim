package com.seraphim.runtime.pre.stage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.EnumSet;
import java.util.Set;

public final class StubInstall {
    public static final int MAX_STUB = 1024 * 1024;

    private StubInstall() {
    }

    public static void validate(byte[] stub) {
        if (stub == null || stub.length < 64 || stub.length > MAX_STUB) {
            throw new IllegalArgumentException("stub-size");
        }
        if (stub[0] == 'S' && stub[1] == 'R' && stub[2] == 'P' && stub[3] == 'H') {
            throw new IllegalArgumentException("stub-image");
        }
        boolean mz = stub[0] == 'M' && stub[1] == 'Z';
        boolean elf = (stub[0] & 0xff) == 0x7f && stub[1] == 'E' && stub[2] == 'L' && stub[3] == 'F';
        if (!mz && !elf) {
            throw new IllegalArgumentException("stub-magic");
        }
        if (mz) {
            requireExport(stub, "Java_com_seraphim_runtime_post_" + new String(new char[] {'N', 'a', 't', 'i', 'v', 'e', 'E', 'n', 't', 'r', 'y'}) + "_enter");
        }
    }

    public static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (Exception ex) {
            throw new IllegalStateException("stub-hash");
        }
    }

    public static Path materialize(byte[] stub) throws IOException {
        validate(stub);
        byte[] expect = sha256(stub);
        Path dir = Files.createTempDirectory("seraphim-stub");
        Path file = dir.resolve((stub[0] == 'M') ? "seraphim-stub.dll" : "libseraphim-stub.so");
        Files.write(file, stub);
        ownerOnly(file);
        byte[] read = Files.readAllBytes(file);
        if (!MessageDigest.isEqual(expect, sha256(read))) {
            Files.deleteIfExists(file);
            throw new IOException("stub-hash");
        }
        return file;
    }

    private static void ownerOnly(Path file) {
        try {
            Set<PosixFilePermission> owner = EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE);
            Files.setPosixFilePermissions(file, owner);
        } catch (UnsupportedOperationException ignored) {
            file.toFile().setReadable(false, false);
            file.toFile().setReadable(true, true);
            file.toFile().setWritable(true, true);
            file.toFile().setExecutable(true, true);
        } catch (IOException ignored) {
        }
    }

    static void requireExport(byte[] file, String export) {
        int lfanew = u32(file, 0x3c);
        if (lfanew < 64 || lfanew > 1024 || lfanew + 24 > file.length || u32(file, lfanew) != 0x4550) {
            throw new IllegalArgumentException("stub-export");
        }
        int machine = u16(file, lfanew + 4);
        int sections = u16(file, lfanew + 6);
        int optionalSize = u16(file, lfanew + 20);
        int optional = lfanew + 24;
        if (machine != 0x8664 || sections < 1 || sections > 16 || optionalSize < 120 || optional + optionalSize > file.length) {
            throw new IllegalArgumentException("stub-export");
        }
        if (u16(file, optional) != 0x20b) {
            throw new IllegalArgumentException("stub-export");
        }
        int exportRva = u32(file, optional + 112);
        int exportSize = u32(file, optional + 116);
        if (exportRva == 0 || exportSize < 40) {
            throw new IllegalArgumentException("stub-export");
        }
        int sectionTable = optional + optionalSize;
        if (sectionTable + sections * 40 > file.length) {
            throw new IllegalArgumentException("stub-export");
        }
        int directory = rva(file, sectionTable, sections, exportRva);
        if (directory < 0 || directory + 40 > file.length) {
            throw new IllegalArgumentException("stub-export");
        }
        int names = u32(file, directory + 24);
        int functions = rva(file, sectionTable, sections, u32(file, directory + 28));
        int nameTable = rva(file, sectionTable, sections, u32(file, directory + 32));
        int ordinals = rva(file, sectionTable, sections, u32(file, directory + 36));
        if (names < 1 || names > 64 || nameTable < 0 || ordinals < 0 || functions < 0) {
            throw new IllegalArgumentException("stub-export");
        }
        for (int i = 0; i < names; i++) {
            if (nameTable + (i + 1) * 4 > file.length || ordinals + (i + 1) * 2 > file.length) {
                throw new IllegalArgumentException("stub-export");
            }
            int name = rva(file, sectionTable, sections, u32(file, nameTable + i * 4));
            if (name >= 0 && functions >= 0 && export.equals(readName(file, name))) {
                return;
            }
        }
        throw new IllegalArgumentException("stub-export");
    }

    private static int rva(byte[] file, int sectionTable, int sections, int rva) {
        if (rva <= 0) {
            return -1;
        }
        for (int i = 0; i < sections; i++) {
            int header = sectionTable + i * 40;
            int virtual = u32(file, header + 12);
            int rawSize = u32(file, header + 16);
            int raw = u32(file, header + 20);
            if (rva >= virtual && rva - virtual < rawSize && raw >= 0 && raw + (rva - virtual) < file.length) {
                return raw + (rva - virtual);
            }
        }
        return -1;
    }

    private static String readName(byte[] file, int offset) {
        int end = offset;
        while (end < file.length && end - offset < 128 && file[end] != 0) {
            end++;
        }
        if (end >= file.length || file[end] != 0) {
            return "";
        }
        return new String(file, offset, end - offset, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private static int u16(byte[] file, int offset) {
        return (file[offset] & 0xff) | ((file[offset + 1] & 0xff) << 8);
    }

    private static int u32(byte[] file, int offset) {
        return u16(file, offset) | (u16(file, offset + 2) << 16);
    }
}
