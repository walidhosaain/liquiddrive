package com.htmlapk.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Patches the package name inside a copy of the template's resources.arsc.
 *
 * The ResTable_package chunk (type 0x0200) stores the package name as a
 * fixed 256-byte UTF-16LE field (128 chars) at chunk offset +12. Only
 * that field is touched; everything else in the arsc is copied verbatim.
 * The string/app_name value ("Template") is left alone — it is unused
 * once the manifest label is a literal string.
 */
public final class ArscPatcher {

    private static final int RES_TABLE_PACKAGE_TYPE = 0x0200;
    private static final int PACKAGE_NAME_FIELD_BYTES = 256; // 128 UTF-16 chars
    private static final int PACKAGE_NAME_OFFSET_IN_CHUNK = 12;

    private ArscPatcher() {}

    /** Returns a patched copy of {@code arsc} with the package name replaced. */
    public static byte[] patchPackageName(byte[] arsc, String newPackage) {
        if (newPackage == null || newPackage.isEmpty())
            throw new IllegalArgumentException("newPackage");
        byte[] encoded = newPackage.getBytes(StandardCharsets.UTF_16LE);
        if (encoded.length > PACKAGE_NAME_FIELD_BYTES - 2)
            throw new IllegalArgumentException("package name too long for arsc field: " + newPackage);

        byte[] out = Arrays.copyOf(arsc, arsc.length);
        // ResTable header is 12 bytes; chunks follow.
        int off = 12;
        while (off + 8 <= out.length) {
            int type = u16(out, off);
            int size = (int) u32(out, off + 4);
            if (size < 8 || off + size > out.length) break;
            if (type == RES_TABLE_PACKAGE_TYPE) {
                int nameOff = off + PACKAGE_NAME_OFFSET_IN_CHUNK;
                Arrays.fill(out, nameOff, nameOff + PACKAGE_NAME_FIELD_BYTES, (byte) 0);
                System.arraycopy(encoded, 0, out, nameOff, encoded.length);
                return out;
            }
            off += size;
        }
        throw new IllegalArgumentException("no ResTable_package chunk found in resources.arsc");
    }

    /** Reads the package name currently stored in an arsc (for verification). */
    public static String readPackageName(byte[] arsc) {
        int off = 12;
        while (off + 8 <= arsc.length) {
            int type = u16(arsc, off);
            int size = (int) u32(arsc, off + 4);
            if (size < 8 || off + size > arsc.length) break;
            if (type == RES_TABLE_PACKAGE_TYPE) {
                int nameOff = off + PACKAGE_NAME_OFFSET_IN_CHUNK;
                int len = 0;
                while (len < 128 && u16(arsc, nameOff + len * 2) != 0) len++;
                return new String(arsc, nameOff, len * 2, StandardCharsets.UTF_16LE);
            }
            off += size;
        }
        throw new IllegalArgumentException("no ResTable_package chunk found in resources.arsc");
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] b, int off) {
        return (b[off] & 0xFFL) | ((b[off + 1] & 0xFFL) << 8)
                | ((b[off + 2] & 0xFFL) << 16) | ((b[off + 3] & 0xFFL) << 24);
    }
}
