package com.htmlapk.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;

/**
 * Writes a ZIP archive (the APK container) with STORED entries whose data
 * starts are 4-byte aligned — the zipalign equivalent, pure Java.
 *
 * Alignment uses the extra-field padding technique: each local header
 * carries an extra field (tag 0xD001, zero-filled payload) sized so the
 * entry data begins on a 4-byte boundary. If the natural padding would
 * be 1-3 bytes it is bumped by 4 so the extra-field header itself fits.
 * Offsets are computed in passes until stable (converges immediately;
 * the loop is a safety net, capped at 5 passes).
 *
 * All entry timestamps are fixed to 1980-01-01 00:00:00 for determinism.
 * All entries are STORED (method 0); CRC-32 is computed with java.util.zip.
 */
public final class ApkZipWriter {

    public static final class Entry {
        public final String name;
        public final byte[] data;
        Entry(String name, byte[] data) { this.name = name; this.data = data; }
    }

    private ApkZipWriter() {}

    /** DOS date/time for 1980-01-01 00:00:00. */
    private static final int DOS_TIME = 0;
    private static final int DOS_DATE = (0 << 9) | (1 << 5) | 1; // (1980-1980)<<9 | Jan<<5 | 1

    public static byte[] write(List<Entry> entries) throws IOException {
        Parts parts = buildParts(entries);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(parts.beforeCentralDir);
        out.write(parts.centralDir);
        out.write(endOfCentralDirectory(entries.size(), parts.centralDir.length, parts.cdOffset));
        return out.toByteArray();
    }

    /** ZIP layout split so a signing block can be inserted before the CD. */
    public static final class Parts {
        public final byte[] beforeCentralDir; // local headers + entry data
        public final byte[] centralDir;
        public final int cdOffset; // CD offset in the unsigned layout
        Parts(byte[] before, byte[] cd, int cdOffset) {
            this.beforeCentralDir = before; this.centralDir = cd; this.cdOffset = cdOffset;
        }
    }

    public static Parts buildParts(List<Entry> entries) throws IOException {
        int[] extraLens = computeExtraLens(entries);
        ByteArrayOutputStream local = new ByteArrayOutputStream();
        List<Long> localOffsets = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            byte[] name = e.name.getBytes("UTF-8");
            CRC32 crc = new CRC32();
            crc.update(e.data);
            localOffsets.add((long) local.size());
            writeLocalHeader(local, name, e.data.length, (int) crc.getValue(), extraLens[i]);
            local.write(e.data);
        }
        int cdOffset = local.size();
        ByteArrayOutputStream cd = new ByteArrayOutputStream();
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            byte[] name = e.name.getBytes("UTF-8");
            CRC32 crc = new CRC32();
            crc.update(e.data);
            writeCentralHeader(cd, name, e.data.length, (int) crc.getValue(),
                    extraLens[i], localOffsets.get(i));
        }
        return new Parts(local.toByteArray(), cd.toByteArray(), cdOffset);
    }

    /** End-of-central-directory record (22 bytes, no comment). */
    public static byte[] endOfCentralDirectory(int entryCount, int cdSize, int cdOffset) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        u32(out, 0x06054b50);
        u16(out, 0); // disk number
        u16(out, 0); // central dir disk
        u16(out, entryCount);
        u16(out, entryCount);
        u32(out, cdSize);
        u32(out, cdOffset);
        u16(out, 0); // comment length
        return out.toByteArray();
    }

    private static int[] computeExtraLens(List<Entry> entries) throws IOException {
        // NOTE: the padding is computed from the data offset WITHOUT the extra
        // field (base = offset + 30 + nameLen); the extra field itself is what
        // supplies the padding. Computing it from the header length WITH the
        // previous pass's extra field is wrong and oscillates to misaligned
        // offsets (caught by zipalign -c on the first build).
        int[] extraLens = new int[entries.size()];
        for (int pass = 0; pass < 5; pass++) {
            int[] next = new int[entries.size()];
            long offset = 0;
            for (int i = 0; i < entries.size(); i++) {
                Entry e = entries.get(i);
                byte[] name = e.name.getBytes("UTF-8");
                int base = (int) (offset + 30 + name.length);
                int pad = (int) ((4 - (base % 4)) % 4);
                next[i] = pad == 0 ? 0 : pad + 4;
                offset = base + next[i] + e.data.length;
            }
            boolean same = true;
            for (int i = 0; i < next.length; i++) if (next[i] != extraLens[i]) same = false;
            extraLens = next;
            if (same) break;
        }
        return extraLens;
    }

    private static byte[] extraField(int extraLen) {
        if (extraLen == 0) return new byte[0];
        byte[] extra = new byte[extraLen];
        // Tag 0xD001 (alignment padding), payload is zero-filled.
        extra[0] = 0x01; extra[1] = (byte) 0xD0;
        int payload = extraLen - 4;
        extra[2] = (byte) (payload & 0xFF);
        extra[3] = (byte) ((payload >>> 8) & 0xFF);
        return extra;
    }

    private static void writeLocalHeader(ByteArrayOutputStream out, byte[] name,
                                         int size, int crc, int extraLen) throws IOException {
        u32(out, 0x04034b50);
        u16(out, 20); // version needed (2.0; STORED needs only 10, 20 is fine)
        u16(out, 0x0800); // flags: UTF-8 filenames
        u16(out, 0); // method STORED
        u16(out, DOS_TIME);
        u16(out, DOS_DATE);
        u32(out, crc);
        u32(out, size);
        u32(out, size);
        u16(out, name.length);
        u16(out, extraLen);
        out.write(name);
        out.write(extraField(extraLen));
    }

    private static void writeCentralHeader(ByteArrayOutputStream out, byte[] name,
                                           int size, int crc, int extraLen, long localOffset) throws IOException {
        u32(out, 0x02014b50);
        u16(out, 20); // version made by
        u16(out, 20); // version needed
        u16(out, 0x0800); // flags: UTF-8
        u16(out, 0); // method STORED
        u16(out, DOS_TIME);
        u16(out, DOS_DATE);
        u32(out, crc);
        u32(out, size);
        u32(out, size);
        u16(out, name.length);
        u16(out, extraLen);
        u16(out, 0); // comment
        u16(out, 0); // disk
        u16(out, 0); // internal attrs
        u32(out, 0); // external attrs
        u32(out, (int) localOffset);
        out.write(name);
        out.write(extraField(extraLen));
    }

    private static void u16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xFF); out.write((v >>> 8) & 0xFF);
    }

    private static void u32(ByteArrayOutputStream out, int v) {
        out.write(v & 0xFF); out.write((v >>> 8) & 0xFF);
        out.write((v >>> 16) & 0xFF); out.write((v >>> 24) & 0xFF);
    }
}
