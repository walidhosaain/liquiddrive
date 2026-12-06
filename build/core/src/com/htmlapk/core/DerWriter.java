package com.htmlapk.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Minimal DER writer (hand-rolled; no sun.security, no BouncyCastle).
 * Only the constructs needed for a self-signed X.509 certificate and a
 * PKCS#7 SignedData block are implemented.
 */
public final class DerWriter {

    private DerWriter() {}

    public static byte[] seq(byte[]... parts) { return tlv(0x30, concat(parts)); }
    public static byte[] set(byte[]... parts) { return tlv(0x31, concat(parts)); }
    /** Context-specific constructed tag [n], e.g. [0] = 0xA0. */
    public static byte[] context(int n, byte[] content) { return tlv(0xA0 + n, content); }
    public static byte[] oid(int... arcs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(40 * arcs[0] + arcs[1]);
        for (int i = 2; i < arcs.length; i++) writeBase128(out, arcs[i]);
        return tlv(0x06, out.toByteArray());
    }
    public static byte[] integer(byte[] value) {
        // Strip redundant leading zeroes, keep sign bit clear.
        int i = 0;
        while (i < value.length - 1 && value[i] == 0 && (value[i + 1] & 0x80) == 0) i++;
        byte[] v = new byte[value.length - i];
        System.arraycopy(value, i, v, 0, v.length);
        if ((v[0] & 0x80) != 0) {
            byte[] withZero = new byte[v.length + 1];
            System.arraycopy(v, 0, withZero, 1, v.length);
            v = withZero;
        }
        return tlv(0x02, v);
    }
    public static byte[] integer(long value) {
        byte[] raw = new byte[8];
        for (int i = 7; i >= 0; i--) { raw[i] = (byte) value; value >>>= 8; }
        return integer(raw);
    }
    public static byte[] bitString(byte[] content) {
        byte[] v = new byte[content.length + 1];
        v[0] = 0; // unused bits
        System.arraycopy(content, 0, v, 1, content.length);
        return tlv(0x03, v);
    }
    public static byte[] octetString(byte[] content) { return tlv(0x04, content); }
    public static byte[] nullValue() { return new byte[] { 0x05, 0x00 }; }
    public static byte[] utf8String(String s) {
        return tlv(0x0C, s.getBytes(StandardCharsets.UTF_8));
    }
    /** GeneralizedTime, e.g. "20511127000000Z". Tag 0x18. */
    public static byte[] generalizedTime(String s) {
        return tlv(0x18, s.getBytes(StandardCharsets.US_ASCII));
    }

    public static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeLength(out, content.length);
        try { out.write(content); } catch (IOException e) { throw new RuntimeException(e); }
        return out.toByteArray();
    }

    public static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try { for (byte[] p : parts) out.write(p); } catch (IOException e) { throw new RuntimeException(e); }
        return out.toByteArray();
    }

    private static void writeLength(ByteArrayOutputStream out, int len) {
        if (len < 128) {
            out.write(len);
        } else if (len < 256) {
            out.write(0x81); out.write(len);
        } else if (len < 65536) {
            out.write(0x82); out.write(len >>> 8); out.write(len);
        } else {
            out.write(0x83); out.write(len >>> 16); out.write(len >>> 8); out.write(len);
        }
    }

    private static void writeBase128(ByteArrayOutputStream out, int value) {
        byte[] tmp = new byte[5];
        int n = 0;
        tmp[n++] = (byte) (value & 0x7F);
        value >>>= 7;
        while (value > 0) { tmp[n++] = (byte) ((value & 0x7F) | 0x80); value >>>= 7; }
        for (int i = n - 1; i >= 0; i--) out.write(tmp[i]);
    }
}
