package com.htmlapk.core;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Calendar;
import java.util.TimeZone;

/**
 * Generates an RSA-2048 keypair and a self-signed X.509 certificate,
 * pure Java (java.security + the hand-rolled DER writer in this package).
 *
 * Certificate: v1, serial = random 64-bit positive integer,
 * signature algorithm SHA256withRSA, issuer == subject ==
 * CN=HTML to APK Builder, O=HTML to APK Builder, validity 25 years
 * (GeneralizedTime, so the 2051 end date is encoded unambiguously —
 * UTCTime would misread years >= 2050).
 */
public final class CertificateGenerator {

    /** DER certificate bytes plus the raw serial (needed for PKCS#7). */
    public static final class Cert {
        public final byte[] der;
        public final byte[] serial;
        Cert(byte[] der, byte[] serial) { this.der = der; this.serial = serial; }
    }

    private CertificateGenerator() {}

    public static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048, new SecureRandom());
        return gen.generateKeyPair();
    }

    /** Builds the X.509 Distinguished Name: CN=..., O=... */
    static byte[] distinguishedName() {
        byte[] cn = DerWriter.seq(
                DerWriter.oid(2, 5, 4, 3), DerWriter.utf8String("HTML to APK Builder"));
        byte[] o = DerWriter.seq(
                DerWriter.oid(2, 5, 4, 10), DerWriter.utf8String("HTML to APK Builder"));
        return DerWriter.seq(DerWriter.set(cn), DerWriter.set(o));
    }

    private static byte[] sha256WithRsaAlgId() {
        return DerWriter.seq(
                DerWriter.oid(1, 2, 840, 113549, 1, 1, 11), DerWriter.nullValue());
    }

    private static String generalizedTime(Calendar cal) {
        return String.format("%04d%02d%02d%02d%02d%02dZ",
                cal.get(Calendar.YEAR), cal.get(Calendar.MONTH) + 1,
                cal.get(Calendar.DAY_OF_MONTH), cal.get(Calendar.HOUR_OF_DAY),
                cal.get(Calendar.MINUTE), cal.get(Calendar.SECOND));
    }

    /** Returns the DER-encoded self-signed certificate for the keypair. */
    public static Cert selfSignedCertificate(KeyPair kp) throws Exception {
        RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
        byte[] modulus = pub.getModulus().toByteArray();
        byte[] exponent = pub.getPublicExponent().toByteArray();
        byte[] rsaPubKey = DerWriter.seq(DerWriter.integer(modulus), DerWriter.integer(exponent));
        byte[] spki = DerWriter.seq(
                DerWriter.seq(DerWriter.oid(1, 2, 840, 113549, 1, 1, 1), DerWriter.nullValue()),
                DerWriter.bitString(rsaPubKey));

        byte[] serial = new BigInteger(64, new SecureRandom()).toByteArray();

        Calendar now = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        Calendar start = (Calendar) now.clone();
        start.add(Calendar.DAY_OF_YEAR, -1);
        Calendar end = (Calendar) now.clone();
        end.add(Calendar.YEAR, 25);
        byte[] validity = DerWriter.seq(
                DerWriter.generalizedTime(generalizedTime(start)),
                DerWriter.generalizedTime(generalizedTime(end)));

        byte[] dn = distinguishedName();
        byte[] algId = sha256WithRsaAlgId();
        byte[] tbs = DerWriter.seq(
                DerWriter.context(0, DerWriter.integer(0)), // version v1 (INTEGER 0)
                DerWriter.integer(serial),
                algId,
                dn, // issuer
                validity,
                dn, // subject
                spki);

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(tbs);
        byte[] signature = sig.sign();

        return new Cert(DerWriter.seq(tbs, algId, DerWriter.bitString(signature)), serial);
    }

    /**
     * Rebuilds a Cert from its DER bytes (e.g. a certificate persisted by
     * the builder app and reloaded on a later run). Only the serial number
     * is extracted — it lives in the TBSCertificate sequence, right after
     * the [0] version field — because JarSigner needs it for the PKCS#7
     * SignerInfo; the rest of the cert is carried verbatim.
     */
    public static Cert fromDer(byte[] der) throws Exception {
        int[] pos = new int[]{0};
        readTag(der, pos, 0x30); // Certificate SEQ
        readLength(der, pos);
        readTag(der, pos, 0x30); // TBSCertificate SEQ
        readLength(der, pos);
        readTag(der, pos, 0xA0); // [0] version (explicit)
        // NB: do NOT write `pos[0] += readLength(...)` — compound
        // assignment reads pos[0] before the RHS runs, so it would add
        // the length to the pre-read offset and land one byte short.
        int versionLen = readLength(der, pos);
        pos[0] += versionLen;
        readTag(der, pos, 0x02); // INTEGER serial
        int serialLen = readLength(der, pos);
        if (serialLen <= 0 || pos[0] + serialLen > der.length) {
            throw new IllegalArgumentException("malformed certificate DER: bad serial");
        }
        byte[] serial = Arrays.copyOfRange(der, pos[0], pos[0] + serialLen);
        return new Cert(der.clone(), serial);
    }

    private static void readTag(byte[] der, int[] pos, int expected) throws Exception {
        if (pos[0] >= der.length || (der[pos[0]] & 0xFF) != expected) {
            throw new IllegalArgumentException(
                    "malformed certificate DER: expected tag 0x"
                    + Integer.toHexString(expected) + " at offset " + pos[0]);
        }
        pos[0]++;
    }

    /** Reads a DER length (short or long form) and returns its value. */
    private static int readLength(byte[] der, int[] pos) throws Exception {
        if (pos[0] >= der.length) throw new IllegalArgumentException("truncated certificate DER");
        int first = der[pos[0]++] & 0xFF;
        if ((first & 0x80) == 0) return first;
        int numBytes = first & 0x7F;
        if (numBytes == 0 || numBytes > 4 || pos[0] + numBytes > der.length) {
            throw new IllegalArgumentException("malformed certificate DER length");
        }
        int len = 0;
        for (int i = 0; i < numBytes; i++) len = (len << 8) | (der[pos[0]++] & 0xFF);
        return len;
    }
}
