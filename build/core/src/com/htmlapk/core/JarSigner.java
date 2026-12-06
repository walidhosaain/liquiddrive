package com.htmlapk.core;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * APK Signature Scheme v1 (JAR signing), pure Java.
 *
 * Produces META-INF/MANIFEST.MF, META-INF/CERT.SF and META-INF/CERT.RSA:
 * <ul>
 *   <li>MANIFEST.MF — "Manifest-Version: 1.0" plus one section per APK
 *       entry (excluding META-INF itself) with its SHA-256 digest.</li>
 *   <li>CERT.SF — "Signature-Version: 1.0", the digest of the whole
 *       MANIFEST.MF, plus per-entry digests of the corresponding
 *       MANIFEST.MF sections.</li>
 *   <li>CERT.RSA — PKCS#7 SignedData (DER): contentType signedData,
 *       detached content (data OID, no encapsulated content), the
 *       self-signed certificate, and one SignerInfo signing the CERT.SF
 *       bytes with SHA256withRSA. No authenticated attributes.</li>
 * </ul>
 * All files use CRLF line endings and 72-byte line wrapping (continuation
 * lines start with a single space), per the JAR manifest spec.
 * Digests are computed over the FINAL entry bytes (post-alignment).
 * v1-only signing: valid for sideload installs, not for the Play Store
 * (which requires v2+).
 */
public final class JarSigner {

    public static final class SignedFiles {
        public final byte[] manifest;
        public final byte[] signatureFile; // CERT.SF
        public final byte[] signatureBlock; // CERT.RSA
        SignedFiles(byte[] m, byte[] sf, byte[] rsa) {
            this.manifest = m; this.signatureFile = sf; this.signatureBlock = rsa;
        }
    }

    private JarSigner() {}

    private static String sha256Base64(byte[] data) throws Exception {
        return Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** Wraps one "Name: value" style line at 72 bytes (CRLF, " " continuations). */
    private static String wrapLine(String line) {
        byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= 72) return line + "\r\n";
        StringBuilder sb = new StringBuilder();
        int pos = 0;
        int limit = 72;
        while (pos < bytes.length) {
            int end = Math.min(pos + limit, bytes.length);
            // Do not split a multi-byte UTF-8 character; our values are ASCII
            // except possibly the entry name, so back off over continuation bytes.
            while (end > pos && end < bytes.length && (bytes[end] & 0xC0) == 0x80) end--;
            sb.append(new String(bytes, pos, end - pos, StandardCharsets.UTF_8)).append("\r\n");
            pos = end;
            limit = 71; // continuation lines start with one space
            if (pos < bytes.length) sb.append(' ');
        }
        return sb.toString();
    }

    /**
     * Signs the given entries (name -> final bytes, in ZIP order, META-INF
     * excluded) and returns the three META-INF files.
     */
    public static SignedFiles sign(Map<String, byte[]> entries, KeyPair kp,
                                   CertificateGenerator.Cert cert) throws Exception {
        // ---- MANIFEST.MF ----
        StringBuilder mf = new StringBuilder();
        mf.append("Manifest-Version: 1.0\r\n");
        mf.append("Created-By: HTML to APK Builder (pure Java)\r\n");
        mf.append("\r\n");
        // Keep each entry's exact section bytes for the CERT.SF digests.
        Map<String, byte[]> sections = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            StringBuilder sec = new StringBuilder();
            sec.append(wrapLine("Name: " + e.getKey()));
            sec.append(wrapLine("SHA-256-Digest: " + sha256Base64(e.getValue())));
            sec.append("\r\n");
            byte[] secBytes = sec.toString().getBytes(StandardCharsets.UTF_8);
            sections.put(e.getKey(), secBytes);
            mf.append(sec);
        }
        byte[] manifestBytes = mf.toString().getBytes(StandardCharsets.UTF_8);

        // ---- CERT.SF ----
        StringBuilder sf = new StringBuilder();
        sf.append("Signature-Version: 1.0\r\n");
        sf.append("Created-By: HTML to APK Builder (pure Java)\r\n");
        // Anti-stripping protection: tells verifiers this APK is also
        // v2-signed, so a stripped v2 block is detected instead of
        // silently downgrading to v1. (This builder always adds v2.)
        sf.append("X-Android-APK-Signed: 2\r\n");
        sf.append(wrapLine("SHA-256-Digest-Manifest: " + sha256Base64(manifestBytes)));
        sf.append("\r\n");
        for (Map.Entry<String, byte[]> e : sections.entrySet()) {
            sf.append(wrapLine("Name: " + e.getKey()));
            sf.append(wrapLine("SHA-256-Digest: " + sha256Base64(e.getValue())));
            sf.append("\r\n");
        }
        byte[] sfBytes = sf.toString().getBytes(StandardCharsets.UTF_8);

        // ---- CERT.RSA (PKCS#7 SignedData) ----
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(sfBytes);
        byte[] signature = sig.sign();

        byte[] sha256AlgId = DerWriter.seq(
                DerWriter.oid(2, 16, 840, 1, 101, 3, 4, 2, 1), DerWriter.nullValue());
        byte[] sha256WithRsaAlgId = DerWriter.seq(
                DerWriter.oid(1, 2, 840, 113549, 1, 1, 11), DerWriter.nullValue());
        byte[] signerInfo = DerWriter.seq(
                DerWriter.integer(1), // version
                DerWriter.seq( // issuerAndSerialNumber
                        CertificateGenerator.distinguishedName(),
                        DerWriter.integer(cert.serial)),
                sha256AlgId, // digestAlgorithm
                sha256WithRsaAlgId, // digestEncryptionAlgorithm
                DerWriter.octetString(signature));
        byte[] signedData = DerWriter.seq(
                DerWriter.integer(1), // version
                DerWriter.set(sha256AlgId), // digestAlgorithms
                DerWriter.seq(DerWriter.oid(1, 2, 840, 113549, 1, 7, 1)), // contentInfo: data, no content
                DerWriter.context(0, cert.der), // [0] certificates
                DerWriter.set(signerInfo)); // signerInfos
        byte[] contentInfo = DerWriter.seq(
                DerWriter.oid(1, 2, 840, 113549, 1, 7, 2), // signedData
                DerWriter.context(0, signedData));
        return new SignedFiles(manifestBytes, sfBytes, contentInfo);
    }
}
