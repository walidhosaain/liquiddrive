package com.htmlapk.core;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

/**
 * JVM test for the persisted-signer path the builder app uses:
 * generate a keypair + certificate once, store the private key (PKCS#8)
 * and certificate (DER) as raw bytes, reload them, and build an APK with
 * {@link ApkBuilder#buildWithCertificate}. Then build a second APK from
 * the same reloaded identity and check the two APKs carry the identical
 * signer certificate (same DER bytes in META-INF/CERT.RSA's embedded
 * cert) — that is what lets a generated app be updated on-device.
 *
 * Usage: java -Xmx512m com.htmlapk.core.TestKeyPersistence [output-apk-path]
 * Writes the APK to the given path (default test-output-persisted.apk).
 */
public final class TestKeyPersistence {

    private TestKeyPersistence() {}

    public static void main(String[] args) throws Exception {
        String home = System.getenv("HOME");
        if (home == null || home.isEmpty()) home = System.getProperty("user.home");
        File templateDir = new File(home + "/workspace/html-to-apk-offline/template-assets");
        File out = args.length > 0
                ? new File(args[0])
                : new File(home + "/workspace/html-to-apk-offline/test-output-persisted.apk");

        // --- first run: generate + persist (what the app does on first run)
        System.out.println("Generating RSA-2048 keypair + self-signed certificate...");
        KeyPair kp = CertificateGenerator.generateKeyPair();
        CertificateGenerator.Cert cert = CertificateGenerator.selfSignedCertificate(kp);
        byte[] privDer = kp.getPrivate().getEncoded(); // PKCS#8
        byte[] certDer = cert.der;
        System.out.println("Private key PKCS#8 bytes: " + privDer.length
                + ", certificate DER bytes: " + certDer.length);

        // --- later run: reload from stored bytes (what the app does every build)
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PrivateKey reloadedKey = kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));
        CertificateGenerator.Cert reloadedCert = CertificateGenerator.fromDer(certDer);
        if (!Arrays.equals(cert.serial, reloadedCert.serial)) {
            throw new AssertionError("fromDer serial mismatch after reload");
        }
        System.out.println("Reload OK: serial round-trips through fromDer.");

        // --- build twice from the reloaded identity; certs must match
        ApkBuilder.Result first = ApkBuilder.buildWithCertificate(
                templateDir, TestHarness.TEST_HTML.getBytes(StandardCharsets.UTF_8),
                "Test App", "com.htmlapk.test_app", reloadedKey, certDer);
        ApkBuilder.Result second = ApkBuilder.buildWithCertificate(
                templateDir, TestHarness.TEST_HTML.getBytes(StandardCharsets.UTF_8),
                "Test App", "com.htmlapk.test_app", reloadedKey, certDer);
        byte[] cert1 = extractEmbeddedCert(first.apkBytes);
        byte[] cert2 = extractEmbeddedCert(second.apkBytes);
        if (!Arrays.equals(cert1, cert2) || !Arrays.equals(cert1, certDer)) {
            throw new AssertionError("signer certificate differs between builds "
                    + "or from the persisted certificate");
        }
        System.out.println("Both builds embed the identical persisted certificate ("
                + cert1.length + " bytes DER).");
        Files.write(out.toPath(), first.apkBytes);
        System.out.println("Wrote " + out.getAbsolutePath());
        System.out.println("APK size: " + first.apkBytes.length + " bytes");
    }

    /**
     * Finds the CERT.RSA entry in the built APK bytes and returns the
     * embedded X.509 certificate DER: it is the [0]-tagged element of the
     * PKCS#7 SignedData (the element right after the digestAlgorithms SET).
     * Minimal parse: scan for the cert DER by locating the known DER bytes
     * is fragile, so instead re-parse the PKCS#7 structure generically.
     */
    static byte[] extractEmbeddedCert(byte[] apk) throws Exception {
        byte[] rsa = extractZipEntry(apk, "META-INF/CERT.RSA");
        // PKCS#7 ContentInfo: SEQ { OID signedData, [0] { SEQ { version,
        // digestAlgorithms SET, contentInfo SEQ, [0] certs ... } } }
        // Walk: SEQ -> OID -> [0] -> SEQ -> INTEGER version -> SET digests
        // -> SEQ contentInfo -> [0] certificates -> first element is the cert.
        int[] pos = new int[]{0};
        expect(rsa, pos, 0x30); readLength(rsa, pos); // outer ContentInfo SEQ
        expect(rsa, pos, 0x06); skipValue(rsa, pos); // signedData OID
        expect(rsa, pos, 0xA0); readLength(rsa, pos); // [0] SignedData
        expect(rsa, pos, 0x30); readLength(rsa, pos); // SignedData SEQ
        expect(rsa, pos, 0x02); skipValue(rsa, pos); // version INTEGER
        expect(rsa, pos, 0x31); skipValue(rsa, pos); // digestAlgorithms SET
        expect(rsa, pos, 0x30); skipValue(rsa, pos); // contentInfo SEQ
        expect(rsa, pos, 0xA0); readLength(rsa, pos); // [0] certificates
        int certStart = pos[0];
        expect(rsa, pos, 0x30);
        int certLen = readLength(rsa, pos);
        int total = (pos[0] - certStart) + certLen;
        byte[] cert = new byte[total];
        System.arraycopy(rsa, certStart, cert, 0, total);
        return cert;
    }

    /** Returns the raw (STORED) bytes of one entry from the APK zip. */
    static byte[] extractZipEntry(byte[] apk, String name) throws Exception {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        // Scan local file headers (PK\x03\x04).
        for (int i = 0; i + 30 < apk.length; i++) {
            if (apk[i] == 0x50 && apk[i + 1] == 0x4B && apk[i + 2] == 0x03 && apk[i + 3] == 0x04) {
                int nameLen = (apk[i + 26] & 0xFF) | ((apk[i + 27] & 0xFF) << 8);
                int extraLen = (apk[i + 28] & 0xFF) | ((apk[i + 29] & 0xFF) << 8);
                int size = (int) ((apk[i + 18] & 0xFFL) | ((apk[i + 19] & 0xFFL) << 8)
                        | ((apk[i + 20] & 0xFFL) << 16) | ((apk[i + 21] & 0xFFL) << 24));
                String entryName = new String(apk, i + 30, nameLen, StandardCharsets.UTF_8);
                if (entryName.equals(name)) {
                    byte[] data = new byte[size];
                    System.arraycopy(apk, i + 30 + nameLen + extraLen, data, 0, size);
                    return data;
                }
            }
        }
        throw new IllegalArgumentException("entry not found in APK: " + name);
    }

    private static void expect(byte[] der, int[] pos, int tag) throws Exception {
        if (pos[0] >= der.length || (der[pos[0]] & 0xFF) != tag) {
            throw new IllegalArgumentException(
                    "DER parse: expected tag 0x" + Integer.toHexString(tag)
                    + " at offset " + pos[0]);
        }
        pos[0]++;
    }

    private static int readLength(byte[] der, int[] pos) throws Exception {
        int first = der[pos[0]++] & 0xFF;
        if ((first & 0x80) == 0) return first;
        int n = first & 0x7F;
        int len = 0;
        for (int i = 0; i < n; i++) len = (len << 8) | (der[pos[0]++] & 0xFF);
        return len;
    }

    private static void skipValue(byte[] der, int[] pos) throws Exception {
        // NB: do NOT write `pos[0] += readLength(...)` — compound
        // assignment reads pos[0] before the RHS runs (see fromDer).
        int len = readLength(der, pos);
        pos[0] += len;
    }
}
