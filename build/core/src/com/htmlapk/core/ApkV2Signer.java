package com.htmlapk.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;

/**
 * APK Signature Scheme v2 (pure Java).
 *
 * Why v2 is needed: apksigner (and Android 11+) refuses a v1-only APK
 * whose targetSdkVersion is 30 or higher ("Target SDK version 34
 * requires a minimum of signature scheme v2"). The v1 JAR signature in
 * this package is valid on its own (jarsigner verifies it), but a
 * v1-only APK targeting API 34 would be rejected at install time on a
 * modern device. So the builder emits v1 + v2 together.
 *
 * Layout: the APK Signing Block is inserted between the ZIP entry data
 * and the central directory:
 *   [u64 size][ID-value pairs][u64 size]["APK Sig Block 42"]
 * The v2 pair (ID 0x7109871a) holds one signer: signed data (SHA-256
 * digests of the APK, the certificate, no extra attributes), the
 * RSA signature over the signed data (length prefix included), and the
 * public key (SubjectPublicKeyInfo DER).
 *
 * Digests (per the v2 spec, as implemented in apksig): the APK is split
 * into three sections — ZIP entry contents, central directory, end of
 * central directory. The EOCD hashed here has its central-directory
 * offset field set to the size of the contents section, i.e. the CD
 * offset as if the signing block were absent (apksig verifyIntegrity
 * rewrites it that way before hashing). Each section is split into
 * 1 MiB chunks; a chunk digest is SHA-256(0xA5 || chunk-length LE32
 * || chunk); the stored digest is a single SHA-256(0x5A || total
 * chunk count LE32 || all chunk digests concatenated in section
 * order).
 */
public final class ApkV2Signer {

    public static final int ID_V2 = 0x7109871a;
    /**
     * Signature/digest algorithm ID for RSA PKCS#1 v1.5 with SHA-256.
     * NOTE: 0x0103, not 0x0101 — in the current v2 spec / apksig,
     * 0x0101 is RSA-PSS with SHA-256 and 0x0103 is RSA PKCS#1 v1.5
     * with SHA-256 (verified against build-tools 34.0.0's apksig
     * SignatureAlgorithm enum and against the template APK, whose
     * apksigner-produced v2 block uses 0x0103). Using 0x0101 makes
     * apksigner request "SHA256withRSA/PSS", which this JDK lacks.
     * The same ID is used in the digests section: it selects the
     * content digest algorithm (SHA-256) associated with it.
     */
    public static final int ALGO_SHA256_RSA = 0x0103; // RSA PKCS1 v1.5 + SHA-256
    private static final int CHUNK_SIZE = 1024 * 1024;
    private static final byte[] MAGIC = "APK Sig Block 42".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    private ApkV2Signer() {}

    /**
     * Builds the APK Signing Block (v2 only) for the given ZIP parts.
     * The block size depends only on fixed-length fields (RSA-2048
     * signature is always 256 bytes), so the final central-directory
     * offset — and therefore the EOCD hashed in the digest — can be
     * computed before signing.
     */
    public static byte[] buildBlock(ApkZipWriter.Parts parts, int entryCount,
                                    KeyPair kp, CertificateGenerator.Cert cert) throws Exception {
        byte[] publicKey = kp.getPublic().getEncoded();
        // Size the block with a placeholder digest/signature (both fixed length).
        byte[] placeholder = buildBlockWithDigest(parts, entryCount, kp, cert, publicKey,
                new byte[32], new byte[256], true);
        int finalCdOffset = parts.cdOffset + placeholder.length;
        // The EOCD hashed in the digest has its central-directory offset
        // field set to the size of the contents section, i.e. the CD
        // offset WITHOUT the signing block (apksig's verifyIntegrity
        // calls setZipEocdCentralDirectoryOffset(eocd, contents.size())).
        // The EOCD actually written to the file uses finalCdOffset.
        byte[] eocd = ApkZipWriter.endOfCentralDirectory(
                entryCount, parts.centralDir.length, parts.cdOffset);
        byte[] digest = computeApkDigest(parts.beforeCentralDir, parts.centralDir, eocd);
        // The RSA signature covers the signed-data CONTENT only — the
        // verifier strips the 4-byte length prefix before verifying
        // (V2SchemeVerifier.parseSigner copies the length-prefixed
        // slice's remaining bytes and calls Signature.update on those).
        byte[] signedDataContent = buildSignedDataContent(digest, cert);
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signedDataContent);
        byte[] signature = sig.sign();
        return buildBlockWithDigest(parts, entryCount, kp, cert, publicKey,
                digest, signature, false);
    }

    private static byte[] buildBlockWithDigest(ApkZipWriter.Parts parts, int entryCount,
                                               KeyPair kp, CertificateGenerator.Cert cert,
                                               byte[] publicKey, byte[] digest,
                                               byte[] signature, boolean placeholder) throws Exception {
        byte[] signedData = lp32(buildSignedDataContent(digest, cert));
        byte[] sigEntry = lp32(concat(u32le(ALGO_SHA256_RSA), lp32(signature)));
        byte[] signatures = lp32(sigEntry);
        byte[] signer = lp32(concat(signedData, signatures, lp32(publicKey)));
        byte[] value = lp32(signer); // signers sequence
        byte[] pair = concat(u64le(4L + value.length), u32le(ID_V2), value);
        long blockSize = pair.length + 8 + 16; // content + trailing size + magic
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(u64le(blockSize));
        out.write(pair);
        out.write(u64le(blockSize));
        out.write(MAGIC);
        return out.toByteArray();
    }

    /** Signed-data content (digests + certificates + attributes), no length prefix. */
    private static byte[] buildSignedDataContent(byte[] digest, CertificateGenerator.Cert cert) {
        byte[] digestEntry = lp32(concat(u32le(ALGO_SHA256_RSA), lp32(digest)));
        byte[] digests = lp32(digestEntry);
        byte[] certs = lp32(lp32(cert.der));
        byte[] attrs = lp32(new byte[0]); // no additional attributes
        return concat(digests, certs, attrs);
    }

    /**
     * The v2 content digest: a SINGLE SHA-256 over 0x5A || total chunk
     * count (LE32) || all 1 MiB chunk digests concatenated, in order,
     * across all three sections (ZIP entry contents, central directory,
     * end of central directory). A chunk digest is SHA-256(0xA5 ||
     * chunk-length LE32 || chunk). There is NO per-section digest and
     * no second-level combining — verified against apksig's
     * ApkSigningBlockUtils.computeOneMbChunkContentDigests bytecode.
     */
    static byte[] computeApkDigest(byte[] contents, byte[] centralDir, byte[] eocd) throws Exception {
        byte[][] sections = { contents, centralDir, eocd };
        int totalChunks = 0;
        for (byte[] s : sections) totalChunks += (s.length + CHUNK_SIZE - 1) / CHUNK_SIZE;
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update((byte) 0x5A);
        md.update(u32le(totalChunks));
        for (byte[] s : sections) {
            for (int off = 0; off < s.length; off += CHUNK_SIZE) {
                int len = Math.min(CHUNK_SIZE, s.length - off);
                MessageDigest chunkMd = MessageDigest.getInstance("SHA-256");
                chunkMd.update((byte) 0xA5);
                chunkMd.update(u32le(len));
                chunkMd.update(s, off, len);
                md.update(chunkMd.digest());
            }
        }
        return md.digest();
    }

    // ---- little-endian helpers ----
    static byte[] u32le(int v) {
        return new byte[] { (byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24) };
    }

    static byte[] u64le(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) { b[i] = (byte) v; v >>>= 8; }
        return b;
    }

    static byte[] lp32(byte[] content) {
        return concat(u32le(content.length), content);
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try { for (byte[] p : parts) out.write(p); } catch (IOException e) { throw new RuntimeException(e); }
        return out.toByteArray();
    }
}
