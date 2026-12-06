package com.htmlapk.core;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Orchestrates the full offline pipeline:
 * manifest (AxmlWriter) -> resources.arsc package patch (ArscPatcher)
 * -> STORED+aligned ZIP assembly (ApkZipWriter) -> v1 JAR signing
 * (JarSigner) -> final APK bytes.
 *
 * Template components are read from a directory laid out like the
 * extracted template APK (see template-assets/). The user's HTML is
 * injected as assets/www/index.html. Entry order is fixed:
 * AndroidManifest.xml, resources.arsc, res/layout/activity_main.xml,
 * the five ic_launcher.png densities, assets/www/index.html,
 * classes.dex, then META-INF/MANIFEST.MF, META-INF/CERT.SF,
 * META-INF/CERT.RSA.
 *
 * Pure java.* only — no Android classes, no sun.*, no third-party libs —
 * so these same sources compile into the Android builder app.
 */
public final class ApkBuilder {

    public static final String[] ICON_DENSITIES = {
        "mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"
    };

    private ApkBuilder() {}

    public static final class Result {
        public final byte[] apkBytes;
        public final byte[] manifestBytes;
        public final byte[] arscBytes;
        Result(byte[] apk, byte[] manifest, byte[] arsc) {
            this.apkBytes = apk; this.manifestBytes = manifest; this.arscBytes = arsc;
        }
    }

    /**
     * Builds a signed APK.
     *
     * @param templateDir directory with classes.dex, resources.arsc,
     *                    res/layout/activity_main.xml and the five
     *                    res/mipmap-*-v4/ic_launcher.png files
     * @param htmlBytes   the user's HTML, stored as assets/www/index.html
     * @param appName     literal application label
     * @param packageName new package name (also patched into resources.arsc)
     * @param keyPair     freshly generated RSA keypair for v1 signing
     */
    public static Result build(File templateDir, byte[] htmlBytes,
                               String appName, String packageName,
                               KeyPair keyPair) throws Exception {
        // Fresh keypair -> fresh certificate (new random serial each run).
        // Fine for a one-off test build; the builder app must use
        // buildWithCertificate below so updates keep the same signer.
        return buildInternal(templateDir, htmlBytes, appName, packageName,
                keyPair, CertificateGenerator.selfSignedCertificate(keyPair));
    }

    /**
     * Builds a signed APK with a persisted signer identity.
     *
     * Same pipeline as {@link #build}, but the certificate is the exact
     * DER bytes supplied by the caller (reloaded from storage) instead of
     * a freshly generated one, so the APK's signer certificate — including
     * its serial number — is identical on every build. That is what makes
     * updating an installed generated app possible: Android rejects an
     * update whose signer certificate differs.
     *
     * @param privateKey  RSA private key matching the certificate
     * @param certDer     DER-encoded X.509 certificate for the key
     */
    public static Result buildWithCertificate(File templateDir, byte[] htmlBytes,
                                              String appName, String packageName,
                                              PrivateKey privateKey,
                                              byte[] certDer) throws Exception {
        java.security.cert.Certificate cert =
                java.security.cert.CertificateFactory.getInstance("X509")
                        .generateCertificate(new ByteArrayInputStream(certDer));
        KeyPair kp = new KeyPair(cert.getPublicKey(), privateKey);
        return buildInternal(templateDir, htmlBytes, appName, packageName,
                kp, CertificateGenerator.fromDer(certDer));
    }

    private static Result buildInternal(File templateDir, byte[] htmlBytes,
                                        String appName, String packageName,
                                        KeyPair keyPair,
                                        CertificateGenerator.Cert cert) throws Exception {
        byte[] manifest = AxmlWriter.build(packageName, appName);
        byte[] arscTemplate = read(templateDir, "resources.arsc");
        byte[] arsc = ArscPatcher.patchPackageName(arscTemplate, packageName);

        List<ApkZipWriter.Entry> content = new ArrayList<>();
        content.add(new ApkZipWriter.Entry("AndroidManifest.xml", manifest));
        content.add(new ApkZipWriter.Entry("resources.arsc", arsc));
        content.add(new ApkZipWriter.Entry("res/layout/activity_main.xml",
                read(templateDir, "res/layout/activity_main.xml")));
        for (String d : ICON_DENSITIES) {
            content.add(new ApkZipWriter.Entry(
                    "res/mipmap-" + d + "-v4/ic_launcher.png",
                    read(templateDir, "res/mipmap-" + d + "-v4/ic_launcher.png")));
        }
        content.add(new ApkZipWriter.Entry("assets/www/index.html", htmlBytes));
        content.add(new ApkZipWriter.Entry("classes.dex",
                read(templateDir, "classes.dex")));

        // Digests are over the final entry bytes (content is unaffected by
        // zip alignment padding, which lives in the extra field).
        Map<String, byte[]> digestInputs = new LinkedHashMap<>();
        for (ApkZipWriter.Entry e : content) digestInputs.put(e.name, e.data);

        JarSigner.SignedFiles signed = JarSigner.sign(digestInputs, keyPair, cert);

        List<ApkZipWriter.Entry> all = new ArrayList<>(content);
        all.add(new ApkZipWriter.Entry("META-INF/MANIFEST.MF", signed.manifest));
        all.add(new ApkZipWriter.Entry("META-INF/CERT.SF", signed.signatureFile));
        all.add(new ApkZipWriter.Entry("META-INF/CERT.RSA", signed.signatureBlock));

        // Assemble the ZIP, then insert the v2 signing block between the
        // entry data and the central directory. v1 alone is not enough:
        // targetSdk 34 requires v2 minimum (apksigner / Android 11+).
        ApkZipWriter.Parts parts = ApkZipWriter.buildParts(all);
        byte[] v2Block = ApkV2Signer.buildBlock(parts, all.size(), keyPair, cert);
        int finalCdOffset = parts.cdOffset + v2Block.length;
        java.io.ByteArrayOutputStream apk = new java.io.ByteArrayOutputStream();
        apk.write(parts.beforeCentralDir);
        apk.write(v2Block);
        apk.write(parts.centralDir);
        apk.write(ApkZipWriter.endOfCentralDirectory(
                all.size(), parts.centralDir.length, finalCdOffset));
        return new Result(apk.toByteArray(), manifest, arsc);
    }

    private static byte[] read(File dir, String rel) throws IOException {
        File f = new File(dir, rel);
        if (!f.isFile()) throw new IOException("missing template component: " + f);
        return Files.readAllBytes(f.toPath());
    }

    /** Convenience overload taking the HTML as a String. */
    public static Result build(File templateDir, String html,
                               String appName, String packageName,
                               KeyPair keyPair) throws Exception {
        return build(templateDir, html.getBytes(StandardCharsets.UTF_8),
                appName, packageName, keyPair);
    }
}
