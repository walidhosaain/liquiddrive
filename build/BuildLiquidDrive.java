import com.htmlapk.core.ApkBuilder;
import com.htmlapk.core.CertificateGenerator;
import java.io.File;
import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.HexFormat;

/**
 * Builds the LiquidDrive APK (com.liquiddrive.app, "LiquidDrive", v1.1)
 * from ~/workspace/liquiddrive/app/index.html using the offline core.
 * The signer identity is persisted under build/signer/ so future
 * versions keep the same certificate and install as updates.
 * Usage: BuildLiquidDrive
 */
public final class BuildLiquidDrive {
    public static void main(String[] args) throws Exception {
        String home = System.getenv("HOME");
        Path root = Path.of(home, "workspace", "liquiddrive");
        Path htmlFile = root.resolve("app/index.html");
        Path outApk = root.resolve("liquiddrive.apk");
        Path signerDir = root.resolve("build/signer");
        Path templateSrc = root.resolve("build/template-assets");
        Path templateDir = root.resolve("build/template");
        Files.createDirectories(signerDir);

        // 1. Fresh copy of the template, with the LiquidDrive icons swapped in.
        deleteTree(templateDir);
        copyTree(templateSrc, templateDir);
        String[] densities = {"mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"};
        for (String d : densities) {
            Path src = root.resolve("build/icons/ic_launcher-" + d + ".png");
            Path dst = templateDir.resolve("res/mipmap-" + d + "-v4/ic_launcher.png");
            Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
        }

        // 2. Signer identity: load or generate once.
        Path privFile = signerDir.resolve("private.pkcs8");
        Path certFile = signerDir.resolve("cert.der");
        PrivateKey priv;
        byte[] certDer;
        if (Files.isRegularFile(privFile) && Files.isRegularFile(certFile)) {
            byte[] pkcs8 = Files.readAllBytes(privFile);
            priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            certDer = Files.readAllBytes(certFile);
            System.out.println("Loaded persisted signer identity.");
        } else {
            KeyPair kp = CertificateGenerator.generateKeyPair();
            CertificateGenerator.Cert cert = CertificateGenerator.selfSignedCertificate(kp);
            priv = kp.getPrivate();
            certDer = cert.der;
            Files.write(privFile, priv.getEncoded());
            Files.write(certFile, certDer);
            System.out.println("Generated new signer identity (saved under build/signer/).");
        }

        // 3. Build.
        byte[] html = Files.readAllBytes(htmlFile);
        ApkBuilder.Result r = ApkBuilder.buildWithCertificate(
                templateDir.toFile(), html, "LiquidDrive", "com.liquiddrive.app", priv, certDer);
        Files.write(outApk, r.apkBytes);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(r.apkBytes));
        System.out.println("Wrote " + outApk + " (" + r.apkBytes.length + " bytes)");
        System.out.println("SHA-256: " + sha);
    }

    private static void deleteTree(Path p) throws Exception {
        if (!Files.exists(p)) return;
        Files.walk(p).sorted(java.util.Comparator.reverseOrder()).forEach(x -> {
            try { Files.delete(x); } catch (Exception e) { throw new RuntimeException(e); }
        });
    }
    private static void copyTree(Path src, Path dst) throws Exception {
        Files.walk(src).forEach(p -> {
            try {
                Path rel = src.relativize(p);
                Path t = dst.resolve(rel.toString());
                if (Files.isDirectory(p)) Files.createDirectories(t);
                else Files.copy(p, t, StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception e) { throw new RuntimeException(e); }
        });
    }
}
