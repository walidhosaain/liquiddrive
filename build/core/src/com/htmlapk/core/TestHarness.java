package com.htmlapk.core;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;

/**
 * JVM test harness: runs the full core pipeline on a small test page
 * and writes test-output.apk next to this harness's working directory.
 *
 * Usage: java -Xmx512m com.htmlapk.core.TestHarness [output-apk-path]
 * Defaults: template dir ~/workspace/html-to-apk-offline/template-assets,
 * output ~/workspace/html-to-apk-offline/test-output.apk.
 * App name "Test App", package "com.htmlapk.test_app".
 */
public final class TestHarness {

    public static final String TEST_HTML =
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n"
            + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
            + "<title>Test App</title>\n"
            + "<style>body { font-family: sans-serif; text-align: center; padding: 40px; }</style>\n"
            + "</head>\n<body>\n<h1>Hello from the offline builder</h1>\n"
            + "<p>This APK was assembled and signed in pure Java.</p>\n</body>\n</html>\n";

    private TestHarness() {}

    public static void main(String[] args) throws Exception {
        // NOTE: user.home is /root on this VM while $HOME is /home/hatch;
        // prefer the HOME env var.
        String home = System.getenv("HOME");
        if (home == null || home.isEmpty()) home = System.getProperty("user.home");
        File templateDir = new File(home + "/workspace/html-to-apk-offline/template-assets");
        File out = args.length > 0
                ? new File(args[0])
                : new File(home + "/workspace/html-to-apk-offline/test-output.apk");

        System.out.println("Generating RSA-2048 keypair...");
        KeyPair kp = CertificateGenerator.generateKeyPair();
        System.out.println("Building APK (app=\"Test App\", package=com.htmlapk.test_app)...");
        ApkBuilder.Result result = ApkBuilder.build(
                templateDir, TEST_HTML.getBytes(StandardCharsets.UTF_8),
                "Test App", "com.htmlapk.test_app", kp);
        Files.write(out.toPath(), result.apkBytes);
        System.out.println("Wrote " + out.getAbsolutePath());
        System.out.println("APK size: " + result.apkBytes.length + " bytes");
        System.out.println("Manifest size: " + result.manifestBytes.length + " bytes");
        System.out.println("Patched arsc package: "
                + ArscPatcher.readPackageName(result.arscBytes));
    }
}
