/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.admin;

import com.modiaelhak.securelan.security.LicenseManager;
import com.modiaelhak.securelan.security.LicenseManager.Tier;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.LocalDate;
import java.util.Base64;
import java.util.List;

/**
 * VENDOR / ADMIN TOOL. Generates the Ed25519 signing key pair and issues customer license keys.
 * Useless without the private key, which must never be committed or shipped to customers.
 *
 * <pre>
 *   --gen-keypair [--out DIR]
 *   --gen-license --private-key FILE --customer "Name" [--tier PRO|ENTERPRISE] [--serial N] [--expires YYYY-MM-DD]
 * </pre>
 */
public final class LicenseGenerator {

    private LicenseGenerator() {
    }

    public static int run(String mode, List<String> args) {
        try {
            return switch (mode) {
                case "--gen-keypair" -> genKeyPair(opt(args, "--out", "."));
                case "--gen-license" -> genLicense(args);
                default -> {
                    System.err.println("Unknown admin command: " + mode);
                    yield 1;
                }
            };
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Failed: " + e.getMessage());
            return 2;
        }
    }

    private static int genKeyPair(String outDir) throws IOException, GeneralSecurityException {
        Path dir = Path.of(outDir);
        Files.createDirectories(dir);
        Path priv = dir.resolve("license-private.key");
        Path pub = dir.resolve("license-public.key");
        if (Files.exists(priv)) {
            throw new IllegalArgumentException(priv + " already exists - refusing to overwrite your signing key.");
        }
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.writeString(priv, Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(kp.getPrivate().getEncoded()) + "\n", StandardCharsets.US_ASCII);
        Files.writeString(pub, Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(kp.getPublic().getEncoded()) + "\n", StandardCharsets.US_ASCII);
        try {
            Files.setPosixFilePermissions(priv, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX file system (Windows): restrict access manually
        }
        System.out.println("Private key (KEEP OFFLINE, NEVER COMMIT): " + priv.toAbsolutePath());
        System.out.println("Public key  (copy to src/main/resources/license-public.key and rebuild): "
                + pub.toAbsolutePath());
        return 0;
    }

    private static int genLicense(List<String> args) throws IOException, GeneralSecurityException {
        String keyFile = opt(args, "--private-key", null);
        String customer = opt(args, "--customer", null);
        if (keyFile == null || customer == null) {
            throw new IllegalArgumentException("--private-key FILE and --customer \"Name\" are required.");
        }
        Tier tier = Tier.valueOf(opt(args, "--tier", "PRO").toUpperCase());
        if (tier == Tier.TRIAL) {
            throw new IllegalArgumentException("--tier must be PRO or ENTERPRISE.");
        }
        String expiresArg = opt(args, "--expires", null);
        LocalDate expires = expiresArg == null ? null : LocalDate.parse(expiresArg);
        int serial = Integer.parseInt(opt(args, "--serial",
                String.valueOf((int) (System.currentTimeMillis() / 1000L % Integer.MAX_VALUE))));
        if (serial <= 0) {
            throw new IllegalArgumentException("--serial must be positive.");
        }

        String b64 = Files.readString(Path.of(keyFile), StandardCharsets.US_ASCII).replaceAll("\\s", "");
        PrivateKey pk = KeyFactory.getInstance("Ed25519")
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64)));

        String key = LicenseManager.issue(pk, tier, serial, expires);
        LicenseManager check = LicenseManager.validate(key);
        if (!check.isPro()) {
            throw new IllegalArgumentException("Generated key failed self-verification. Is license-public.key "
                    + "in src/main/resources the match for this private key? (" + check.statusMessage() + ")");
        }
        System.out.println("Customer   : " + customer);
        System.out.println("License ID : " + check.licenseId());
        System.out.println("Tier       : " + tier + (expires == null ? " (perpetual)" : " (until " + expires + ")"));
        System.out.println();
        System.out.println("LICENSE KEY (send to customer, save as license.key):");
        System.out.println(key);

        String record = String.join(",", LocalDate.now().toString(), csv(customer), String.valueOf(serial),
                tier.name(), expires == null ? "perpetual" : expires.toString(), check.licenseId()) + "\n";
        Files.writeString(Path.of("issued-licenses.csv"), record, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        System.out.println();
        System.out.println("Recorded in issued-licenses.csv");
        return 0;
    }

    private static String csv(String s) {
        String t = s.replaceAll("[\\r\\n]+", " ");
        return (t.contains(",") || t.contains("\"")) ? "\"" + t.replace("\"", "\"\"") + "\"" : t;
    }

    private static String opt(List<String> args, String name, String def) {
        int i = args.indexOf(name);
        if (i < 0) {
            return def;
        }
        if (i + 1 >= args.size()) {
            throw new IllegalArgumentException(name + " needs a value.");
        }
        return args.get(i + 1);
    }
}
