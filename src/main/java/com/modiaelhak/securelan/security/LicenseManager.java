/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.security;

import com.modiaelhak.securelan.config.AppConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;

/**
 * Offline license validation and feature gating.
 *
 * <p>Licenses are Ed25519-signed. The vendor keeps the private key offline; only the public key
 * ({@code /license-public.key}) ships inside the application, so keys cannot be forged from the
 * distributed code. Key format: {@code SLAN-PRO-XXXXX-XXXXX-...} or {@code SLAN-ENT-...}
 * (payload + signature, Base32 encoded). Every license also has a short human-friendly
 * License ID such as {@code SLAN-PRO-ABCD-EFGH-IJKL} for support and invoices.
 */
public final class LicenseManager {

    public enum Tier { TRIAL, PRO, ENTERPRISE }

    public static final long TRIAL_MAX_FILE_BYTES = 25L * 1024 * 1024;
    public static final int TRIAL_MAX_CLIENTS = 3;

    private static final String PUBLIC_KEY_RESOURCE = "/license-public.key";
    private static final int PAYLOAD_LEN = 10;
    private static final int SIGNATURE_LEN = 64;
    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private final Tier tier;
    private final String licenseId;
    private final LocalDate expiry;
    private final String statusMessage;

    private LicenseManager(Tier tier, String licenseId, LocalDate expiry, String statusMessage) {
        this.tier = tier;
        this.licenseId = licenseId;
        this.expiry = expiry;
        this.statusMessage = statusMessage;
    }

    /** Reads the key from env SLAN_LICENSE_KEY or the file named by {@code license.file}. */
    public static LicenseManager load(AppConfig cfg) {
        String envKey = System.getenv("SLAN_LICENSE_KEY");
        if (envKey != null && !envKey.isBlank()) {
            return validate(envKey);
        }
        Path file = Path.of(cfg.get("license.file", "license.key"));
        if (!Files.isRegularFile(file)) {
            return trial("No license file found (" + file + ") - running in TRIAL mode.");
        }
        try {
            return validate(Files.readString(file, StandardCharsets.UTF_8));
        } catch (IOException e) {
            return trial("Could not read license file: " + e.getMessage());
        }
    }

    public static LicenseManager validate(String key) {
        try {
            String s = key == null ? "" : key.trim().toUpperCase(Locale.ROOT).replaceAll("\\s", "");
            Tier prefixTier;
            String prefix;
            if (s.startsWith("SLAN-PRO-")) {
                prefixTier = Tier.PRO;
                prefix = "SLAN-PRO-";
            } else if (s.startsWith("SLAN-ENT-")) {
                prefixTier = Tier.ENTERPRISE;
                prefix = "SLAN-ENT-";
            } else {
                return trial("License key has an unknown format - running in TRIAL mode.");
            }
            byte[] raw = base32Decode(s.substring(prefix.length()).replace("-", ""));
            if (raw.length != PAYLOAD_LEN + SIGNATURE_LEN) {
                return trial("License key is malformed - running in TRIAL mode.");
            }
            byte[] payload = Arrays.copyOfRange(raw, 0, PAYLOAD_LEN);
            byte[] sig = Arrays.copyOfRange(raw, PAYLOAD_LEN, raw.length);

            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey());
            verifier.update(payload);
            if (!verifier.verify(sig)) {
                return trial("License signature is invalid - running in TRIAL mode.");
            }
            ByteBuffer bb = ByteBuffer.wrap(payload);
            int version = bb.get();
            int tierCode = bb.get();
            bb.getInt(); // serial (informational, covered by the signature)
            int expiryDay = bb.getInt();
            Tier signedTier = tierCode == 1 ? Tier.PRO : tierCode == 2 ? Tier.ENTERPRISE : null;
            if (version != 1 || signedTier == null || signedTier != prefixTier) {
                return trial("License key payload is inconsistent - running in TRIAL mode.");
            }
            LocalDate exp = expiryDay == 0 ? null : LocalDate.ofEpochDay(expiryDay);
            if (exp != null && exp.isBefore(LocalDate.now())) {
                return trial("License expired on " + exp + " - running in TRIAL mode.");
            }
            String id = licenseId(prefixTier, raw);
            return new LicenseManager(signedTier, id, exp, "License " + id + " verified.");
        } catch (IllegalArgumentException e) {
            return trial("License key is malformed - running in TRIAL mode.");
        } catch (GeneralSecurityException | IOException e) {
            return trial("License verification unavailable (" + e.getMessage() + ") - running in TRIAL mode.");
        }
    }

    /** Issues a license key. Used by the vendor-side generator; requires the private signing key. */
    public static String issue(PrivateKey privateKey, Tier tier, int serial, LocalDate expiry)
            throws GeneralSecurityException {
        if (tier == Tier.TRIAL) {
            throw new IllegalArgumentException("TRIAL licenses are not issued");
        }
        ByteBuffer bb = ByteBuffer.allocate(PAYLOAD_LEN);
        bb.put((byte) 1);
        bb.put((byte) (tier == Tier.PRO ? 1 : 2));
        bb.putInt(serial);
        bb.putInt(expiry == null ? 0 : (int) expiry.toEpochDay());
        byte[] payload = bb.array();

        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(payload);
        byte[] sig = signer.sign();

        byte[] raw = new byte[payload.length + sig.length];
        System.arraycopy(payload, 0, raw, 0, payload.length);
        System.arraycopy(sig, 0, raw, payload.length, sig.length);

        String body = base32Encode(raw);
        StringBuilder sb = new StringBuilder(tier == Tier.PRO ? "SLAN-PRO" : "SLAN-ENT");
        for (int i = 0; i < body.length(); i += 5) {
            sb.append('-').append(body, i, Math.min(body.length(), i + 5));
        }
        return sb.toString();
    }

    /** Short, human-friendly identifier derived from the key, format SLAN-PRO-XXXX-XXXX-XXXX. */
    public static String licenseId(Tier tier, byte[] raw) {
        String h = base32Encode(CryptoUtils.sha256().digest(raw)).substring(0, 12);
        return "SLAN-" + (tier == Tier.PRO ? "PRO" : "ENT") + "-" + h.substring(0, 4) + "-"
                + h.substring(4, 8) + "-" + h.substring(8, 12);
    }

    public static String licenseIdOfKey(String key) {
        LicenseManager m = validate(key);
        return m.licenseId;
    }

    private static LicenseManager trial(String message) {
        return new LicenseManager(Tier.TRIAL, "TRIAL", null, message);
    }

    private static PublicKey publicKey() throws IOException, GeneralSecurityException {
        try (InputStream in = LicenseManager.class.getResourceAsStream(PUBLIC_KEY_RESOURCE)) {
            if (in == null) {
                throw new IOException("public key resource missing");
            }
            String b64 = new String(in.readAllBytes(), StandardCharsets.US_ASCII).replaceAll("\\s", "");
            return KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
        }
    }

    // ---- feature gating -------------------------------------------------------------------

    public Tier tier() {
        return tier;
    }

    public boolean isPro() {
        return tier != Tier.TRIAL;
    }

    public long maxFileSizeBytes() {
        return isPro() ? Long.MAX_VALUE : TRIAL_MAX_FILE_BYTES;
    }

    public int maxClients() {
        return isPro() ? Integer.MAX_VALUE : TRIAL_MAX_CLIENTS;
    }

    public String licenseId() {
        return licenseId;
    }

    public String statusMessage() {
        return statusMessage;
    }

    public String describe() {
        if (!isPro()) {
            return "TRIAL (max file 25 MB, max " + TRIAL_MAX_CLIENTS + " concurrent clients)";
        }
        return tier + " (" + licenseId + (expiry == null ? ", perpetual" : ", valid until " + expiry) + ")";
    }

    // ---- Base32 (RFC 4648 alphabet, no padding) -------------------------------------------

    static String base32Encode(byte[] data) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                out.append(B32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            out.append(B32.charAt((buffer << (5 - bits)) & 31));
        }
        return out.toString();
    }

    static byte[] base32Decode(String s) {
        int buffer = 0;
        int bits = 0;
        byte[] out = new byte[s.length() * 5 / 8];
        int idx = 0;
        for (int i = 0; i < s.length(); i++) {
            int v = B32.indexOf(s.charAt(i));
            if (v < 0) {
                throw new IllegalArgumentException("invalid base32 character");
            }
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out[idx++] = (byte) ((buffer >> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out;
    }
}
