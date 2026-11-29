/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.server;

import com.modiaelhak.securelan.security.CryptoUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Thread-safe, tamper-evident CSV audit trail. Each record carries a chain value:
 * {@code chain = H(previousChain | record)} where H is SHA-256, or HMAC-SHA256 when
 * {@code audit.hmac.key} is configured (recommended: edits then cannot be re-sealed without the key).
 */
public final class AuditLogger {

    public static final String HEADER =
            "timestamp,username,client_ip,action,filename,size_bytes,sha256,status,detail,chain";
    private static final String GENESIS = "0".repeat(64);

    private final Path file;
    private final String hmacKey;
    private String lastChain;

    public AuditLogger(Path file, String hmacKey) throws IOException {
        this.file = file;
        this.hmacKey = hmacKey == null ? "" : hmacKey;
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        if (!Files.exists(file) || Files.size(file) == 0) {
            Files.writeString(file, HEADER + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            lastChain = GENESIS;
        } else {
            String last = null;
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                if (!line.isBlank()) {
                    last = line;
                }
            }
            lastChain = (last == null || last.equals(HEADER)) ? GENESIS : last.substring(last.lastIndexOf(',') + 1);
        }
    }

    public synchronized void log(String username, String ip, String action, String filename, long size,
                                 String sha256, String status, String detail) {
        String ts = DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(OffsetDateTime.now().truncatedTo(ChronoUnit.MILLIS));
        String record = String.join(",", csv(ts), csv(username), csv(ip), csv(action), csv(filename),
                String.valueOf(size), csv(sha256), csv(status), csv(detail));
        String chain = seal(hmacKey, lastChain, record);
        try {
            Files.writeString(file, record + "," + chain + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            lastChain = chain;
        } catch (IOException e) {
            System.err.println("[AUDIT] FAILED TO WRITE AUDIT RECORD: " + e.getMessage());
        }
    }

    public record VerifyResult(boolean ok, long records, long brokenLine, String message) {
    }

    /** Re-computes the whole chain and reports the first inconsistent line, if any. */
    public static VerifyResult verify(Path file, String hmacKey) throws IOException {
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        if (lines.isEmpty() || !lines.get(0).equals(HEADER)) {
            return new VerifyResult(false, 0, 1, "Missing or altered header");
        }
        String prev = GENESIS;
        long count = 0;
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) {
                continue;
            }
            int idx = line.lastIndexOf(',');
            if (idx < 0) {
                return new VerifyResult(false, count, i + 1, "Malformed record");
            }
            String chain = line.substring(idx + 1);
            if (!chain.equals(seal(hmacKey == null ? "" : hmacKey, prev, line.substring(0, idx)))) {
                return new VerifyResult(false, count, i + 1, "Chain mismatch - record altered, removed or reordered");
            }
            prev = chain;
            count++;
        }
        return new VerifyResult(true, count, 0, "Audit log intact");
    }

    private static String seal(String key, String prevChain, String record) {
        String data = prevChain + "|" + record;
        return key.isEmpty() ? CryptoUtils.sha256Hex(data) : CryptoUtils.hmacSha256Hex(key, data);
    }

    private static String csv(String s) {
        if (s == null) {
            return "";
        }
        String t = s.replaceAll("[\\r\\n]+", " ");
        return (t.contains(",") || t.contains("\"")) ? "\"" + t.replace("\"", "\"\"") + "\"" : t;
    }
}
