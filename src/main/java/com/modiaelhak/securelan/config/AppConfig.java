/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;

/**
 * Loads the external {@code config.properties}. Every key can be overridden by an environment
 * variable named {@code SLAN_<KEY>} (dots become underscores), e.g. {@code SLAN_SERVER_PASSWORD}.
 */
public final class AppConfig {

    private final Properties props;
    private final Path source;
    private final boolean fileFound;

    private AppConfig(Properties props, Path source, boolean fileFound) {
        this.props = props;
        this.source = source;
        this.fileFound = fileFound;
    }

    public static AppConfig load(Path file) throws IOException {
        Properties p = new Properties();
        boolean found = Files.isRegularFile(file);
        if (found) {
            try (InputStream in = Files.newInputStream(file)) {
                p.load(in);
            }
        }
        return new AppConfig(p, file, found);
    }

    public boolean isFileFound() {
        return fileFound;
    }

    public Path source() {
        return source;
    }

    public String get(String key, String def) {
        String env = System.getenv("SLAN_" + key.toUpperCase(Locale.ROOT).replace('.', '_'));
        if (env != null && !env.isBlank()) {
            return env.trim();
        }
        String v = props.getProperty(key);
        return (v == null || v.isBlank()) ? def : v.trim();
    }

    public int getInt(String key, int def) {
        String v = get(key, null);
        if (v == null) {
            return def;
        }
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Configuration key '" + key + "' must be an integer, got: " + v);
        }
    }

    public boolean getBoolean(String key, boolean def) {
        String v = get(key, null);
        return v == null ? def : Boolean.parseBoolean(v);
    }
}
