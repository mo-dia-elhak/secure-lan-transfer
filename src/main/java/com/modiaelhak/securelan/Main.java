/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan;

import com.modiaelhak.securelan.admin.LicenseGenerator;
import com.modiaelhak.securelan.client.TransferClient;
import com.modiaelhak.securelan.config.AppConfig;
import com.modiaelhak.securelan.network.LanDiscovery;
import com.modiaelhak.securelan.network.Protocol;
import com.modiaelhak.securelan.security.LicenseManager;
import com.modiaelhak.securelan.server.AuditLogger;
import com.modiaelhak.securelan.server.TransferServer;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Unified CLI entry point: --server, --client, --discover, --verify-audit, --gen-keypair, --gen-license. */
public final class Main {

    public static final String COPYRIGHT =
            "Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.";
    public static final String REPO = "https://github.com/mo-dia-elhak/secure-lan-transfer";

    private Main() {
    }

    public static void main(String[] args) {
        banner();
        List<String> rest = new ArrayList<>(Arrays.asList(args));
        if (rest.isEmpty()) {
            usage();
            System.exit(1);
        }
        String configOpt = option(rest, "--config");
        String mode = rest.remove(0);
        int code;
        try {
            switch (mode) {
                case "--gen-keypair", "--gen-license" -> code = LicenseGenerator.run(mode, rest);
                case "--version" -> {
                    System.out.println("Version " + Protocol.APP_VERSION);
                    code = 0;
                }
                case "--help", "-h" -> {
                    usage();
                    code = 0;
                }
                case "--server", "--client", "--discover", "--verify-audit" -> {
                    AppConfig cfg = AppConfig.load(Path.of(configOpt == null ? "config.properties" : configOpt));
                    if (!cfg.isFileFound()) {
                        System.out.println("Note: " + cfg.source() + " not found - using built-in defaults.");
                    }
                    code = switch (mode) {
                        case "--server" -> runServer(cfg);
                        case "--client" -> runClient(cfg, rest);
                        case "--discover" -> runDiscover(cfg, rest);
                        default -> runVerify(cfg, rest);
                    };
                }
                default -> {
                    System.err.println("Unknown option: " + mode);
                    usage();
                    code = 1;
                }
            }
        } catch (IllegalStateException | IllegalArgumentException e) {
            System.err.println("Configuration error: " + e.getMessage());
            code = 2;
        } catch (IOException e) {
            System.err.println("Error: " + e.getMessage());
            code = 3;
        }
        System.exit(code);
    }

    private static int runServer(AppConfig cfg) throws IOException {
        LicenseManager license = LicenseManager.load(cfg);
        AuditLogger audit = new AuditLogger(Path.of(cfg.get("audit.log.file", "audit.log")),
                cfg.get("audit.hmac.key", ""));
        new TransferServer(cfg, license, audit).run();
        return 0;
    }

    private static int runClient(AppConfig cfg, List<String> args) throws IOException {
        String user = option(args, "--user");
        if (user == null) {
            user = cfg.get("client.username", System.getProperty("user.name", "user").replaceAll("[^A-Za-z0-9._@-]", "_"));
        }
        String password = option(args, "--password");
        if (password == null) {
            password = System.getenv("SLAN_PASSWORD");
        }
        if (password == null) {
            password = cfg.get("client.password", null);
        }

        String host;
        int port = cfg.getInt("server.port", 9750);
        if (!args.isEmpty() && !args.get(0).startsWith("--")) {
            String target = args.get(0);
            int idx = target.lastIndexOf(':');
            if (idx > 0 && !target.endsWith("]")) {
                host = target.substring(0, idx);
                port = Integer.parseInt(target.substring(idx + 1));
            } else {
                host = target;
            }
            host = host.replace("[", "").replace("]", "");
        } else {
            System.out.println("No host given - discovering servers (3s)...");
            List<LanDiscovery.ServerInfo> found = LanDiscovery.discover(cfg.getInt("discovery.port", 9751), 3000);
            TransferClient.printServers(found);
            if (found.isEmpty()) {
                System.out.println("Specify one manually: --client <host:port>");
                return 1;
            }
            int choice = 1;
            if (found.size() > 1) {
                System.out.print("Select server number: ");
                String line = new BufferedReader(new InputStreamReader(System.in)).readLine();
                try {
                    choice = Integer.parseInt(line == null ? "" : line.strip());
                } catch (NumberFormatException e) {
                    choice = 0;
                }
                if (choice < 1 || choice > found.size()) {
                    System.err.println("Invalid selection.");
                    return 1;
                }
            }
            host = found.get(choice - 1).host();
            port = found.get(choice - 1).port();
        }

        if (password == null) {
            Console console = System.console();
            if (console != null) {
                password = new String(console.readPassword("Password for %s@%s:%d: ", user, host, port));
            } else {
                System.out.print("Password: ");
                password = new BufferedReader(new InputStreamReader(System.in)).readLine();
            }
        }
        try (TransferClient client = new TransferClient(cfg, host, port, user, password)) {
            client.connect();
            client.runInteractive();
        }
        return 0;
    }

    private static int runDiscover(AppConfig cfg, List<String> args) throws IOException {
        String t = option(args, "--timeout");
        int timeout = t == null ? 3000 : Integer.parseInt(t);
        System.out.println("Listening for SecureLAN servers (" + timeout + " ms)...");
        TransferClient.printServers(LanDiscovery.discover(cfg.getInt("discovery.port", 9751), timeout));
        return 0;
    }

    private static int runVerify(AppConfig cfg, List<String> args) throws IOException {
        Path file = Path.of(args.isEmpty() ? cfg.get("audit.log.file", "audit.log") : args.get(0));
        AuditLogger.VerifyResult r = AuditLogger.verify(file, cfg.get("audit.hmac.key", ""));
        if (r.ok()) {
            System.out.println("OK: " + r.message() + " (" + r.records() + " records verified)");
            return 0;
        }
        System.out.println("TAMPERING DETECTED at line " + r.brokenLine() + ": " + r.message());
        return 4;
    }

    private static String option(List<String> args, String name) {
        int i = args.indexOf(name);
        if (i < 0) {
            return null;
        }
        if (i + 1 >= args.size()) {
            throw new IllegalArgumentException(name + " needs a value");
        }
        String v = args.get(i + 1);
        args.remove(i + 1);
        args.remove(i);
        return v;
    }

    private static void banner() {
        System.out.println("==============================================================================");
        System.out.println(" SecureLAN Transfer v" + Protocol.APP_VERSION + " - Enterprise LAN File & Instant Alert System");
        System.out.println(" " + COPYRIGHT);
        System.out.println(" " + REPO);
        System.out.println("==============================================================================");
    }

    private static void usage() {
        System.out.println("""
                Usage: java -jar secure-lan-transfer.jar <mode> [options] [--config FILE]

                  --server                         Start the server (reads config.properties)
                  --client [host:port]             Connect (omit host to auto-discover)
                        [--user NAME] [--password PW]   (or env SLAN_PASSWORD, or prompt)
                  --discover [--timeout MS]        List SecureLAN servers on the LAN
                  --verify-audit [FILE]            Verify the tamper-evident audit log chain
                  --gen-keypair [--out DIR]        (vendor) create license signing key pair
                  --gen-license --private-key FILE --customer NAME
                        [--tier PRO|ENTERPRISE] [--serial N] [--expires YYYY-MM-DD]
                  --version | --help""");
    }
}
