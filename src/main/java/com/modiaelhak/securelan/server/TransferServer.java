/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.server;

import com.modiaelhak.securelan.config.AppConfig;
import com.modiaelhak.securelan.network.LanDiscovery;
import com.modiaelhak.securelan.security.LicenseManager;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/** Multi-threaded TCP server: accept loop, session registry, broadcast fan-out, brute-force lockout. */
public final class TransferServer {

    private static final int MAX_AUTH_FAILURES = 5;
    private static final long LOCKOUT_MS = 60_000;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final LicenseManager license;
    private final AuditLogger audit;
    private final String password;
    private final boolean encrypt;
    private final String serverName;
    private final String bindAddress;
    private final int port;
    private final int discoveryPort;
    private final int beaconIntervalMs;
    private final int handshakeTimeoutMs;
    private final int idleTimeoutMs;
    private final int maxThreads;
    private final Path storageDir;

    private final Map<Long, ClientSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Failure> failures = new HashMap<>();
    private final AtomicLong ids = new AtomicLong();
    private final AtomicBoolean stopped = new AtomicBoolean();
    private final AtomicInteger fanoutIds = new AtomicInteger();
    private final ExecutorService fanout = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "slan-fanout-" + fanoutIds.incrementAndGet());
        t.setDaemon(true);
        return t;
    });

    private volatile boolean running;
    private ServerSocket serverSocket;
    private ThreadPoolExecutor pool;
    private LanDiscovery.Beacon beacon;

    private static final class Failure {
        int count;
        long lockedUntil;
    }

    public TransferServer(AppConfig cfg, LicenseManager license, AuditLogger audit) {
        this.license = license;
        this.audit = audit;
        this.password = cfg.get("server.password", "");
        this.encrypt = cfg.getBoolean("security.encryption.enabled", true);
        if (encrypt && password.length() < 8) {
            throw new IllegalStateException("server.password must be at least 8 characters "
                    + "(set it in config.properties or the SLAN_SERVER_PASSWORD environment variable).");
        }
        if (!encrypt && password.isEmpty()) {
            throw new IllegalStateException("server.password must be set, even when encryption is disabled.");
        }
        this.serverName = cfg.get("server.name", "SecureLAN-Server");
        this.bindAddress = cfg.get("server.bind", "0.0.0.0");
        this.port = cfg.getInt("server.port", 9750);
        this.discoveryPort = cfg.getInt("discovery.port", 9751);
        this.beaconIntervalMs = cfg.getInt("discovery.interval.ms", 3000);
        this.handshakeTimeoutMs = cfg.getInt("server.handshake.timeout.ms", 10_000);
        this.idleTimeoutMs = cfg.getInt("server.idle.timeout.ms", 300_000);
        this.maxThreads = cfg.getInt("server.max.connections", 128);
        this.storageDir = Path.of(cfg.get("server.storage.dir", "received")).toAbsolutePath();
    }

    // ---- accessors for ClientSession ------------------------------------------------------

    LicenseManager license() { return license; }
    AuditLogger audit() { return audit; }
    String password() { return password; }
    boolean encryptionEnabled() { return encrypt; }
    String serverName() { return serverName; }
    Path storageDir() { return storageDir; }
    int handshakeTimeoutMs() { return handshakeTimeoutMs; }
    int idleTimeoutMs() { return idleTimeoutMs; }
    boolean isRunning() { return running; }

    // ---- lifecycle ------------------------------------------------------------------------

    /** Starts the server and blocks in the accept loop until {@link #stop()} is called. */
    public void run() throws IOException {
        Files.createDirectories(storageDir);
        cleanupPartialFiles();

        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new InetSocketAddress(bindAddress, port), 128);

        pool = new ThreadPoolExecutor(0, maxThreads, 60, TimeUnit.SECONDS, new SynchronousQueue<>(), r -> {
            Thread t = new Thread(r, "slan-session-" + ids.get());
            t.setDaemon(true);
            return t;
        });
        beacon = LanDiscovery.startBeacon(serverName, port, license.tier().name(), discoveryPort, beaconIntervalMs);
        running = true;
        Runtime.getRuntime().addShutdownHook(new Thread(this::stop, "slan-shutdown"));

        log("Server \"" + serverName + "\" listening on " + bindAddress + ":" + port
                + (encrypt ? "  [AES-256-GCM encrypted]" : "  [CLEAR TEXT - trusted networks only]"));
        log("Edition : " + license.describe());
        log("License : " + license.statusMessage());
        log("Storage : " + storageDir);
        log("Discovery beacon on UDP " + discoveryPort);
        log("Console : /broadcast <text>  /clients  /status  /quit");
        audit.log("SERVER", "local", "SESSION", "", 0, "", "START", license.describe());

        Thread console = new Thread(this::consoleLoop, "slan-console");
        console.setDaemon(true);
        console.start();

        while (running) {
            Socket s;
            try {
                s = serverSocket.accept();
            } catch (SocketException e) {
                if (!running) {
                    break;
                }
                log("Accept error: " + e.getMessage());
                continue;
            } catch (IOException e) {
                log("Accept error: " + e.getMessage());
                continue;
            }
            String ip = ((InetSocketAddress) s.getRemoteSocketAddress()).getAddress().getHostAddress();
            if (isLockedOut(ip)) {
                closeQuietly(s);
                continue;
            }
            try {
                s.setTcpNoDelay(true);
                s.setKeepAlive(true);
                pool.execute(new ClientSession(this, s, ids.incrementAndGet()));
            } catch (RejectedExecutionException | IOException e) {
                closeQuietly(s);
            }
        }
    }

    public void stop() {
        if (!stopped.compareAndSet(false, true)) {
            return;
        }
        running = false;
        log("Shutting down...");
        audit.log("SERVER", "local", "SESSION", "", 0, "", "STOP", "server stopped");
        closeQuietly(serverSocket);
        if (beacon != null) {
            beacon.close();
        }
        for (ClientSession s : sessions.values()) {
            s.close();
        }
        if (pool != null) {
            pool.shutdownNow();
        }
        fanout.shutdownNow();
    }

    // ---- session registry -----------------------------------------------------------------

    /** Returns null when registered, otherwise the reason the session was refused. */
    synchronized String register(ClientSession s) {
        if (sessions.size() >= license.maxClients()) {
            return "Trial edition allows at most " + LicenseManager.TRIAL_MAX_CLIENTS
                    + " concurrent clients. Upgrade to PRO: dia.elhak@engineer.com";
        }
        sessions.put(s.id(), s);
        return null;
    }

    void unregister(ClientSession s) {
        sessions.remove(s.id());
    }

    int clientCount() {
        return sessions.size();
    }

    /** Delivers an alert to every client except {@code exceptId}; returns the recipient count. */
    int broadcast(long exceptId, String sender, String text) {
        int n = 0;
        for (ClientSession s : sessions.values()) {
            if (s.id() == exceptId) {
                continue;
            }
            n++;
            try {
                fanout.execute(() -> s.deliver(sender, text));
            } catch (RejectedExecutionException ignored) {
                // shutting down
            }
        }
        return n;
    }

    // ---- brute-force protection -----------------------------------------------------------

    private synchronized boolean isLockedOut(String ip) {
        Failure f = failures.get(ip);
        return f != null && f.lockedUntil > System.currentTimeMillis();
    }

    /** Returns true when this failure triggered a lockout. */
    synchronized boolean recordAuthFailure(String ip) {
        long now = System.currentTimeMillis();
        Failure f = failures.computeIfAbsent(ip, k -> new Failure());
        if (f.lockedUntil != 0 && f.lockedUntil <= now) {
            f.count = 0;
            f.lockedUntil = 0;
        }
        f.count++;
        if (f.count >= MAX_AUTH_FAILURES) {
            f.lockedUntil = now + LOCKOUT_MS;
            return true;
        }
        return false;
    }

    synchronized void clearAuthFailures(String ip) {
        failures.remove(ip);
    }

    // ---- console --------------------------------------------------------------------------

    private void consoleLoop() {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(System.in))) {
            String line;
            while (running && (line = r.readLine()) != null) {
                line = line.strip();
                if (line.isEmpty()) {
                    continue;
                }
                if (line.startsWith("/broadcast ")) {
                    String text = line.substring(11).strip();
                    if (text.isEmpty() || text.length() > 4000) {
                        log("Broadcast text must be 1-4000 characters.");
                        continue;
                    }
                    int n = broadcast(-1, "SERVER", text);
                    audit.log("SERVER", "local", "BROADCAST", "", text.length(), "", "OK", "recipients=" + n);
                    log("Broadcast sent to " + n + " client(s).");
                } else if (line.equals("/clients")) {
                    if (sessions.isEmpty()) {
                        log("No clients connected.");
                    }
                    for (ClientSession s : sessions.values()) {
                        log(" - " + s.username() + " @ " + s.ip() + " since " + s.connectedAt());
                    }
                } else if (line.equals("/status")) {
                    log(statusLine());
                } else if (line.equals("/quit")) {
                    stop();
                    return;
                } else {
                    log("Unknown command. Use /broadcast <text>, /clients, /status, /quit");
                }
            }
        } catch (IOException ignored) {
            // stdin closed (service mode) - keep serving
        }
    }

    String statusLine() {
        String maxFile = license.isPro() ? "unlimited" : (LicenseManager.TRIAL_MAX_FILE_BYTES / (1024 * 1024)) + " MB";
        return "server=" + serverName + " edition=" + license.tier() + " clients=" + sessions.size()
                + " encryption=" + (encrypt ? "AES-256-GCM" : "off") + " maxFile=" + maxFile;
    }

    void log(String msg) {
        System.out.println("[" + LocalTime.now().format(TIME) + "] " + msg);
    }

    private void cleanupPartialFiles() {
        try (Stream<Path> walk = Files.walk(storageDir, 2)) {
            walk.filter(p -> {
                String n = p.getFileName().toString();
                return n.startsWith(".incoming-") && n.endsWith(".part");
            }).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best effort
                }
            });
        } catch (IOException ignored) {
            // best effort
        }
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignored) {
                // already closed
            }
        }
    }
}
