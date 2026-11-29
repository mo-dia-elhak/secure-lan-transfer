/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.client;

import com.modiaelhak.securelan.config.AppConfig;
import com.modiaelhak.securelan.network.LanDiscovery;
import com.modiaelhak.securelan.network.Protocol;
import com.modiaelhak.securelan.security.CryptoUtils;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Interactive CLI client: /send, /msg, /discover, /status, /help, /quit. */
public final class TransferClient implements Closeable {

    private final AppConfig cfg;
    private final String host;
    private final int port;
    private final String username;
    private final String password;

    private Socket socket;
    private Protocol.Channel channel;
    private volatile boolean connected;
    private final BlockingQueue<Protocol.Frame> responses = new LinkedBlockingQueue<>();
    private ScheduledExecutorService keepAlive;
    private String serverName = "?";
    private String serverTier = "?";

    public TransferClient(AppConfig cfg, String host, int port, String username, String password) {
        this.cfg = cfg;
        this.host = host;
        this.port = port;
        this.username = username;
        this.password = password;
    }

    public void connect() throws IOException {
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), cfg.getInt("client.connect.timeout.ms", 5000));
        socket.setTcpNoDelay(true);
        socket.setKeepAlive(true);
        socket.setSoTimeout(cfg.getInt("client.handshake.timeout.ms", 15_000));
        try {
            channel = Protocol.clientHandshake(socket, password);
            String proof = channel.isEncrypted() ? "" : CryptoUtils.sha256Hex(password == null ? "" : password);
            channel.send(Protocol.AUTH, Protocol.pack(username, proof, Protocol.APP_VERSION));
            Protocol.Frame f = channel.receive();
            if (f.type() == Protocol.ERR) {
                throw new IOException("Server refused the connection: " + f.text());
            }
            if (f.type() != Protocol.AUTH_OK) {
                throw new Protocol.ProtocolException("Unexpected handshake reply");
            }
            DataInputStream d = Protocol.reader(f.body());
            serverName = d.readUTF();
            serverTier = d.readUTF();
        } catch (Protocol.AuthException | EOFException | SocketException e) {
            close();
            throw new IOException("Authentication failed (wrong password, IP locked out, or server full): "
                    + e.getMessage());
        } catch (IOException e) {
            close();
            throw e;
        }
        socket.setSoTimeout(0);
        connected = true;

        Thread reader = new Thread(this::readLoop, "slan-client-reader");
        reader.setDaemon(true);
        reader.start();
        keepAlive = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "slan-keepalive");
            t.setDaemon(true);
            return t;
        });
        keepAlive.scheduleAtFixedRate(() -> {
            try {
                if (connected) {
                    channel.send(Protocol.PING, new byte[0]);
                }
            } catch (IOException e) {
                connected = false;
            }
        }, 60, 60, TimeUnit.SECONDS);
    }

    private void readLoop() {
        try {
            while (connected) {
                Protocol.Frame f = channel.receive();
                switch (f.type()) {
                    case Protocol.BROADCAST -> {
                        DataInputStream d = Protocol.reader(f.body());
                        String sender = d.readUTF();
                        String text = d.readUTF();
                        System.out.println("\n*** ALERT from " + sender + ": " + text);
                        System.out.print("slan> ");
                    }
                    case Protocol.PONG -> { }
                    default -> responses.offer(f);
                }
            }
        } catch (IOException e) {
            if (connected) {
                System.out.println("\n[!] Connection lost: " + e.getMessage() + " (press Enter to exit)");
            }
        } finally {
            connected = false;
            responses.offer(new Protocol.Frame(Protocol.ERR, "Connection closed".getBytes(StandardCharsets.UTF_8)));
        }
    }

    private Protocol.Frame awaitResponse(long timeoutMs) throws IOException {
        try {
            Protocol.Frame f = responses.poll(timeoutMs, TimeUnit.MILLISECONDS);
            if (f == null) {
                throw new IOException("Timed out waiting for the server");
            }
            return f;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted");
        }
    }

    // ---- commands -------------------------------------------------------------------------

    public void sendMessage(String text) throws IOException {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        if (data.length == 0 || data.length > 4096) {
            System.out.println("Message must be 1-4096 bytes.");
            return;
        }
        channel.send(Protocol.MSG, data);
        Protocol.Frame r = awaitResponse(15_000);
        System.out.println(r.type() == Protocol.ACK ? "OK: " + r.text() : "Rejected: " + r.text());
    }

    public void sendFile(Path path) throws IOException {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
            System.out.println("Not a readable file: " + path);
            return;
        }
        long size = Files.size(path);
        System.out.println("Hashing " + path.getFileName() + " (" + human(size) + ")...");
        String sha = CryptoUtils.sha256Hex(path);

        channel.send(Protocol.FILE_META, Protocol.pack(path.getFileName().toString(), size, sha));
        Protocol.Frame ready = awaitResponse(30_000);
        if (ready.type() != Protocol.ACK) {
            System.out.println("Rejected: " + ready.text());
            return;
        }

        long start = System.nanoTime();
        long lastPrint = 0;
        long sent = 0;
        byte[] buf = new byte[Protocol.CHUNK_SIZE];
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(path), Protocol.CHUNK_SIZE))) {
            int n;
            while (sent < size && (n = in.read(buf, 0, (int) Math.min(buf.length, size - sent))) > 0) {
                channel.send(Protocol.FILE_CHUNK, buf, 0, n);
                sent += n;
                long now = System.nanoTime();
                if (now - lastPrint > 250_000_000L) {
                    lastPrint = now;
                    System.out.printf("\r  sending... %3d%%  %s / %s", size == 0 ? 100 : sent * 100 / size,
                            human(sent), human(size));
                }
            }
        }
        channel.send(Protocol.FILE_END, new byte[0]);
        Protocol.Frame done = awaitResponse(120_000);
        double secs = Math.max((System.nanoTime() - start) / 1e9, 0.001);
        System.out.println();
        if (done.type() == Protocol.ACK) {
            System.out.printf("Transfer complete in %.1fs (%s/s). Server: %s%n", secs,
                    human((long) (sent / secs)), done.text());
        } else {
            System.out.println("Transfer FAILED: " + done.text());
        }
    }

    public void status() throws IOException {
        channel.send(Protocol.STATUS, new byte[0]);
        Protocol.Frame r = awaitResponse(15_000);
        System.out.println("Server : " + serverName + " @ " + host + ":" + port + " (" + serverTier + ")");
        System.out.println("Status : " + r.text());
        System.out.println("User   : " + username + (channel.isEncrypted() ? "  [AES-256-GCM]" : "  [CLEAR]"));
    }

    public void runInteractive() {
        System.out.println("Connected to \"" + serverName + "\" (" + serverTier + " edition) as " + username
                + (channel.isEncrypted() ? " [encrypted]" : " [CLEAR TEXT]"));
        System.out.println("Commands: /send <path>  /msg <text>  /discover  /status  /help  /quit");
        BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
        try {
            while (connected) {
                System.out.print("slan> ");
                String line = console.readLine();
                if (line == null) {
                    break;
                }
                line = line.strip();
                if (line.isEmpty()) {
                    continue;
                }
                if (!connected) {
                    break;
                }
                String cmd = line.contains(" ") ? line.substring(0, line.indexOf(' ')) : line;
                String arg = line.length() > cmd.length() ? line.substring(cmd.length()).strip() : "";
                try {
                    switch (cmd.toLowerCase(Locale.ROOT)) {
                        case "/send" -> {
                            if (arg.isEmpty()) {
                                System.out.println("Usage: /send <path>");
                            } else {
                                sendFile(Path.of(stripQuotes(arg)));
                            }
                        }
                        case "/msg" -> {
                            if (arg.isEmpty()) {
                                System.out.println("Usage: /msg <text>");
                            } else {
                                sendMessage(arg);
                            }
                        }
                        case "/discover" -> discover();
                        case "/status" -> status();
                        case "/help" -> System.out.println(
                                "/send <path>  send a file\n/msg <text>  broadcast an alert to all clients\n"
                                        + "/discover     find SecureLAN servers on this network\n"
                                        + "/status       show connection and server status\n/quit         disconnect");
                        case "/quit", "/exit" -> {
                            try {
                                channel.send(Protocol.BYE, new byte[0]);
                            } catch (IOException ignored) {
                                // already disconnected
                            }
                            return;
                        }
                        default -> System.out.println("Unknown command. Type /help");
                    }
                } catch (IOException e) {
                    System.out.println("Error: " + e.getMessage());
                    if (!connected) {
                        break;
                    }
                } catch (RuntimeException e) {
                    System.out.println("Invalid input: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.out.println("Console error: " + e.getMessage());
        }
        System.out.println("Disconnected.");
    }

    private void discover() throws IOException {
        System.out.println("Listening for servers (3s)...");
        printServers(LanDiscovery.discover(cfg.getInt("discovery.port", 9751), 3000));
    }

    public static void printServers(List<LanDiscovery.ServerInfo> servers) {
        if (servers.isEmpty()) {
            System.out.println("No SecureLAN servers found.");
            return;
        }
        for (int i = 0; i < servers.size(); i++) {
            LanDiscovery.ServerInfo s = servers.get(i);
            System.out.printf("  [%d] %-24s %-22s %s v%s%n", i + 1, s.name(), s.address(), s.tier(), s.version());
        }
    }

    private static String stripQuotes(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    static String human(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double v = bytes;
        int i = -1;
        while (v >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return String.format(Locale.ROOT, "%.1f %s", v, units[i]);
    }

    @Override
    public void close() {
        connected = false;
        if (keepAlive != null) {
            keepAlive.shutdownNow();
        }
        if (channel != null) {
            channel.close();
        } else if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // already closed
            }
        }
    }
}
