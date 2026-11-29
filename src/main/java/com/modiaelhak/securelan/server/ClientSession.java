/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.server;

import com.modiaelhak.securelan.network.Protocol;
import com.modiaelhak.securelan.security.CryptoUtils;

import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UTFDataFormatException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Locale;

/** Handles one client connection: authentication, messages, and streamed file receipt. */
public final class ClientSession implements Runnable {

    private static final int MAX_MESSAGE_BYTES = 4096;
    private static final long DISK_SAFETY_MARGIN = 64L * 1024 * 1024;

    private final TransferServer server;
    private final Socket socket;
    private final long id;
    private final String ip;
    private final Instant connectedAt = Instant.now();
    private volatile Protocol.Channel channel;
    private volatile String username = "unknown";
    private volatile boolean registered;

    ClientSession(TransferServer server, Socket socket, long id) {
        this.server = server;
        this.socket = socket;
        this.id = id;
        this.ip = ((InetSocketAddress) socket.getRemoteSocketAddress()).getAddress().getHostAddress();
    }

    long id() { return id; }
    String username() { return username; }
    String ip() { return ip; }
    Instant connectedAt() { return connectedAt; }

    void deliver(String sender, String text) {
        Protocol.Channel ch = channel;
        if (ch == null || !registered) {
            return;
        }
        try {
            ch.send(Protocol.BROADCAST, Protocol.pack(sender, text));
        } catch (IOException e) {
            close();
        }
    }

    void close() {
        try {
            socket.close();
        } catch (IOException ignored) {
            // already closed
        }
    }

    @Override
    public void run() {
        AuditLogger audit = server.audit();
        try {
            socket.setSoTimeout(server.handshakeTimeoutMs());
            channel = Protocol.serverHandshake(socket, server.password(), server.encryptionEnabled());
            if (!authenticate()) {
                return;
            }
            socket.setSoTimeout(server.idleTimeoutMs());
            commandLoop();
            audit.log(username, ip, "SESSION", "", 0, "", "LOGOUT", "client disconnected normally");
        } catch (SocketTimeoutException e) {
            if (registered) {
                audit.log(username, ip, "SESSION", "", 0, "", "TIMEOUT", "idle or stalled connection closed");
            } else {
                server.log("Handshake timeout from " + ip);
            }
        } catch (EOFException e) {
            if (registered) {
                audit.log(username, ip, "SESSION", "", 0, "", "DROPPED", "connection closed by client");
            }
        } catch (IOException e) {
            if (registered) {
                audit.log(username, ip, "SESSION", "", 0, "", "ERROR", String.valueOf(e.getMessage()));
            } else {
                server.log("Rejected connection from " + ip + ": " + e.getMessage());
            }
        } catch (RuntimeException e) {
            server.log("Unexpected error in session for " + username + "@" + ip + ": " + e);
            if (registered) {
                audit.log(username, ip, "SESSION", "", 0, "", "ERROR", "internal error: " + e.getClass().getSimpleName());
            }
        } finally {
            if (registered) {
                server.unregister(this);
            }
            close();
        }
    }

    // ---- authentication -------------------------------------------------------------------

    private boolean authenticate() throws IOException {
        AuditLogger audit = server.audit();
        String user;
        try {
            Protocol.Frame f = channel.receive();
            if (f.type() != Protocol.AUTH) {
                throw new Protocol.ProtocolException("First frame was not AUTH");
            }
            DataInputStream d = Protocol.reader(f.body());
            String rawUser = d.readUTF();
            String proof = d.readUTF();
            d.readUTF(); // client version (informational)
            user = sanitizeUsername(rawUser);
            if (user == null) {
                return failAuth("unknown", "invalid username");
            }
            if (!server.encryptionEnabled()
                    && !CryptoUtils.constantTimeEquals(proof, CryptoUtils.sha256Hex(server.password()))) {
                return failAuth(user, "wrong password");
            }
        } catch (Protocol.AuthException e) {
            return failAuth("unknown", "wrong password or tampered handshake");
        } catch (Protocol.ProtocolException | UTFDataFormatException e) {
            return failAuth("unknown", "malformed authentication: " + e.getMessage());
        }

        username = user;
        String reject = server.register(this);
        if (reject != null) {
            channel.send(Protocol.ERR, reject.getBytes(StandardCharsets.UTF_8));
            audit.log(user, ip, "SESSION", "", 0, "", "REJECTED", reject);
            return false;
        }
        registered = true;
        server.clearAuthFailures(ip);
        channel.send(Protocol.AUTH_OK, Protocol.pack(server.serverName(), server.license().tier().name(),
                Protocol.APP_VERSION));
        audit.log(user, ip, "SESSION", "", 0, "", "LOGIN",
                server.encryptionEnabled() ? "AES-256-GCM" : "CLEAR");
        server.log("Client connected: " + user + "@" + ip);
        return true;
    }

    private boolean failAuth(String user, String reason) throws IOException {
        boolean locked = server.recordAuthFailure(ip);
        server.audit().log(user, ip, "AUTH_FAIL", "", 0, "", "DENIED",
                reason + (locked ? " - IP locked out for 60s" : ""));
        server.log("Authentication failed from " + ip + " (" + reason + ")" + (locked ? " - locked out" : ""));
        try {
            channel.send(Protocol.ERR, "Authentication failed".getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // client may already be gone
        }
        return false;
    }

    static String sanitizeUsername(String raw) {
        return (raw != null && raw.matches("[A-Za-z0-9_@][A-Za-z0-9._@-]{0,31}")) ? raw : null;
    }

    // ---- command loop ---------------------------------------------------------------------

    private void commandLoop() throws IOException {
        while (server.isRunning()) {
            Protocol.Frame f = channel.receive();
            switch (f.type()) {
                case Protocol.MSG -> handleMessage(f.body());
                case Protocol.FILE_META -> receiveFile(f.body());
                case Protocol.PING -> channel.send(Protocol.PONG, new byte[0]);
                case Protocol.STATUS -> channel.send(Protocol.ACK, server.statusLine().getBytes(StandardCharsets.UTF_8));
                case Protocol.BYE -> {
                    return;
                }
                default -> sendError("Unexpected frame type " + f.type());
            }
        }
    }

    private void handleMessage(byte[] body) throws IOException {
        if (body.length == 0 || body.length > MAX_MESSAGE_BYTES) {
            sendError("Message must be 1-" + MAX_MESSAGE_BYTES + " bytes");
            return;
        }
        String text = new String(body, StandardCharsets.UTF_8);
        int recipients = server.broadcast(id, username, text);
        server.audit().log(username, ip, "BROADCAST", "", body.length, "", "OK", "recipients=" + recipients);
        server.log("[ALERT] " + username + "@" + ip + ": " + text);
        channel.send(Protocol.ACK, ("Delivered to " + recipients + " client(s)").getBytes(StandardCharsets.UTF_8));
    }

    // ---- file receipt ---------------------------------------------------------------------

    private void receiveFile(byte[] body) throws IOException {
        AuditLogger audit = server.audit();
        DataInputStream d = Protocol.reader(body);
        String rawName;
        long size;
        String expected;
        try {
            rawName = d.readUTF();
            size = d.readLong();
            expected = d.readUTF().toLowerCase(Locale.ROOT);
        } catch (IOException e) {
            sendError("Malformed FILE_META");
            audit.log(username, ip, "FILE_TRANSFER", "", 0, "", "REJECTED_INVALID", "malformed metadata");
            return;
        }
        String name = sanitizeFileName(rawName);
        if (name == null || size < 0 || !expected.matches("[0-9a-f]{64}")) {
            sendError("Invalid file name, size or checksum");
            audit.log(username, ip, "FILE_TRANSFER", String.valueOf(rawName), Math.max(size, 0), "",
                    "REJECTED_INVALID", "invalid metadata");
            return;
        }
        if (size > server.license().maxFileSizeBytes()) {
            String msg = "Trial edition limit: files larger than "
                    + (com.modiaelhak.securelan.security.LicenseManager.TRIAL_MAX_FILE_BYTES / (1024 * 1024))
                    + " MB require a PRO license (dia.elhak@engineer.com)";
            sendError(msg);
            audit.log(username, ip, "FILE_TRANSFER", name, size, expected, "REJECTED_TRIAL_LIMIT", msg);
            return;
        }

        Path userDir = server.storageDir().resolve(username).normalize();
        Files.createDirectories(userDir);
        if (userDir.toFile().getUsableSpace() < size + DISK_SAFETY_MARGIN) {
            sendError("Insufficient disk space on server");
            audit.log(username, ip, "FILE_TRANSFER", name, size, expected, "REJECTED_NO_SPACE", "disk full");
            return;
        }

        Path temp = Files.createTempFile(userDir, ".incoming-", ".part");
        MessageDigest md = CryptoUtils.sha256();
        long received = 0;
        try (OutputStream os = new BufferedOutputStream(Files.newOutputStream(temp), Protocol.CHUNK_SIZE)) {
            channel.send(Protocol.ACK, "READY".getBytes(StandardCharsets.UTF_8));
            while (true) {
                Protocol.Frame f = channel.receive();
                if (f.type() == Protocol.FILE_CHUNK) {
                    received += f.body().length;
                    if (received > size) {
                        throw new Protocol.ProtocolException("Client sent more data than declared");
                    }
                    md.update(f.body());
                    os.write(f.body());
                } else if (f.type() == Protocol.FILE_END) {
                    break;
                } else {
                    throw new Protocol.ProtocolException("Unexpected frame during file transfer");
                }
            }
        } catch (IOException e) {
            Files.deleteIfExists(temp);
            audit.log(username, ip, "FILE_TRANSFER", name, received, expected, "INCOMPLETE",
                    String.valueOf(e.getMessage()));
            throw e;
        }

        String actual = CryptoUtils.toHex(md.digest());
        if (received != size) {
            Files.deleteIfExists(temp);
            sendError("Size mismatch: expected " + size + " bytes, received " + received);
            audit.log(username, ip, "FILE_TRANSFER", name, received, actual, "SIZE_MISMATCH",
                    "declared=" + size);
            return;
        }
        if (!CryptoUtils.constantTimeEquals(actual, expected)) {
            Files.deleteIfExists(temp);
            sendError("CHECKSUM_MISMATCH: file corrupted in transit, discarded");
            audit.log(username, ip, "FILE_TRANSFER", name, received, actual, "CHECKSUM_FAIL",
                    "expected=" + expected);
            return;
        }

        Path target = uniqueTarget(userDir, name);
        try {
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, target);
        }
        audit.log(username, ip, "FILE_TRANSFER", name, received, actual, "OK", "stored as " + target.getFileName());
        server.log("File received: " + username + "@" + ip + " -> " + target + " (" + received + " bytes)");
        channel.send(Protocol.ACK, ("OK sha256=" + actual + " stored as " + target.getFileName())
                .getBytes(StandardCharsets.UTF_8));
    }

    private void sendError(String message) throws IOException {
        channel.send(Protocol.ERR, message.getBytes(StandardCharsets.UTF_8));
    }

    /** Strips any path, replaces unsafe characters and rejects empty/hidden names. */
    static String sanitizeFileName(String raw) {
        if (raw == null) {
            return null;
        }
        String n = raw.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1);
        n = n.replaceAll("[^A-Za-z0-9._ ()\\[\\]-]", "_").strip();
        while (n.startsWith(".")) {
            n = n.substring(1);
        }
        if (n.length() > 180) {
            n = n.substring(0, 180);
        }
        return n.isEmpty() ? null : n;
    }

    private static Path uniqueTarget(Path dir, String name) {
        Path p = dir.resolve(name);
        if (!Files.exists(p)) {
            return p;
        }
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; ; i++) {
            p = dir.resolve(base + " (" + i + ")" + ext);
            if (!Files.exists(p)) {
                return p;
            }
        }
    }
}
