/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.network;

import com.modiaelhak.securelan.security.CryptoUtils;

import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * Wire protocol.
 *
 * <p>Handshake (clear): server sends {MAGIC, version, mode, 16-byte salt}; client replies
 * {MAGIC, 16-byte salt}. In mode 1 both sides derive an AES-256 key with PBKDF2 from the shared
 * password and both salts. Afterwards every frame is {int length, payload}; payload is
 * AES-256-GCM(type byte + body) with a direction/counter nonce (replay and reorder protected), or
 * the clear type byte + body in mode 0.
 */
public final class Protocol {

    public static final String APP_VERSION = "1.0.0";
    public static final int MAGIC = 0x534C414E; // "SLAN"
    public static final int VERSION = 1;
    public static final int CHUNK_SIZE = 64 * 1024;
    public static final int MAX_FRAME = CHUNK_SIZE + 4096;

    public static final byte AUTH = 1;
    public static final byte AUTH_OK = 2;
    public static final byte MSG = 3;
    public static final byte FILE_META = 4;
    public static final byte FILE_CHUNK = 5;
    public static final byte FILE_END = 6;
    public static final byte ACK = 7;
    public static final byte ERR = 8;
    public static final byte PING = 9;
    public static final byte BYE = 10;
    public static final byte STATUS = 11;
    public static final byte BROADCAST = 12;
    public static final byte PONG = 13;

    private static final int SALT_LEN = 16;
    private static final int DIR_CLIENT_TO_SERVER = 1;
    private static final int DIR_SERVER_TO_CLIENT = 2;

    private Protocol() {
    }

    public static class ProtocolException extends IOException {
        private static final long serialVersionUID = 1L;

        public ProtocolException(String message) {
            super(message);
        }
    }

    /** Raised when decryption fails (wrong password or tampering). */
    public static final class AuthException extends ProtocolException {
        private static final long serialVersionUID = 1L;

        public AuthException(String message) {
            super(message);
        }
    }

    public record Frame(byte type, byte[] body) {
        public String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /** Framed, optionally encrypted, bidirectional channel. Writes are thread-safe; one reader only. */
    public static final class Channel implements Closeable {
        private final Socket socket;
        private final DataInputStream in;
        private final DataOutputStream out;
        private final SecretKeySpec key;
        private final int sendDir;
        private final int recvDir;
        private long sendCounter;
        private long recvCounter;

        private Channel(Socket socket, DataInputStream in, DataOutputStream out, SecretKeySpec key,
                        int sendDir, int recvDir) {
            this.socket = socket;
            this.in = in;
            this.out = out;
            this.key = key;
            this.sendDir = sendDir;
            this.recvDir = recvDir;
        }

        public boolean isEncrypted() {
            return key != null;
        }

        public void send(byte type, byte[] body) throws IOException {
            send(type, body, 0, body.length);
        }

        public synchronized void send(byte type, byte[] body, int off, int len) throws IOException {
            byte[] plain = new byte[1 + len];
            plain[0] = type;
            System.arraycopy(body, off, plain, 1, len);
            byte[] wire = plain;
            if (key != null) {
                try {
                    wire = CryptoUtils.encrypt(key, CryptoUtils.nonce(sendDir, sendCounter++), plain, 0, plain.length);
                } catch (GeneralSecurityException e) {
                    throw new IOException("Encryption failure", e);
                }
            }
            out.writeInt(wire.length);
            out.write(wire);
            out.flush();
        }

        public Frame receive() throws IOException {
            int len = in.readInt();
            if (len < 1 || len > MAX_FRAME + CryptoUtils.GCM_TAG_BYTES + 1) {
                throw new ProtocolException("Invalid frame length: " + len);
            }
            byte[] wire = new byte[len];
            in.readFully(wire);
            byte[] plain = wire;
            if (key != null) {
                try {
                    plain = CryptoUtils.decrypt(key, CryptoUtils.nonce(recvDir, recvCounter++), wire);
                } catch (GeneralSecurityException e) {
                    throw new AuthException("Decryption failed (wrong password or tampered data)");
                }
            }
            if (plain.length < 1) {
                throw new ProtocolException("Empty frame");
            }
            byte[] body = new byte[plain.length - 1];
            System.arraycopy(plain, 1, body, 0, body.length);
            return new Frame(plain[0], body);
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
                // already closed
            }
        }
    }

    public static Channel serverHandshake(Socket s, String password, boolean encrypt) throws IOException {
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream(), 65536));
        DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream(), 65536));
        byte[] serverSalt = CryptoUtils.randomBytes(SALT_LEN);
        out.writeInt(MAGIC);
        out.writeByte(VERSION);
        out.writeByte(encrypt ? 1 : 0);
        out.write(serverSalt);
        out.flush();

        if (in.readInt() != MAGIC) {
            throw new ProtocolException("Bad client magic");
        }
        byte[] clientSalt = new byte[SALT_LEN];
        in.readFully(clientSalt);
        SecretKeySpec key = encrypt ? derive(password, serverSalt, clientSalt) : null;
        return new Channel(s, in, out, key, DIR_SERVER_TO_CLIENT, DIR_CLIENT_TO_SERVER);
    }

    public static Channel clientHandshake(Socket s, String password) throws IOException {
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream(), 65536));
        DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream(), 65536));
        if (in.readInt() != MAGIC) {
            throw new ProtocolException("Not a SecureLAN server");
        }
        int version = in.readUnsignedByte();
        if (version != VERSION) {
            throw new ProtocolException("Unsupported protocol version " + version);
        }
        boolean encrypted = in.readUnsignedByte() == 1;
        byte[] serverSalt = new byte[SALT_LEN];
        in.readFully(serverSalt);

        byte[] clientSalt = CryptoUtils.randomBytes(SALT_LEN);
        out.writeInt(MAGIC);
        out.write(clientSalt);
        out.flush();
        SecretKeySpec key = null;
        if (encrypted) {
            if (password == null || password.isEmpty()) {
                throw new AuthException("A password is required for this server");
            }
            key = derive(password, serverSalt, clientSalt);
        }
        return new Channel(s, in, out, key, DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT);
    }

    private static SecretKeySpec derive(String password, byte[] a, byte[] b) throws IOException {
        byte[] salt = new byte[a.length + b.length];
        System.arraycopy(a, 0, salt, 0, a.length);
        System.arraycopy(b, 0, salt, a.length, b.length);
        try {
            return CryptoUtils.deriveKey(password, salt);
        } catch (GeneralSecurityException e) {
            throw new IOException("Key derivation failed", e);
        }
    }

    /** Packs Strings (writeUTF), Longs and Integers into a frame body. */
    public static byte[] pack(Object... parts) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            for (Object p : parts) {
                if (p instanceof String s) {
                    d.writeUTF(s);
                } else if (p instanceof Long l) {
                    d.writeLong(l);
                } else if (p instanceof Integer i) {
                    d.writeInt(i);
                } else {
                    throw new IllegalArgumentException("Unsupported part: " + p);
                }
            }
            d.flush();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static DataInputStream reader(byte[] body) {
        return new DataInputStream(new ByteArrayInputStream(body));
    }
}
