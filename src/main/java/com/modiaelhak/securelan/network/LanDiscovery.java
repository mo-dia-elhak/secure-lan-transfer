/*
 * SecureLAN Transfer - Enterprise LAN File & Instant Alert System
 * Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
 * Proprietary / Source-Available Commercial License - see LICENSE.md
 */
package com.modiaelhak.securelan.network;

import java.io.Closeable;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Zero-config discovery: servers broadcast a small UDP beacon on every network interface;
 * clients listen for it. Beacons carry no secrets (name, port, edition, version only).
 */
public final class LanDiscovery {

    private static final String PREFIX = "SLAN1";

    private LanDiscovery() {
    }

    public record ServerInfo(String name, String host, int port, String tier, String version) {
        public String address() {
            return host + ":" + port;
        }
    }

    /** Background broadcaster. */
    public static final class Beacon implements Closeable {
        private final DatagramSocket socket;
        private final Thread thread;
        private volatile boolean running = true;

        private Beacon(String name, int tcpPort, String tier, int discoveryPort, int intervalMs)
                throws SocketException {
            this.socket = new DatagramSocket();
            this.socket.setBroadcast(true);
            byte[] payload = (PREFIX + "|" + clean(name) + "|" + tcpPort + "|" + clean(tier) + "|"
                    + Protocol.APP_VERSION).getBytes(StandardCharsets.UTF_8);
            this.thread = new Thread(() -> {
                while (running) {
                    for (InetAddress target : broadcastTargets()) {
                        try {
                            socket.send(new DatagramPacket(payload, payload.length, target, discoveryPort));
                        } catch (IOException ignored) {
                            // interface may be down; try the next target
                        }
                    }
                    try {
                        Thread.sleep(intervalMs);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }, "slan-beacon");
            this.thread.setDaemon(true);
            this.thread.start();
        }

        @Override
        public void close() {
            running = false;
            thread.interrupt();
            socket.close();
        }
    }

    public static Beacon startBeacon(String name, int tcpPort, String tier, int discoveryPort, int intervalMs)
            throws SocketException {
        return new Beacon(name, tcpPort, tier, discoveryPort, intervalMs);
    }

    /** Listens for beacons for {@code timeoutMs} and returns the distinct servers found. */
    public static List<ServerInfo> discover(int discoveryPort, int timeoutMs) throws IOException {
        Map<String, ServerInfo> found = new LinkedHashMap<>();
        long deadline = System.currentTimeMillis() + timeoutMs;
        try (DatagramSocket s = new DatagramSocket(null)) {
            s.setReuseAddress(true);
            s.bind(new InetSocketAddress(discoveryPort));
            byte[] buf = new byte[512];
            while (true) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    break;
                }
                s.setSoTimeout((int) remaining);
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try {
                    s.receive(p);
                } catch (SocketTimeoutException e) {
                    break;
                }
                ServerInfo info = parse(new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8),
                        p.getAddress().getHostAddress());
                if (info != null) {
                    found.put(info.address(), info);
                }
            }
        }
        return new ArrayList<>(found.values());
    }

    static ServerInfo parse(String payload, String host) {
        String[] f = payload.split("\\|", -1);
        if (f.length != 5 || !PREFIX.equals(f[0])) {
            return null;
        }
        try {
            int port = Integer.parseInt(f[2]);
            if (port < 1 || port > 65535) {
                return null;
            }
            return new ServerInfo(f[1], host, port, f[3], f[4]);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String clean(String s) {
        String t = s.replaceAll("[|\\r\\n]", "_");
        return t.length() > 64 ? t.substring(0, 64) : t;
    }

    static List<InetAddress> broadcastTargets() {
        Set<InetAddress> out = new LinkedHashSet<>();
        try {
            out.add(InetAddress.getByName("255.255.255.255"));
            out.add(InetAddress.getByName("127.0.0.1"));
        } catch (UnknownHostException ignored) {
            // literal addresses never fail
        }
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                try {
                    if (!ni.isUp() || ni.isLoopback()) {
                        continue;
                    }
                } catch (SocketException e) {
                    continue;
                }
                for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                    InetAddress b = ia.getBroadcast();
                    if (b != null) {
                        out.add(b);
                    }
                }
            }
        } catch (SocketException ignored) {
            // fall back to the static targets
        }
        return new ArrayList<>(out);
    }
}
