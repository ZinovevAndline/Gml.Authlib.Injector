package net.md_5.bungee.connection;

import moe.yushi.authlibinjector.andline.AndlineProviderSessions;
import moe.yushi.authlibinjector.andline.AndlineSessionRouteRegistry.Provider;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

// Synthetic Waterfall-style handler with an isolated upstream in this test JVM.
public class InitialHandler {
    private static final String MOJANG_AUTH_URL = System.getProperty("waterfall.auth.url",
            "https://sessionserver.mojang.com/session/minecraft/hasJoined?username=%s&serverId=%s%s");
    public String getName() { return "ExampleUser"; }
    String build(String hash) {
        String.format("other %s", hash);
        return String.format(MOJANG_AUTH_URL, getName(), hash, "");
    }

    private static volatile Provider expected;
    private static final AtomicInteger calls = new AtomicInteger();

    private static final class TestUpstream extends HttpURLConnection {
        TestUpstream(URL u) { super(u); }
        public void connect() {}
        public void disconnect() {}
        public boolean usingProxy() { return false; }
        public int getResponseCode() {
            calls.incrementAndGet();
            String host = expected == Provider.GML ? "example.org" : "sessionserver.mojang.com";
            if (!host.equals(url.getHost())) throw new AssertionError("Wrong service");
            return 200;
        }
        public InputStream getInputStream() {
            String body = "{\"id\":\"1234567890abcdef1234567890abcdef\",\"name\":\"ExampleUser\",\"properties\":[]}";
            return new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void verifyStatus(String address, int status) throws Exception {
        URL url = new URL(address);
        if (!"127.0.0.1".equals(url.getHost())) throw new AssertionError("Expected loopback");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        try {
            conn.setReadTimeout(3000);
            if (conn.getResponseCode() != status) throw new AssertionError("Unexpected status " + conn.getResponseCode());
        } finally { conn.disconnect(); }
    }

    public static void main(String[] args) throws Exception {
        URL.setURLStreamHandlerFactory(protocol -> "https".equals(protocol) ? new URLStreamHandler() {
            protected URLConnection openConnection(URL url) { return new TestUpstream(url); }
        } : null);
        int n = 0;
        for (Provider provider : Provider.values()) {
            expected = provider;
            InitialHandler h = new InitialHandler();
            String hash = "-abcde" + (++n);
            verifyStatus(h.build(hash), 204);
            AndlineProviderSessions.markConnection(h, provider, UUID.randomUUID());
            String url = h.build(hash);
            verifyStatus(url, 200);
            verifyStatus(url, 204);
            if (calls.get() != n) throw new AssertionError("Provider contacted twice");
        }
        System.out.println("OK login filter, missing route and replay");
    }
}
