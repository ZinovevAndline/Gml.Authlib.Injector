package moe.yushi.authlibinjector;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class StartupMetadataFetcherTest {
    private static StartupMetadataFetcher.Settings settings(boolean retry) {
        return new StartupMetadataFetcher.Settings(retry, 10, 2000, 500, 500, 0);
    }

    private static HttpServer server() throws IOException {
        return HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    }

    private static String url(HttpServer server, String path) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    private static void send(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        try {
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        } finally {
            exchange.close();
        }
    }

    @Test
    void retriesUnavailableApiAndLoadsMetadata() throws Exception {
        HttpServer server = server();
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/", exchange -> {
            int attempt = attempts.incrementAndGet();
            send(exchange, attempt < 3 ? 503 : 200, attempt < 3 ? "starting" : "{}");
        });
        server.start();
        try {
            StartupMetadataFetcher.Result result =
                    StartupMetadataFetcher.fetch(url(server, "/"), settings(true));
            assertEquals("{}", result.response);
            assertEquals(3, attempts.get());
            assertNotNull(APIMetadata.parse(result.apiUrl, result.response));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void retriesAliTargetAndRetainsResolvedApiRoot() throws Exception {
        HttpServer server = server();
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/entry", exchange -> {
            exchange.getResponseHeaders().set("x-authlib-injector-api-location", "/metadata/");
            send(exchange, 200, "redirect");
        });
        server.createContext("/metadata/", exchange -> {
            int attempt = attempts.incrementAndGet();
            send(exchange, attempt == 1 ? 502 : 200, "{}");
        });
        server.start();
        try {
            StartupMetadataFetcher.Result result =
                    StartupMetadataFetcher.fetch(url(server, "/entry"), settings(true));
            assertEquals(url(server, "/metadata/"), result.apiUrl);
            assertEquals(2, attempts.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void retriesRateLimitAndRequestTimeout() throws Exception {
        HttpServer server = server();
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/", exchange -> {
            int attempt = attempts.incrementAndGet();
            send(exchange, attempt == 1 ? 429 : attempt == 2 ? 408 : 200, "{}");
        });
        server.start();
        try {
            assertEquals("{}", StartupMetadataFetcher.fetch(url(server, "/"), settings(true)).response);
            assertEquals(3, attempts.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void permanentHttpFailureDoesNotRetry() throws Exception {
        HttpServer server = server();
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/", exchange -> {
            attempts.incrementAndGet();
            send(exchange, 404, "wrong URL");
        });
        server.start();
        try {
            IOException error = assertThrows(IOException.class,
                    () -> StartupMetadataFetcher.fetch(url(server, "/"), settings(true)));
            assertTrue(error.getMessage().contains("404"));
            assertEquals(1, attempts.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void disabledRetryFailsImmediately() throws Exception {
        HttpServer server = server();
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/", exchange -> {
            attempts.incrementAndGet();
            send(exchange, 503, "starting");
        });
        server.start();
        try {
            assertThrows(IOException.class,
                    () -> StartupMetadataFetcher.fetch(url(server, "/"), settings(false)));
            assertEquals(1, attempts.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void waitsForConnectionRefusedUntilDeadline() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
            port = socket.getLocalPort();
        }
        StartupMetadataFetcher.Settings config =
                new StartupMetadataFetcher.Settings(true, 20, 200, 100, 100, 0);
        IOException error = assertThrows(IOException.class,
                () -> StartupMetadataFetcher.fetch("http://127.0.0.1:" + port + "/", config));
        assertTrue(error.getMessage().contains("timeout exceeded"));
        assertNotNull(error.getCause());
    }

    @Test
    void invalidUrlDoesNotRetry() {
        assertThrows(java.net.MalformedURLException.class,
                () -> StartupMetadataFetcher.fetch("file:///tmp/metadata", settings(true)));
    }

    @Test
    void interruptedStartupDoesNotContinue() {
        Thread.currentThread().interrupt();
        try {
            assertThrows(IOException.class,
                    () -> StartupMetadataFetcher.fetch("http://127.0.0.1:1/", settings(true)));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }
}
