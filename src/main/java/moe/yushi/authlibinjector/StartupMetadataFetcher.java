package moe.yushi.authlibinjector;

import static moe.yushi.authlibinjector.util.IOUtils.asBytes;
import static moe.yushi.authlibinjector.util.IOUtils.asString;
import static moe.yushi.authlibinjector.util.Logging.log;
import static moe.yushi.authlibinjector.util.Logging.Level.INFO;
import static moe.yushi.authlibinjector.util.Logging.Level.WARNING;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.ProtocolException;
import java.net.URL;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;

/** Fetches startup metadata before any authentication transformers are installed. */
final class StartupMetadataFetcher {
    private StartupMetadataFetcher() {}

    static final class Result {
        final String apiUrl;
        final String response;

        Result(String apiUrl, String response) {
            this.apiUrl = apiUrl;
            this.response = response;
        }
    }

    static final class Settings {
        final boolean retry;
        final long intervalMillis;
        final long timeoutMillis;
        final int connectTimeout;
        final int readTimeout;
        final int jitterMillis;

        Settings(boolean retry, long intervalMillis, long timeoutMillis,
                 int connectTimeout, int readTimeout, int jitterMillis) {
            this.retry = retry;
            this.intervalMillis = intervalMillis;
            this.timeoutMillis = timeoutMillis;
            this.connectTimeout = connectTimeout;
            this.readTimeout = readTimeout;
            this.jitterMillis = jitterMillis;
        }

        static Settings fromProperties() {
            String retry = System.getProperty("authlibinjector.startupRetry", "true");
            if (!"true".equalsIgnoreCase(retry) && !"false".equalsIgnoreCase(retry)) {
                throw new IllegalArgumentException("authlibinjector.startupRetry must be true or false");
            }
            return new Settings(Boolean.parseBoolean(retry),
                    number("startupRetryInterval", 10, 1) * 1000L,
                    number("startupRetryTimeout", 0, 0) * 1000L,
                    number("connectTimeout", 5000, 1),
                    number("readTimeout", 10000, 1), 3000);
        }

        private static int number(String name, int defaultValue, int minimum) {
            String key = "authlibinjector." + name;
            String raw = System.getProperty(key, Integer.toString(defaultValue));
            try {
                int value = Integer.parseInt(raw);
                if (value >= minimum) {
                    return value;
                }
            } catch (NumberFormatException ignored) {
                // Report the property rather than silently ignoring a typo.
            }
            throw new IllegalArgumentException(key + " must be an integer >= " + minimum);
        }
    }

    static Result fetch(String apiUrl) throws IOException {
        return fetch(apiUrl, Settings.fromProperties());
    }

    static Result fetch(String apiUrl, Settings settings) throws IOException {
        URL original = checkedUrl(new URL(apiUrl));
        long start = System.nanoTime();
        long failures = 0;
        IOException lastFailure = null;
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("Interrupted while waiting for authentication API");
            }
            long remaining = remainingMillis(settings, start);
            if (lastFailure != null && remaining <= 0) {
                throw new IOException("Authentication API startup retry timeout exceeded", lastFailure);
            }
            try {
                Result result = fetchOnce(original, settings, start);
                if (failures > 0) {
                    log(INFO, "Authentication API is ready after " + failures + " failed attempt(s)");
                }
                return result;
            } catch (IOException e) {
                if (!settings.retry || !isRetryable(e)) {
                    throw e;
                }
                lastFailure = e;
                failures++;
                long delay = settings.intervalMillis;
                if (settings.jitterMillis > 0) {
                    delay += ThreadLocalRandom.current().nextInt(settings.jitterMillis + 1);
                }
                remaining = remainingMillis(settings, start);
                if (remaining <= 0) {
                    throw new IOException("Authentication API startup retry timeout exceeded", e);
                }
                delay = Math.min(delay, remaining);
                log(WARNING, "Authentication API unavailable (attempt " + failures + "): "
                        + e + "; retrying in " + delay + " ms");
                try {
                    Thread.sleep(delay);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted while waiting for authentication API", interrupted);
                }
            }
        }
    }

    private static boolean isRetryable(IOException e) {
        if (e instanceof HttpStatusException) {
            int status = ((HttpStatusException) e).status;
            return status == -1 || status == 408 || status == 429
                    || (status >= 500 && status <= 599 && status != 501 && status != 505);
        }
        return !(e instanceof MalformedURLException || e instanceof ProtocolException
                || e instanceof SSLHandshakeException || e instanceof SSLPeerUnverifiedException);
    }

    private static long remainingMillis(Settings settings, long start) {
        if (settings.timeoutMillis == 0) {
            return Long.MAX_VALUE;
        }
        return settings.timeoutMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    }

    private static URL checkedUrl(URL url) throws MalformedURLException {
        if (!("http".equalsIgnoreCase(url.getProtocol()) || "https".equalsIgnoreCase(url.getProtocol()))
                || url.getHost().isEmpty() || url.getPort() < -1 || url.getPort() > 65535) {
            throw new MalformedURLException("Expected an HTTP(S) authentication API URL: " + url);
        }
        return url;
    }

    private static HttpURLConnection open(URL url, Settings settings, long start) throws IOException {
        long remaining = remainingMillis(settings, start);
        if (remaining <= 0) {
            throw new IOException("Authentication API startup retry timeout exceeded");
        }
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout((int) Math.min(settings.connectTimeout, remaining));
        connection.setReadTimeout((int) Math.min(settings.readTimeout, remaining));
        connection.setUseCaches(false);
        return connection;
    }

    private static Result fetchOnce(URL original, Settings settings, long start) throws IOException {
        HttpURLConnection connection = open(original, settings, start);
        try {
            int status = connection.getResponseCode();
            // A reverse proxy can temporarily return 5xx even with an ALI header.
            if (status == -1 || status == 408 || status == 429 || status >= 500) {
                throw new HttpStatusException(status);
            }
            String ali = connection.getHeaderField("x-authlib-injector-api-location");
            if (ali != null) {
                URL target = checkedUrl(new URL(connection.getURL(), ali));
                if (!withSlash(original.toString()).equals(withSlash(target.toString()))) {
                    log(INFO, "Redirect to: " + target);
                    if ("http".equalsIgnoreCase(target.getProtocol())) {
                        log(WARNING, "You are using HTTP protocol, which is INSECURE! Please switch to HTTPS if possible.");
                    }
                    HttpURLConnection redirected = open(target, settings, start);
                    try {
                        return read(redirected, target.toString());
                    } finally {
                        redirected.disconnect();
                    }
                }
            }
            return read(connection, original.toString());
        } finally {
            connection.disconnect();
        }
    }

    private static String withSlash(String url) {
        return url.endsWith("/") ? url : url + "/";
    }

    private static Result read(HttpURLConnection connection, String apiUrl) throws IOException {
        int status = connection.getResponseCode();
        if (status < 200 || status >= 300) {
            throw new HttpStatusException(status);
        }
        try (InputStream in = connection.getInputStream()) {
            return new Result(apiUrl, asString(asBytes(in)));
        }
    }

    private static final class HttpStatusException extends IOException {
        final int status;

        HttpStatusException(int status) {
            super("HTTP " + status);
            this.status = status;
        }
    }
}
