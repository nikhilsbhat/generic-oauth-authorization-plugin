package cd.go.authorization.oidc;

import com.thoughtworks.go.plugin.api.logging.Logger;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Only generated IDs, fixed event text, validated options and counts belong here. */
public final class DebugLog implements AutoCloseable {
    private static final Logger LOG = Logger.getLoggerFor(DebugLog.class, OidcPlugin.PLUGIN_ID);
    private static final ThreadLocal<DebugLog> CURRENT = new ThreadLocal<>();
    private static final Pattern ROLE = Pattern.compile("[A-Za-z0-9_.@-]{1,128}");
    private final long start = System.nanoTime();
    private final String request = "request_id=" + UUID.randomUUID();
    private final DebugLog previous = CURRENT.get();
    private String context = request;

    DebugLog() { CURRENT.set(this); }

    public static void flow(UUID id) {
        DebugLog log = CURRENT.get();
        if (log != null) log.context = log.request + " flow_id=" + id;
    }

    static String context() {
        DebugLog log = CURRENT.get();
        return log == null ? "" : " " + log.context;
    }

    public static void event(String message) {
        DebugLog log = CURRENT.get();
        if (log != null) LOG.debug(log.context + " " + message);
    }

    public static void role(String name, String match, boolean matched) {
        if (CURRENT.get() == null) return;
        String label = name != null && ROLE.matcher(name).matches() ? name : "[redacted]";
        event("Role evaluation role=" + label + " match=" + match + " matched=" + matched);
    }

    static long elapsed(long start) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    }

    void completed(int status) {
        event("Request completed status=" + status + " duration_ms=" + elapsed(start));
    }

    @Override public void close() {
        // GoCD reuses worker threads across requests.
        if (previous == null) CURRENT.remove();
        else CURRENT.set(previous);
    }
}
