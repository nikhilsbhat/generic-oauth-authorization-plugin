package cd.go.authorization.oidc;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.*;

/** Bounded process-local bearer-handle store; entries disappear on restart or plugin reload. */
public final class SessionStore<T> {
    private record Entry<T>(T value, long expiresAt) {}
    private final Map<String, Entry<T>> entries = new LinkedHashMap<>();
    private final Clock clock;
    private final int limit;
    private static final SecureRandom RANDOM = new SecureRandom();
    public SessionStore(Clock clock, int limit) { this.clock = clock; this.limit = limit; }
    public static String random() {
        byte[] value = new byte[32];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }
    public synchronized String put(T value, long expiresAt) {
        entries.values().removeIf(entry -> entry.expiresAt() <= clock.instant().getEpochSecond());
        if (entries.size() >= limit) throw new IllegalArgumentException("Authentication session capacity reached");
        String handle = random();
        entries.put(handle, new Entry<>(value, expiresAt));
        return handle;
    }
    public synchronized T get(String handle) {
        Entry<T> entry = entries.get(handle);
        if (entry == null || entry.expiresAt() <= clock.instant().getEpochSecond()) {
            entries.remove(handle);
            throw new IllegalArgumentException("Authentication session is missing or expired; sign in again");
        }
        return entry.value();
    }
    public synchronized T consume(String handle) {
        T value = get(handle);
        entries.remove(handle);
        return value;
    }
    public synchronized void remove(String handle) { entries.remove(handle); }
}
