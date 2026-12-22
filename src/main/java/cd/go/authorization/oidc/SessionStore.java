package cd.go.authorization.oidc;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.*;

/** Process-local bearer handles with absolute expiry and bounded retained data. */
public final class SessionStore<T> {
    private record Entry<T>(T value, long expiresAt, long weight) {}
    private final Map<String, Entry<T>> entries = new HashMap<>();
    private final NavigableMap<Long, Set<String>> expirations = new TreeMap<>();
    private final Clock clock;
    private final int limit;
    private final long maxEntryWeight, maxWeight;
    private long weight;
    private static final SecureRandom RANDOM = new SecureRandom();

    public SessionStore(Clock clock, int limit, long maxEntryWeight, long maxWeight) {
        this.clock = clock;
        this.limit = limit;
        this.maxEntryWeight = maxEntryWeight;
        this.maxWeight = maxWeight;
    }
    public static String random() {
        byte[] value = new byte[32];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }
    private void purgeExpired() {
        long now = clock.instant().getEpochSecond();
        while (!expirations.isEmpty() && expirations.firstKey() <= now) {
            for (String handle : expirations.pollFirstEntry().getValue())
                weight -= entries.remove(handle).weight();
        }
    }
    private void checkWeight(long newWeight, long oldWeight) {
        if (newWeight < 0 || newWeight > maxEntryWeight || newWeight > maxWeight - (weight - oldWeight))
            throw new IllegalArgumentException("Authentication session storage budget exceeded");
    }
    public synchronized String put(T value, long expiresAt, long newWeight) {
        purgeExpired();
        if (entries.size() >= limit) throw new IllegalArgumentException("Authentication session capacity reached");
        checkWeight(newWeight, 0);
        String handle = random();
        entries.put(handle, new Entry<>(value, expiresAt, newWeight));
        expirations.computeIfAbsent(expiresAt, ignored -> new HashSet<>()).add(handle);
        weight += newWeight;
        return handle;
    }
    private Entry<T> entry(String handle) {
        purgeExpired();
        Entry<T> entry = entries.get(handle);
        if (entry == null) throw new IllegalArgumentException("Authentication session is missing or expired; sign in again");
        return entry;
    }
    public synchronized T get(String handle) { return entry(handle).value(); }

    public synchronized void resize(String handle, long newWeight) {
        Entry<T> entry = entry(handle);
        checkWeight(newWeight, entry.weight());
        entries.put(handle, new Entry<>(entry.value(), entry.expiresAt(), newWeight));
        weight += newWeight - entry.weight();
    }
    public synchronized T consume(String handle) {
        T value = get(handle);
        remove(handle);
        return value;
    }
    public synchronized void remove(String handle) {
        Entry<T> entry = entries.remove(handle);
        if (entry == null) return;
        weight -= entry.weight();
        Set<String> bucket = expirations.get(entry.expiresAt());
        bucket.remove(handle);
        if (bucket.isEmpty()) expirations.remove(entry.expiresAt());
    }
}
