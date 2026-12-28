package cd.go.authorization.oidc.models;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Configuration keys intentionally match the fields exposed in GoCD's UI. */
public final class OidcConfiguration {
    public record Field(String key, String defaultValue, boolean required, boolean secure) {}
    public static final List<Field> FIELDS = List.of(
        new Field("IssuerUrl", "", true, false),
        new Field("ClientId", "", true, false),
        new Field("ClientSecret", "", false, true),
        new Field("TokenEndpointAuthMethod", "client_secret_basic", false, false),
        new Field("Scopes", "openid profile email groups", false, false),
        new Field("Prompt", "", false, false),
        new Field("UsernameClaim", "sub", false, false),
        new Field("DisplayNameClaim", "name", false, false),
        new Field("EmailClaim", "email", false, false),
        new Field("GroupsClaim", "groups", false, false),
        new Field("GroupsSource", "userinfo", false, false),
        new Field("AllowedGroups", "", false, false),
        new Field("AllowedEmailDomains", "", false, false),
        new Field("RequireVerifiedEmail", "true", false, false),
        new Field("SigningAlgorithms", "RS256", false, false),
        new Field("SessionMaxSeconds", "43200", false, false),
        new Field("AllowInsecureHttp", "false", false, false),
        new Field("PatMode", "disabled", false, false),
        new Field("PatEncryptionKey", "", false, true),
        new Field("PatLookupUrl", "", false, false),
        new Field("PatLookupToken", "", false, true)
    );
    public static final Set<String> SIGNING_ALGORITHMS = Set.of(
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512");
    private final Map<String, String> values;

    public OidcConfiguration(Map<String, String> values) {
        this.values = values == null ? Map.of() : Map.copyOf(values);
    }

    public String get(String key) {
        String value = values.get(key);
        if (value != null && !value.isBlank()) return key.equals("ClientSecret") ? value : value.trim();
        return FIELDS.stream().filter(f -> f.key().equals(key)).findFirst().orElseThrow().defaultValue();
    }
    public boolean flag(String key) { return Boolean.parseBoolean(get(key)); }
    public Set<String> list(String key) { return key.equals("AllowedGroups") ? groupLines(get(key)) : split(get(key)); }
    public static Set<String> groupLines(String text) {
        Set<String> result = new LinkedHashSet<>();
        for (String line : text.split("\\R")) if (!line.isBlank()) result.add(line.trim());
        return Collections.unmodifiableSet(result);
    }
    public static Set<String> split(String text) {
        Set<String> result = new LinkedHashSet<>();
        for (String item : text.split("[,\\s]+")) if (!item.isBlank()) result.add(item.trim());
        return Collections.unmodifiableSet(result);
    }
    public long sessionMaxSeconds() { return Long.parseLong(get("SessionMaxSeconds")); }

    public URI endpoint(String value) {
        URI uri = URI.create(value);
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null)
            throw new IllegalArgumentException("Endpoint must be an absolute URL without credentials or fragment");
        boolean loopback = Set.of("localhost", "127.0.0.1", "[::1]", "::1").contains(uri.getHost());
        if (!"https".equals(uri.getScheme()) &&
            !(flag("AllowInsecureHttp") && loopback && "http".equals(uri.getScheme())))
            throw new IllegalArgumentException("HTTPS is required; development HTTP is restricted to loopback hosts");
        return uri;
    }

    public List<Map<String, String>> validate() {
        List<Map<String, String>> errors = new ArrayList<>();
        Set<String> known = new HashSet<>();
        for (Field f : FIELDS) {
            known.add(f.key());
            if (f.required() && get(f.key()).isBlank()) error(errors, f.key(), "This field is required");
        }
        values.keySet().stream().filter(k -> !known.contains(k)).forEach(k -> error(errors, k, "Unknown configuration field"));
        try {
            URI issuer = endpoint(get("IssuerUrl"));
            if (issuer.getQuery() != null) throw new IllegalArgumentException("Issuer URL cannot contain a query");
        } catch (IllegalArgumentException e) { error(errors, "IssuerUrl", e.getMessage()); }
        String method = get("TokenEndpointAuthMethod");
        if (!Set.of("client_secret_basic", "client_secret_post", "none").contains(method))
            error(errors, "TokenEndpointAuthMethod", "Use client_secret_basic, client_secret_post, or none");
        if (!method.equals("none") && get("ClientSecret").isBlank()) error(errors, "ClientSecret", "Required for confidential clients");
        if (!list("Scopes").contains("openid")) error(errors, "Scopes", "Must include openid");
        if (!Set.of("", "login", "select_account", "consent").contains(get("Prompt")))
            error(errors, "Prompt", "Leave empty for provider SSO, or use login, select_account, or consent");
        if (!Set.of("userinfo", "id_token").contains(get("GroupsSource"))) error(errors, "GroupsSource", "Use userinfo or id_token");
        for (String key : List.of("RequireVerifiedEmail", "AllowInsecureHttp"))
            if (!Set.of("true", "false").contains(get(key))) error(errors, key, "Use true or false");
        if (!SIGNING_ALGORITHMS.containsAll(list("SigningAlgorithms")))
            error(errors, "SigningAlgorithms", "Only supported asymmetric signature algorithms are allowed");
        try {
            if (sessionMaxSeconds() < 60 || sessionMaxSeconds() > 86400) throw new NumberFormatException();
        } catch (NumberFormatException e) { error(errors, "SessionMaxSeconds", "Use an integer between 60 and 86400"); }
        switch (get("PatMode")) {
            case "disabled" -> { }
            case "refresh" -> {
                if (!list("Scopes").contains("offline_access"))
                    error(errors, "Scopes", "Add offline_access for refresh-based personal tokens");
                try {
                    if (Base64.getDecoder().decode(get("PatEncryptionKey")).length != 32)
                        throw new IllegalArgumentException();
                } catch (IllegalArgumentException e) {
                    error(errors, "PatEncryptionKey", "Use a Base64-encoded random 32-byte key");
                }
            }
            case "scim", "api" -> {
                try {
                    if (endpoint(get("PatLookupUrl")).getQuery() != null) throw new IllegalArgumentException();
                } catch (IllegalArgumentException e) { error(errors, "PatLookupUrl", "Use an HTTPS endpoint without query parameters"); }
                if (get("PatLookupToken").isBlank()) error(errors, "PatLookupToken", "Read-only bearer token required");
            }
            default -> error(errors, "PatMode", "Use disabled, refresh, scim or api");
        }
        return errors;
    }
    private static void error(List<Map<String, String>> errors, String key, String message) {
        errors.add(Map.of("key", key, "message", message));
    }
    public void requireValid() {
        if (!validate().isEmpty()) throw new IllegalArgumentException("Invalid OIDC configuration; use Validate Configuration for details");
    }

    /** Bind sessions to all effective settings, including secrets, without retaining a second plaintext copy. */
    public String fingerprint() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (Field f : FIELDS) {
                byte[] value = get(f.key()).getBytes(StandardCharsets.UTF_8);
                digest.update(java.nio.ByteBuffer.allocate(4).putInt(value.length).array());
                digest.update(value);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
