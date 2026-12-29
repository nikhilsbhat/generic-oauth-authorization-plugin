package cd.go.authorization.oidc.executors;

import cd.go.authorization.oidc.DebugLog;
import cd.go.authorization.oidc.OidcClient;
import cd.go.authorization.oidc.SessionStore;
import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.*;
import com.google.gson.*;
import java.time.Clock;
import java.nio.file.Path;
import java.util.*;

/** Owns login state and refresh-token rotation, isolated from GoCD's request transport. */
public final class AuthenticationExecutor {
    private record Pending(UUID flowId, String configId, String fingerprint, String state, String nonce, String verifier, String callback) {}
    private static final class Session {
        final UUID flowId;
        final String configId, fingerprint, nonce, subject, username;
        Identity initialIdentity;
        String accessToken, refreshToken;
        long accessExpiresAt, initialIdExpiresAt;
        Session(Pending login, JsonObject tokens, Identity identity, long expiresAt, long idExpiresAt, boolean idTokenGroups) {
            flowId = login.flowId();
            configId = login.configId(); fingerprint = login.fingerprint(); nonce = login.nonce();
            subject = identity.subject(); username = identity.username();
            initialIdentity = idTokenGroups ? identity : null;
            initialIdExpiresAt = idExpiresAt;
            accessToken = Identity.required(tokens, "access_token");
            refreshToken = Identity.string(tokens, "refresh_token"); accessExpiresAt = expiresAt;
        }
        long weight(String access, String refresh, Identity initial) {
            long bytes = 512 + stringBytes(configId, fingerprint, nonce, subject, username, access, refresh);
            if (initial != null) {
                bytes += stringBytes(initial.displayName(), initial.email());
                for (String group : initial.groups()) bytes += 64 + stringBytes(group);
            }
            return bytes;
        }
    }
    // Budget for retained content and estimated overhead, independent of JVM object layout.
    private static long stringBytes(String... values) {
        long bytes = 0;
        for (String value : values) bytes += 48L + 2L * value.length();
        return bytes;
    }
    private final OidcClient client;
    private final Clock clock;
    private final SessionStore<Pending> pending;
    private final SessionStore<Session> sessions;
    private final PersonalTokens personal;
    public AuthenticationExecutor(OidcClient client, Clock clock) {
        this(client, clock, Path.of(System.getProperty("gocd.oidc.grants",
            Path.of(System.getProperty("user.home"), ".gocd-oidc-grants").toString())));
    }
    public void verifyStorage() throws Exception { personal.verifyStorage(); }
    public Set<String> tokenGroups(TokenRequest request) throws Exception { return personal.groups(request); }
    public AuthenticationExecutor(OidcClient client, Clock clock, Path grants) {
        personal = new PersonalTokens(client, grants, clock);
        this.client = client; this.clock = clock;
        pending = new SessionStore<>(clock, 1000, 64 * 1024, 4 * 1024 * 1024);
        sessions = new SessionStore<>(clock, 10000, 256 * 1024, 32 * 1024 * 1024);
    }

    public Map<String, Object> authorizationUrl(Login request) throws Exception {
        if (request.auth_configs() == null || request.auth_configs().isEmpty()) throw new IllegalArgumentException("No authentication configuration");
        // GoCD exposes one login button per plugin. The first configured issuer starts new logins.
        AuthConfig auth = request.auth_configs().get(0);
        OidcConfiguration config = auth.settings();
        config.requireValid();
        UUID flowId = UUID.randomUUID();
        DebugLog.flow(flowId);
        String callback = config.endpoint(request.authorization_server_callback_url()).toString();
        OidcClient.Metadata metadata = client.discover(config);
        Pending login = new Pending(flowId, auth.id(), config.fingerprint(), SessionStore.random(),
            SessionStore.random(), SessionStore.random(), callback);
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(login.verifier().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", config.get("ClientId"));
        parameters.put("redirect_uri", callback);
        parameters.put("scope", String.join(" ", config.list("Scopes")));
        if (!config.get("Prompt").isBlank()) parameters.put("prompt", config.get("Prompt"));
        parameters.put("state", login.state());
        parameters.put("nonce", login.nonce());
        parameters.put("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(digest));
        parameters.put("code_challenge_method", "S256");
        String handle = pending.put(login, clock.instant().plusSeconds(300).getEpochSecond(),
            512 + stringBytes(login.configId(), login.fingerprint(), login.state(), login.nonce(), login.verifier(), login.callback()));
        DebugLog.event("Authorization initiated pkce=S256 prompt=" + (config.get("Prompt").isBlank() ? "default" : config.get("Prompt")));
        String separator = metadata.authorizationEndpoint().contains("?") ? "&" : "?";
        return Map.of("authorization_server_url", metadata.authorizationEndpoint() + separator + OidcClient.form(parameters),
            "auth_session", Map.of("login_handle", handle));
    }

    public Map<String, String> fetchAccessToken(Callback request, Map<String, String> parameters) throws Exception {
        if (request.auth_session() == null || parameters == null) throw new IllegalArgumentException("Missing login state");
        String loginHandle = request.auth_session().get("login_handle");
        Pending login = pending.get(loginHandle);
        DebugLog.flow(login.flowId());
        if (!OidcClient.constantTimeEquals(login.state(), parameters.get("state"))) throw new IllegalArgumentException("OAuth state mismatch");
        DebugLog.event("Callback state validated");
        pending.consume(loginHandle); // One-use, including failed/error callbacks.
        if (parameters.containsKey("error")) throw new IllegalArgumentException("Provider declined authentication");
        String code = parameters.get("code");
        if (code == null || code.isBlank()) throw new IllegalArgumentException("Missing authorization code");
        AuthConfig auth = find(request.auth_configs(), login.configId());
        OidcConfiguration config = auth.settings();
        config.requireValid();
        if (!config.fingerprint().equals(login.fingerprint())) throw new IllegalArgumentException("Configuration changed during login");
        OidcClient.Metadata metadata = client.discover(config);
        // RFC 9207 issuer response parameter, when the provider supplies it.
        if (parameters.containsKey("iss") && !config.get("IssuerUrl").equals(parameters.get("iss")))
            throw new IllegalArgumentException("Authorization response issuer mismatch");
        JsonObject tokens = client.token(config, metadata, Map.of("grant_type", "authorization_code", "code", code,
            "redirect_uri", login.callback(), "code_verifier", login.verifier()));
        JsonObject claims = client.validateIdToken(config, metadata, Identity.required(tokens, "id_token"),
            login.nonce(), true, Identity.required(tokens, "access_token"));
        long expiresAt = client.tokenExpiry(tokens);
        boolean idTokenGroups = config.get("GroupsSource").equals("id_token");
        JsonObject profile = idTokenGroups ? claims : client.userinfo(config, metadata,
            Identity.required(tokens, "access_token"), Identity.required(claims, "sub"));
        Identity identity = Identity.from(profile, profile, config);
        Session session = new Session(login, tokens, identity, expiresAt, claims.get("exp").getAsLong(), idTokenGroups);
        if (config.get("PatMode").equals("refresh")) {
            personal.register(auth, identity, session.nonce, session.refreshToken);
            session.refreshToken = "";
        }
        String handle = sessions.put(session, clock.instant().plusSeconds(config.sessionMaxSeconds()).getEpochSecond(),
            session.weight(session.accessToken, session.refreshToken, session.initialIdentity));
        return Map.of("session_handle", handle, "auth_config_id", auth.id());
    }

    public Map<String, Object> authenticate(Authentication request) throws Exception {
        if (request.credentials() == null) throw new IllegalArgumentException("Missing credentials");
        String handle = request.credentials().get("session_handle");
        Session session = sessions.get(handle);
        DebugLog.flow(session.flowId);
        synchronized (session) {
            try {
                // Recheck expiry after acquiring the session lock.
                sessions.get(handle);
                if (!session.configId.equals(request.credentials().get("auth_config_id")))
                    throw new IllegalArgumentException("Authentication configuration mismatch");
                OidcConfiguration config = find(request.auth_configs(), session.configId).settings();
                config.requireValid();
                if (!session.fingerprint.equals(config.fingerprint())) throw new IllegalArgumentException("Configuration changed; sign in again");
                OidcClient.Metadata metadata = client.discover(config);
                boolean idTokenGroups = config.get("GroupsSource").equals("id_token");
                Identity identity = session.initialIdentity;
                boolean freshGroupsRequired = idTokenGroups && (identity == null || session.initialIdExpiresAt <= clock.instant().getEpochSecond());
                if (session.accessExpiresAt <= clock.instant().plusSeconds(30).getEpochSecond() || freshGroupsRequired)
                    identity = refresh(handle, config, metadata, session, idTokenGroups);
                if (!idTokenGroups && identity == null) {
                    JsonObject profile = client.userinfo(config, metadata, session.accessToken, session.subject);
                    identity = Identity.from(profile, profile, config);
                }
                if (!session.subject.equals(identity.subject()) || !session.username.equals(identity.username()))
                    throw new IllegalArgumentException("Identity changed; sign in again");
                if (idTokenGroups && session.initialIdExpiresAt <= clock.instant().getEpochSecond())
                    throw new IllegalArgumentException("ID token expired; sign in again");
                if (session.initialIdentity != null) {
                    session.initialIdentity = null;
                    sessions.resize(handle, session.weight(session.accessToken, session.refreshToken, null));
                } else {
                    sessions.get(handle); // Provider I/O may have crossed the absolute session expiry.
                }
                var roles = RoleMapper.roles(session.configId, identity.groups(), request.role_configs());
                DebugLog.event("Authentication completed matched_roles=" + roles.size());
                return Map.of("user", identity.goUser(), "roles", roles);
            } catch (Exception e) {
                DebugLog.event("Session invalidated after authentication failure");
                sessions.remove(handle); // Never retain authorization after a failed revalidation.
                throw e;
            }
        }
    }

    private Identity refresh(String handle, OidcConfiguration config, OidcClient.Metadata metadata,
                             Session session, boolean requireIdToken) throws Exception {
        if (config.get("PatMode").equals("refresh")) {
            var renewed = personal.renew(session.configId, config, session.username, session.subject, metadata);
            session.accessToken = renewed.access();
            session.accessExpiresAt = renewed.expires();
            session.initialIdExpiresAt = renewed.idExpires();
            session.initialIdentity = null;
            sessions.resize(handle, session.weight(session.accessToken, "", null));
            return renewed.identity();
        }
        if (session.refreshToken.isBlank()) throw new IllegalArgumentException("Fresh tokens required; sign in again");
        JsonObject tokens = client.token(config, metadata, Map.of("grant_type", "refresh_token", "refresh_token", session.refreshToken));
        String accessToken = Identity.required(tokens, "access_token");
        Identity identity = null;
        if (tokens.has("id_token")) {
            JsonObject claims = client.validateIdToken(config, metadata, Identity.required(tokens, "id_token"), session.nonce, false, accessToken);
            if (!session.subject.equals(Identity.required(claims, "sub"))) throw new IllegalArgumentException("Refreshed token subject mismatch");
            if (requireIdToken) {
                identity = Identity.from(claims, claims, config);
                session.initialIdExpiresAt = claims.get("exp").getAsLong();
            }
        } else if (requireIdToken) throw new IllegalArgumentException("Fresh ID token required to revalidate groups");
        String refreshToken = tokens.has("refresh_token") ? Identity.required(tokens, "refresh_token") : session.refreshToken;
        session.initialIdentity = null;
        sessions.resize(handle, session.weight(accessToken, refreshToken, null));
        session.accessExpiresAt = client.tokenExpiry(tokens);
        session.accessToken = accessToken;
        session.refreshToken = refreshToken;
        return identity;
    }

    private static AuthConfig find(List<AuthConfig> configs, String id) {
        if (configs == null) throw new IllegalArgumentException("Missing authentication configuration");
        return configs.stream().filter(config -> Objects.equals(config.id(), id)).findFirst()
            .orElseThrow(() -> new IllegalArgumentException("Authentication configuration no longer exists"));
    }
}
