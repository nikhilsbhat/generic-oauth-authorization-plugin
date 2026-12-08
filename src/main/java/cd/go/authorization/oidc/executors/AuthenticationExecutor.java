package cd.go.authorization.oidc.executors;

import cd.go.authorization.oidc.OidcClient;
import cd.go.authorization.oidc.SessionStore;
import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.*;
import com.google.gson.*;
import java.time.Clock;
import java.util.*;

/** Owns login state and refresh-token rotation, isolated from GoCD's request transport. */
public final class AuthenticationExecutor {
    private record Pending(String configId, String fingerprint, String state, String nonce, String verifier, String callback) {}
    private static final class Session {
        final String configId, fingerprint, nonce, subject, username;
        JsonObject idClaims;
        String accessToken, refreshToken;
        long accessExpiresAt;
        boolean firstAuthentication = true;
        Session(Pending login, JsonObject tokens, JsonObject claims, long expiresAt, String username) {
            configId = login.configId(); fingerprint = login.fingerprint(); nonce = login.nonce();
            subject = Identity.required(claims, "sub"); this.username = username;
            idClaims = claims; accessToken = Identity.required(tokens, "access_token");
            refreshToken = Identity.string(tokens, "refresh_token"); accessExpiresAt = expiresAt;
        }
    }
    private final OidcClient client;
    private final Clock clock;
    private final SessionStore<Pending> pending;
    private final SessionStore<Session> sessions;
    public AuthenticationExecutor(OidcClient client, Clock clock) {
        this.client = client; this.clock = clock;
        pending = new SessionStore<>(clock, 1000);
        sessions = new SessionStore<>(clock, 10000);
    }

    public Map<String, Object> authorizationUrl(Login request) throws Exception {
        if (request.auth_configs() == null || request.auth_configs().isEmpty()) throw new IllegalArgumentException("No authentication configuration");
        // GoCD exposes one login button per plugin. The first configured issuer starts new logins.
        AuthConfig auth = request.auth_configs().get(0);
        OidcConfiguration config = auth.settings();
        config.requireValid();
        String callback = config.endpoint(request.authorization_server_callback_url()).toString();
        OidcClient.Metadata metadata = client.discover(config);
        Pending login = new Pending(auth.id(), config.fingerprint(), SessionStore.random(),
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
        String handle = pending.put(login, clock.instant().plusSeconds(300).getEpochSecond());
        String separator = metadata.authorizationEndpoint().contains("?") ? "&" : "?";
        return Map.of("authorization_server_url", metadata.authorizationEndpoint() + separator + OidcClient.form(parameters),
            "auth_session", Map.of("login_handle", handle));
    }

    public Map<String, String> fetchAccessToken(Callback request, Map<String, String> parameters) throws Exception {
        if (request.auth_session() == null || parameters == null) throw new IllegalArgumentException("Missing login state");
        String loginHandle = request.auth_session().get("login_handle");
        Pending login = pending.get(loginHandle);
        if (!OidcClient.constantTimeEquals(login.state(), parameters.get("state"))) throw new IllegalArgumentException("OAuth state mismatch");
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
        JsonObject profile = profile(config, metadata, claims, Identity.required(tokens, "access_token"));
        Identity identity = identity(config, profile, claims);
        Session session = new Session(login, tokens, claims, expiresAt, identity.username());
        String handle = sessions.put(session, clock.instant().plusSeconds(config.sessionMaxSeconds()).getEpochSecond());
        return Map.of("session_handle", handle, "auth_config_id", auth.id());
    }

    public Map<String, Object> authenticate(Authentication request) throws Exception {
        if (request.credentials() == null) throw new IllegalArgumentException("Missing credentials");
        String handle = request.credentials().get("session_handle");
        Session session = sessions.get(handle);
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
                boolean freshGroupsRequired = idTokenGroups && (!session.firstAuthentication || idTokenExpired(session));
                if (session.accessExpiresAt <= clock.instant().plusSeconds(30).getEpochSecond() || freshGroupsRequired)
                    refresh(config, metadata, session, idTokenGroups);
                JsonObject profile = profile(config, metadata, session.idClaims, session.accessToken);
                Identity identity = identity(config, profile, session.idClaims);
                if (!session.subject.equals(identity.subject()) || !session.username.equals(identity.username()))
                    throw new IllegalArgumentException("Identity changed; sign in again");
                // A callback can be delayed before GoCD's first authentication request, and
                // provider calls can cross the absolute session/token expiry boundary.
                if (idTokenGroups && idTokenExpired(session))
                    throw new IllegalArgumentException("ID token expired; sign in again");
                sessions.get(handle);
                session.firstAuthentication = false;
                return Map.of("user", identity.goUser(), "roles", RoleMapper.roles(session.configId, identity.groups(), request.role_configs()));
            } catch (Exception e) {
                sessions.remove(handle); // Never retain authorization after a failed revalidation.
                throw e;
            }
        }
    }

    private boolean idTokenExpired(Session session) {
        return session.idClaims.get("exp").getAsLong() <= clock.instant().getEpochSecond();
    }

    private void refresh(OidcConfiguration config, OidcClient.Metadata metadata, Session session, boolean requireIdToken) throws Exception {
        if (session.refreshToken.isBlank()) throw new IllegalArgumentException("Fresh tokens required; sign in again");
        JsonObject tokens = client.token(config, metadata, Map.of("grant_type", "refresh_token", "refresh_token", session.refreshToken));
        String accessToken = Identity.required(tokens, "access_token");
        if (tokens.has("id_token")) {
            JsonObject claims = client.validateIdToken(config, metadata, Identity.required(tokens, "id_token"), session.nonce, false, accessToken);
            if (!session.subject.equals(Identity.required(claims, "sub"))) throw new IllegalArgumentException("Refreshed token subject mismatch");
            session.idClaims = claims;
        } else if (requireIdToken) throw new IllegalArgumentException("Fresh ID token required to revalidate groups");
        session.accessExpiresAt = client.tokenExpiry(tokens);
        session.accessToken = accessToken;
        if (tokens.has("refresh_token")) session.refreshToken = Identity.required(tokens, "refresh_token");
    }

    private JsonObject profile(OidcConfiguration config, OidcClient.Metadata metadata, JsonObject claims, String accessToken) throws Exception {
        if (!config.get("GroupsSource").equals("userinfo")) return claims;
        // Treat UserInfo as authoritative, rather than merging old groups/email verification from ID tokens.
        return client.userinfo(config, metadata, accessToken, Identity.required(claims, "sub"));
    }
    private static Identity identity(OidcConfiguration config, JsonObject profile, JsonObject claims) {
        return Identity.from(profile, config.get("GroupsSource").equals("userinfo") ? profile : claims, config);
    }
    private static AuthConfig find(List<AuthConfig> configs, String id) {
        if (configs == null) throw new IllegalArgumentException("Missing authentication configuration");
        return configs.stream().filter(config -> Objects.equals(config.id(), id)).findFirst()
            .orElseThrow(() -> new IllegalArgumentException("Authentication configuration no longer exists"));
    }
}
