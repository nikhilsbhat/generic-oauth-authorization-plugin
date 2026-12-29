package cd.go.authorization.oidc;

import cd.go.authorization.oidc.executors.AuthenticationExecutor;
import cd.go.authorization.oidc.executors.GrantFailure;
import cd.go.authorization.oidc.models.OidcConfiguration;
import cd.go.authorization.oidc.requests.Requests.*;
import com.google.gson.*;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import com.sun.net.httpserver.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import static org.junit.jupiter.api.Assertions.*;

/** Real HTTP, signed tokens, and server request contracts; no mocked signature verification. */
class OidcFlowTest {
    private static final Gson JSON = new Gson();
    private static RSAKey signingKey;
    private static final class MutableClock extends Clock {
        private volatile Instant now = Instant.parse("2026-12-07T12:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        @Override public Instant instant() { return now; }
        void advance(long seconds) { now = now.plusSeconds(seconds); }
    }
    private final MutableClock clock = new MutableClock();
    private HttpServer server;
    private String issuer;
    private OidcClient client;
    private AuthenticationExecutor executor;
    private Map<String, String> settings;
    private List<AuthConfig> configs;
    private String nonce;
    private String challenge;
    private List<String> currentGroups;
    private boolean omitGroups;
    private boolean badUserinfoSubject;
    private boolean omitRefreshIdToken;
    private boolean omitRefreshToken;
    private String refreshTokenOverride;
    private long idTokenLifetime = 3600;
    private long accessTokenLifetime = 3600;
    private boolean unverifiedEmail;
    private boolean invalidJson;
    private int tokenCalls;
    private int refreshCalls;
    private int discoveryStatus;
    private String discoveryIssuer;
    private Consumer<JWTClaimsSet.Builder> tokenModifier;
    private final List<RoleConfig> roles = List.of(
        new RoleConfig("pipeline-deployers", "company", Map.of("Groups", "engineering")),
        new RoleConfig("configrepo-admins", "company", Map.of("Groups", "engineering\nplatform", "Match", "all")),
        new RoleConfig("other-issuer-admin", "unrelated", Map.of("Groups", "engineering")));

    @BeforeAll static void keys() throws Exception { signingKey = new RSAKeyGenerator(2048).keyID("test-key").generate(); }
    @BeforeEach void start() throws Exception {
        nonce = null; challenge = null; currentGroups = new ArrayList<>(List.of("engineering", "platform"));
        omitGroups = false; badUserinfoSubject = false; omitRefreshIdToken = false; unverifiedEmail = false;
        invalidJson = false; tokenCalls = 0; refreshCalls = 0; discoveryStatus = 200; tokenModifier = ignored -> {};
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/tenant";
        discoveryIssuer = issuer;
        server.createContext("/tenant/.well-known/openid-configuration", exchange -> {
            Map<String, Object> data = new LinkedHashMap<>(Map.of(
                "issuer", discoveryIssuer, "authorization_endpoint", issuer + "/authorize", "token_endpoint", issuer + "/token",
                "jwks_uri", issuer + "/jwks", "userinfo_endpoint", issuer + "/userinfo", "response_types_supported", List.of("code"),
                "code_challenge_methods_supported", List.of("S256"), "id_token_signing_alg_values_supported", List.of("RS256"),
                "token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post", "none")));
            respond(exchange, discoveryStatus, JSON.toJson(data));
        });
        server.createContext("/tenant/jwks", exchange -> respond(exchange, 200, new JWKSet(signingKey.toPublicJWK()).toString()));
        server.createContext("/tenant/token", exchange -> {
            try {
                tokenCalls++;
                Map<String, String> form = parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                boolean refresh = "refresh_token".equals(form.get("grant_type"));
                if (refresh) {
                    refreshCalls++;
                    String expected = refreshCalls == 1 ? "refresh-1" : "refresh-" + refreshCalls;
                    if (!expected.equals(form.get("refresh_token"))) throw new IllegalArgumentException("Rotated refresh token was not used");
                } else {
                    byte[] digest = MessageDigest.getInstance("SHA-256").digest(form.get("code_verifier").getBytes(StandardCharsets.US_ASCII));
                    if (!Objects.equals(challenge, Base64.getUrlEncoder().withoutPadding().encodeToString(digest)))
                        throw new IllegalArgumentException("Invalid PKCE verifier");
                    if (!Objects.equals(form.get("redirect_uri"), "https://gocd.example.com/go/plugin/cd.go.authorization.oidc/authenticate"))
                        throw new IllegalArgumentException("Wrong callback URL");
                }
                String method = settings.getOrDefault("TokenEndpointAuthMethod", "client_secret_basic");
                if (method.equals("client_secret_basic")) {
                    String expected = "Basic " + Base64.getEncoder().encodeToString("gocd:client-secret".getBytes(StandardCharsets.UTF_8));
                    if (!expected.equals(exchange.getRequestHeaders().getFirst("Authorization"))) throw new IllegalArgumentException("Invalid client auth");
                } else if (!"gocd".equals(form.get("client_id")) ||
                    (method.equals("client_secret_post") && !"client-secret".equals(form.get("client_secret"))))
                    throw new IllegalArgumentException("Invalid form client auth");
                Map<String, Object> response = new LinkedHashMap<>(Map.of("access_token", "access-token", "token_type", "Bearer",
                    "refresh_token", "refresh-" + (refreshCalls + 1), "expires_in", 3600));
                response.put("expires_in", accessTokenLifetime);
                if (refreshTokenOverride != null) response.put("refresh_token", refreshTokenOverride);
                if (omitRefreshToken) response.remove("refresh_token");
                if (!(refresh && omitRefreshIdToken)) response.put("id_token", token(tokenModifier));
                respond(exchange, 200, JSON.toJson(response));
            } catch (Exception e) { respond(exchange, 400, "{\"error\":\"invalid_request\"}"); }
        });
        server.createContext("/tenant/userinfo", exchange -> {
            if (!"Bearer access-token".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                respond(exchange, 401, "{}"); return;
            }
            Map<String, Object> profile = new LinkedHashMap<>(Map.of("sub", badUserinfoSubject ? "attacker" : "subject-123",
                "preferred_username", "alice", "name", "Alice", "email", "alice@example.com", "email_verified", !unverifiedEmail));
            if (!omitGroups) profile.put("groups", currentGroups);
            respond(exchange, 200, invalidJson ? "invalid JSON" : JSON.toJson(profile));
        });
        server.start();
        client = new OidcClient(clock);
        executor = new AuthenticationExecutor(client, clock);
        settings = new LinkedHashMap<>(Map.of("IssuerUrl", issuer, "ClientId", "gocd", "ClientSecret", "client-secret",
            "UsernameClaim", "preferred_username", "AllowInsecureHttp", "true"));
        configs = List.of(new AuthConfig("company", settings));
    }
    @AfterEach void stop() { server.stop(0); }

    private String token(Consumer<JWTClaimsSet.Builder> modifier) throws Exception {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder().issuer(issuer).audience("gocd").subject("subject-123")
            .issueTime(Date.from(clock.instant())).expirationTime(Date.from(clock.instant().plusSeconds(idTokenLifetime)))
            .claim("nonce", nonce).claim("preferred_username", "alice").claim("name", "Alice")
            .claim("email", "alice@example.com").claim("email_verified", true).claim("groups", currentGroups);
        modifier.accept(builder);
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(), builder.build());
        token.sign(new RSASSASigner(signingKey));
        return token.serialize();
    }
    @SuppressWarnings("unchecked") private Map<String, Object> login() throws Exception {
        Map<String, Object> login = executor.authorizationUrl(new Login(configs,
            "https://gocd.example.com/go/plugin/cd.go.authorization.oidc/authenticate"));
        Map<String, String> query = parse(URI.create((String) login.get("authorization_server_url")).getRawQuery());
        assertEquals("code", query.get("response_type"));
        assertEquals("S256", query.get("code_challenge_method"));
        assertFalse(query.containsKey("client_secret"));
        nonce = query.get("nonce"); challenge = query.get("code_challenge");
        return login;
    }
    @SuppressWarnings("unchecked") private Map<String, String> callback(Map<String, Object> login, Map<String, String> parameters) throws Exception {
        return executor.fetchAccessToken(new Callback(configs, (Map<String, String>) login.get("auth_session")), parameters);
    }
    private Map<String, String> parameters(Map<String, Object> login) {
        return Map.of("state", parse(URI.create((String) login.get("authorization_server_url")).getRawQuery()).get("state"), "code", "code-123");
    }
    private Map<String, String> credentials() throws Exception {
        Map<String, Object> login = login();
        return callback(login, parameters(login));
    }
    private Map<String, Object> authenticate(Map<String, String> credentials) throws Exception {
        return executor.authenticate(new Authentication(credentials, configs, roles));
    }

    @ParameterizedTest
    @ValueSource(strings = {"DISCOVERY", "TOKEN", "JWKS", "USERINFO"})
    void failedCallbackReportsOnlyEndpointAndStatus(String endpoint) throws Exception {
        var start = login();
        String path = switch (endpoint) {
            case "DISCOVERY" -> "/tenant/.well-known/openid-configuration";
            case "TOKEN" -> "/tenant/token";
            case "JWKS" -> "/tenant/jwks";
            default -> "/tenant/userinfo";
        };
        server.removeContext(path);
        server.createContext(path, exchange -> respond(exchange, 401, "secret-provider-details"));
        var error = assertThrows(OidcClient.EndpointFailure.class, () -> callback(start, parameters(start)));
        assertEquals("endpoint=" + endpoint + " status=401", error.diagnostic());
    }

    @Test void defaultLoginLeavesProviderSsoBehaviorUnchanged() throws Exception {
        var query = parse(URI.create((String) login().get("authorization_server_url")).getRawQuery());
        assertFalse(query.containsKey("prompt"));
    }
    @ParameterizedTest @ValueSource(strings = {"login", "select_account", "consent"})
    void sendsConfiguredPromptToProvider(String prompt) throws Exception {
        settings.put("Prompt", prompt);
        var query = parse(URI.create((String) login().get("authorization_server_url")).getRawQuery());
        assertEquals(prompt, query.get("prompt"));
        assertEquals("S256", query.get("code_challenge_method"));
    }

    @Test void expiredIdTokenCannotSupplyGroupsOnDelayedFirstAuthentication() throws Exception {
        settings.put("GroupsSource", "id_token");
        idTokenLifetime = 60;
        var credentials = credentials();
        currentGroups = List.of();
        clock.advance(120);
        assertEquals(List.of(), authenticate(credentials).get("roles"));
        assertEquals(1, refreshCalls);
    }
    @Test void expiredIdTokenWithoutRefreshTokenFailsClosedOnFirstAuthentication() throws Exception {
        settings.put("GroupsSource", "id_token");
        idTokenLifetime = 60;
        omitRefreshToken = true;
        var credentials = credentials();
        clock.advance(120);
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void expiredPendingLoginIsRejectedBeforeTokenExchange() throws Exception {
        var login = login();
        clock.advance(301);
        assertThrows(Exception.class, () -> callback(login, parameters(login)));
        assertEquals(0, tokenCalls);
    }
    @Test void absoluteSessionLifetimeDoesNotExtendOnActivity() throws Exception {
        settings.put("SessionMaxSeconds", "60");
        var credentials = credentials();
        clock.advance(30);
        assertNotNull(authenticate(credentials).get("user"));
        clock.advance(31);
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void userinfoModeRefreshesExpiredAccessTokensAndRotatesCredentials() throws Exception {
        accessTokenLifetime = 120;
        var credentials = credentials();
        authenticate(credentials);
        clock.advance(121);
        assertNotNull(authenticate(credentials).get("user"));
        clock.advance(121);
        assertNotNull(authenticate(credentials).get("user"));
        assertEquals(2, refreshCalls);
    }
    @Test void expiredAccessTokenWithoutRefreshTokenRequiresLogin() throws Exception {
        accessTokenLifetime = 120;
        omitRefreshToken = true;
        var credentials = credentials();
        authenticate(credentials);
        clock.advance(121);
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void userinfoRefreshMayOmitIdTokenButStillRechecksSubject() throws Exception {
        accessTokenLifetime = 120;
        omitRefreshIdToken = true;
        var credentials = credentials();
        authenticate(credentials);
        clock.advance(121);
        assertNotNull(authenticate(credentials).get("user"));
        badUserinfoSubject = true;
        assertThrows(Exception.class, () -> authenticate(credentials));
    }

    @Test void loginMapsRolesAndRechecksGroupRemoval() throws Exception {
        Map<String, String> credentials = credentials();
        assertEquals(Set.of("session_handle", "auth_config_id"), credentials.keySet());
        assertEquals(List.of("pipeline-deployers", "configrepo-admins"), authenticate(credentials).get("roles"));
        currentGroups = List.of("engineering");
        assertEquals(List.of("pipeline-deployers"), authenticate(credentials).get("roles"));
        currentGroups = List.of();
        assertEquals(List.of(), authenticate(credentials).get("roles"));
    }
    @Test void missingUserinfoGroupsNeverFallsBackToOldIdTokenGroups() throws Exception {
        var credentials = credentials();
        assertFalse(((List<?>) authenticate(credentials).get("roles")).isEmpty());
        omitGroups = true;
        assertEquals(List.of(), authenticate(credentials).get("roles"));
    }
    @Test void stateMismatchIsRejectedBeforeAnyTokenExchange() throws Exception {
        var login = login();
        assertThrows(Exception.class, () -> callback(login, Map.of("state", "wrong", "code", "code")));
        assertEquals(0, tokenCalls);
        assertNotNull(callback(login, parameters(login)));
    }
    @Test void callbackIsOneUse() throws Exception {
        var login = login(); var parameters = parameters(login);
        callback(login, parameters);
        assertThrows(Exception.class, () -> callback(login, parameters));
        assertEquals(1, tokenCalls);
    }
    @Test void providerErrorConsumesStateWithoutExchangingCode() throws Exception {
        var login = login(); var parameters = new HashMap<>(parameters(login)); parameters.put("error", "access_denied");
        assertThrows(Exception.class, () -> callback(login, parameters));
        assertThrows(Exception.class, () -> callback(login, parameters(login)));
        assertEquals(0, tokenCalls);
    }
    @Test void wrongNonceRejectsLogin() throws Exception {
        tokenModifier = b -> b.claim("nonce", "wrong");
        assertThrows(Exception.class, this::credentials);
    }
    @Test void badUserinfoSubjectRejectsLogin() {
        badUserinfoSubject = true;
        assertThrows(Exception.class, this::credentials);
    }
    @Test void configurationChangeInvalidatesLogin() throws Exception {
        var login = login(); settings.put("GroupsClaim", "different");
        assertThrows(Exception.class, () -> callback(login, parameters(login)));
        assertEquals(0, tokenCalls);
    }
    @Test void configurationChangeInvalidatesExistingSession() throws Exception {
        var credentials = credentials(); settings.put("AllowedGroups", "platform");
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void issuerResponseMismatchIsRejected() throws Exception {
        var login = login(); var parameters = new HashMap<>(parameters(login)); parameters.put("iss", "https://attacker.example.com");
        assertThrows(Exception.class, () -> callback(login, parameters));
        assertEquals(0, tokenCalls);
    }
    @Test void discoveryIssuerMismatchIsRejected() {
        discoveryIssuer = "https://wrong-issuer.example.com";
        assertThrows(Exception.class, this::login);
    }
    @Test void redirectsAreNotFollowed() {
        discoveryStatus = 302;
        assertThrows(Exception.class, this::login);
    }
    @Test void unverifiedEmailCannotLogin() {
        unverifiedEmail = true;
        assertThrows(Exception.class, this::credentials);
    }
    @Test void allowedGroupRemovalInvalidatesSession() throws Exception {
        settings.put("AllowedGroups", "engineering");
        var credentials = credentials(); authenticate(credentials);
        currentGroups = List.of();
        assertThrows(Exception.class, () -> authenticate(credentials));
        currentGroups = List.of("engineering");
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void malformedUserinfoInvalidatesSession() throws Exception {
        var credentials = credentials(); authenticate(credentials);
        invalidJson = true;
        assertThrows(Exception.class, () -> authenticate(credentials));
        invalidJson = false;
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void idTokenGroupsRefreshAndRefreshTokensRotate() throws Exception {
        settings.put("GroupsSource", "id_token");
        var credentials = credentials();
        assertEquals(2, ((List<?>) authenticate(credentials).get("roles")).size());
        currentGroups = List.of("engineering");
        assertEquals(List.of("pipeline-deployers"), authenticate(credentials).get("roles"));
        currentGroups = List.of();
        assertEquals(List.of(), authenticate(credentials).get("roles"));
        assertEquals(2, refreshCalls);
    }
    @Test void concurrentUserInfoRequestsRotateAnExpiredTokenOnce() throws Exception {
        accessTokenLifetime = 120;
        var credentials = credentials();
        authenticate(credentials);
        clock.advance(121);
        currentGroups = List.of("engineering");

        int callers = 4;
        var start = new CyclicBarrier(callers);
        var pool = Executors.newFixedThreadPool(callers);
        try {
            List<Future<Map<String, Object>>> results = new ArrayList<>();
            for (int i = 0; i < callers; i++) {
                results.add(pool.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return authenticate(credentials);
                }));
            }
            for (var result : results)
                assertEquals(List.of("pipeline-deployers"), result.get(15, TimeUnit.SECONDS).get("roles"));
            assertEquals(1, refreshCalls);
        } finally {
            pool.shutdownNow();
        }
        clock.advance(121);
        assertEquals(List.of("pipeline-deployers"), authenticate(credentials).get("roles"));
        assertEquals(2, refreshCalls);
    }

    @Test void refreshCannotExtendSessionPastItsAbsoluteDeadline() throws Exception {
        settings.put("GroupsSource", "id_token");
        settings.put("SessionMaxSeconds", "60");
        var credentials = credentials();
        authenticate(credentials);
        clock.advance(59);
        tokenModifier = builder -> clock.advance(1);
        assertThrows(IllegalArgumentException.class, () -> authenticate(credentials));
        assertEquals(1, refreshCalls);
        assertThrows(IllegalArgumentException.class, () -> authenticate(credentials));
        assertEquals(1, refreshCalls);
    }

    @Test void expiryReclaimsSharedDeadlinesWithoutRemovingLaterSessions() {
        var store = new SessionStore<String>(clock, 4, 10, 10);
        long start = clock.instant().getEpochSecond();
        String survivor = store.put("survivor", start + 120, 2);
        String first = store.put("first", start + 60, 3);
        String second = store.put("second", start + 60, 3);
        String consumed = store.put("one-use", start + 60, 2);
        assertEquals("one-use", store.consume(consumed));
        store.resize(first, 5);
        clock.advance(59);
        assertThrows(IllegalArgumentException.class, () -> store.put("too early", start + 120, 1));
        clock.advance(1);
        String replacement = store.put("replacement", start + 120, 8);
        assertThrows(IllegalArgumentException.class, () -> store.get(first));
        assertThrows(IllegalArgumentException.class, () -> store.resize(second, 1));
        assertEquals("survivor", store.get(survivor));
        assertEquals("replacement", store.get(replacement));
        assertThrows(IllegalArgumentException.class, () -> store.put("over budget", start + 120, 1));
    }

    @Test void oversizedRotatedTokenInvalidatesOnlyItsSession() throws Exception {
        accessTokenLifetime = 120;
        var first = credentials();
        clock.advance(121);
        var second = credentials();
        // The second login replaced the fixture nonce. Exercise the size limit independently.
        omitRefreshIdToken = true;
        refreshTokenOverride = "x".repeat(150_000);
        assertThrows(IllegalArgumentException.class, () -> authenticate(first));
        refreshTokenOverride = null;
        assertThrows(IllegalArgumentException.class, () -> authenticate(first));
        assertNotNull(authenticate(second).get("user"));
    }

    @Test void idTokenModeKeepsOnlyMappedClaimsForFirstAuthentication() throws Exception {
        settings.put("GroupsSource", "id_token");
        tokenModifier = builder -> builder.claim("unused", "x".repeat(150_000));
        var credentials = credentials();
        assertEquals(2, ((List<?>) authenticate(credentials).get("roles")).size());
    }

    @Test void mappedIdTokenProfileSurvivesCompactionAndUpdatesOnRefresh() throws Exception {
        settings.put("GroupsSource", "id_token");
        settings.put("GroupsClaim", "realm.roles");
        settings.put("DisplayNameClaim", "profile.label");
        tokenModifier = b -> b.claim("realm", Map.of("roles", List.of("engineering", "platform")))
            .claim("profile", Map.of("label", "Alice Example"));
        var credentials = credentials();
        var first = authenticate(credentials);
        assertEquals(Map.of("username", "alice", "display_name", "Alice Example", "email_id", "alice@example.com"), first.get("user"));
        assertEquals(List.of("pipeline-deployers", "configrepo-admins"), first.get("roles"));
        assertEquals(0, refreshCalls);

        tokenModifier = b -> b.claim("realm", Map.of("roles", List.of("engineering")))
            .claim("profile", Map.of("label", "Alice Updated"));
        var refreshed = authenticate(credentials);
        assertEquals(Map.of("username", "alice", "display_name", "Alice Updated", "email_id", "alice@example.com"), refreshed.get("user"));
        assertEquals(List.of("pipeline-deployers"), refreshed.get("roles"));
        assertEquals(1, refreshCalls);
    }

    @Test void idTokenGroupsRequireNewIdTokenOnReauthentication() throws Exception {
        settings.put("GroupsSource", "id_token");
        var credentials = credentials(); authenticate(credentials); omitRefreshIdToken = true;
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @Test void refreshedIdTokenCannotChangeSubject() throws Exception {
        settings.put("GroupsSource", "id_token");
        var credentials = credentials(); authenticate(credentials); tokenModifier = b -> b.subject("attacker");
        assertThrows(Exception.class, () -> authenticate(credentials));
    }
    @ParameterizedTest @ValueSource(strings = {"client_secret_basic", "client_secret_post", "none"})
    void supportsClientAuthenticationMethods(String method) throws Exception {
        settings.put("TokenEndpointAuthMethod", method);
        assertNotNull(authenticate(credentials()).get("user"));
    }
    @ParameterizedTest @ValueSource(strings = {"issuer", "audience", "azp", "multi-audience", "expiry", "iat", "nbf", "subject", "nonce", "at_hash"})
    void rejectsInvalidSignedIdTokenClaims(String invalid) throws Exception {
        nonce = "expected-nonce";
        Consumer<JWTClaimsSet.Builder> modifier = switch (invalid) {
            case "issuer" -> b -> b.issuer("https://wrong.example.com");
            case "audience" -> b -> b.audience("another-client");
            case "azp" -> b -> b.claim("azp", "another-client");
            case "multi-audience" -> b -> b.audience(List.of("gocd", "other"));
            case "expiry" -> b -> b.expirationTime(Date.from(clock.instant().minusSeconds(120)));
            case "iat" -> b -> b.issueTime(Date.from(clock.instant().plusSeconds(120)));
            case "nbf" -> b -> b.notBeforeTime(Date.from(clock.instant().plusSeconds(120)));
            case "subject" -> b -> b.subject("");
            case "nonce" -> b -> b.claim("nonce", "wrong");
            case "at_hash" -> b -> b.claim("at_hash", "wrong");
            default -> throw new IllegalArgumentException();
        };
        var config = new OidcConfiguration(settings); var metadata = client.discover(config);
        String token = token(modifier);
        assertThrows(Exception.class, () -> client.validateIdToken(config, metadata, token, nonce, true, "access-token"));
    }
    @Test void rejectsSignatureFromUntrustedKey() throws Exception {
        nonce = "expected";
        SignedJWT original = SignedJWT.parse(token(b -> {}));
        RSAKey attacker = new RSAKeyGenerator(2048).keyID("test-key").generate();
        SignedJWT forged = new SignedJWT(original.getHeader(), original.getJWTClaimsSet());
        forged.sign(new RSASSASigner(attacker));
        var config = new OidcConfiguration(settings); var metadata = client.discover(config);
        assertThrows(Exception.class, () -> client.validateIdToken(config, metadata, forged.serialize(), nonce, true, "access-token"));
    }
    @Test void acceptsCorrectAccessTokenHashAndMultipleAudiencesWithAuthorizedParty() throws Exception {
        nonce = "expected";
        byte[] hash = MessageDigest.getInstance("SHA-256").digest("access-token".getBytes(StandardCharsets.US_ASCII));
        String atHash = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(hash, hash.length / 2));
        String token = token(b -> b.audience(List.of("gocd", "other")).claim("azp", "gocd").claim("at_hash", atHash));
        var config = new OidcConfiguration(settings);
        assertEquals("subject-123", client.validateIdToken(config, client.discover(config), token, nonce, true, "access-token").get("sub").getAsString());
    }

    private static Map<String, String> parse(String form) {
        Map<String, String> values = new LinkedHashMap<>();
        for (String pair : form.split("&")) {
            String[] parts = pair.split("=", 2);
            values.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8), URLDecoder.decode(parts.length > 1 ? parts[1] : "", StandardCharsets.UTF_8));
        }
        return values;
    }
    private static void respond(HttpExchange exchange, int status, String body) throws java.io.IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, data.length);
        try (var output = exchange.getResponseBody()) { output.write(data); }
    }
    @Test void validationRequiresExplicitModeAndSecrets() {
        settings.put("PatMode", "refresh");
        assertFalse(new OidcConfiguration(settings).validate().isEmpty());
        settings.put("Scopes", "openid offline_access");
        settings.put("PatEncryptionKey", "invalid");
        assertFalse(new OidcConfiguration(settings).validate().isEmpty());
        settings.put("PatMode", "api");
        settings.put("PatLookupUrl", "http://remote.example.test/users");
        settings.put("PatLookupToken", "secret");
        assertFalse(new OidcConfiguration(settings).validate().isEmpty());
        settings.put("PatLookupUrl", "https://remote.example.test/users");
        assertTrue(new OidcConfiguration(settings).validate().isEmpty());
    }

    @Test void concurrentTokenChecksUseRotatedGrants(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        credentials();
        var pool = java.util.concurrent.Executors.newFixedThreadPool(3);
        try {
            var calls = new ArrayList<java.util.concurrent.Future<Set<String>>>();
            for (int i = 0; i < 3; i++) calls.add(pool.submit(() -> executor.tokenGroups(pat())));
            for (var future : calls) assertTrue(future.get(10, java.util.concurrent.TimeUnit.SECONDS).contains("engineering"));
            assertEquals(3, refreshCalls);
        } finally { pool.shutdownNow(); }
    }

    private TokenRequest pat() { return new TokenRequest("alice", configs.get(0), roles); }

    private void enableRefresh(java.nio.file.Path path) {
        settings.put("PatMode", "refresh");
        settings.put("PatEncryptionKey", Base64.getEncoder().encodeToString(new byte[32]));
        settings.put("Scopes", "openid profile groups offline_access");
        executor = new AuthenticationExecutor(client, clock, path);
    }

    @Test void debugTracksBrowserAndRefreshWithoutCredentials(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        settings.put("Prompt", "login");
        settings.put("TokenEndpointAuthMethod", "client_secret_post");
        List<String> privateValues = new ArrayList<>(List.of("client-secret", "refresh-1", "refresh-2", "code-123",
            "access-token", "subject-123", "alice", "engineering", "platform", "eyJ", issuer, settings.get("PatEncryptionKey")));
        String logs = DebugLogTest.capture(() -> {
            var start = DebugLogTest.trace(this::login);
            var params = parameters(start);
            privateValues.addAll(List.of(nonce, challenge, params.get("state")));
            var session = DebugLogTest.trace(() -> callback(start, params));
            privateValues.add(session.get("session_handle"));
            DebugLogTest.trace(() -> authenticate(session));
            DebugLogTest.trace(() -> executor.tokenGroups(pat()));
        });
        for (String expected : List.of("pkce=S256 prompt=login", "auth_method=client_secret_post",
            "endpoint=TOKEN status=200 duration_ms=", "ID token validated algorithm=RS256",
            "Groups resolved source=userinfo count=2", "role=configrepo-admins match=all matched=true",
            "Authentication completed matched_roles=2", "PAT validation started mode=refresh", "Refresh token renewal completed"))
            assertTrue(logs.contains(expected), expected);
        for (String value : privateValues) assertFalse(logs.contains(value));
        assertEquals(4, DebugLogTest.ids(logs, "request_id").size());
        assertEquals(1, DebugLogTest.ids(logs, "flow_id").size());
        for (String stage : List.of("Authorization initiated", "Callback state validated", "Authentication completed"))
            assertTrue(logs.lines().anyMatch(line -> line.contains(stage) && line.contains("flow_id=")));
        assertFalse(logs.lines().anyMatch(line -> line.contains("PAT validation") && line.contains("flow_id=")));
    }

    @Test void encryptedGrantSurvivesReloadAndRotatesWithBrowser(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        settings.put("TokenEndpointAuthMethod", "client_secret_post");
        var session = credentials();
        authenticate(session);
        try (var paths = java.nio.file.Files.list(dir)) {
            var file = paths.findFirst().orElseThrow();
            String bytes = new String(java.nio.file.Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
            assertFalse(bytes.contains("refresh-1"));
            assertFalse(bytes.contains("subject-123"));
        }
        assertEquals(Set.of("engineering", "platform"), executor.tokenGroups(pat()));
        clock.advance(3601);
        authenticate(session);
        currentGroups.clear();
        executor = new AuthenticationExecutor(client, clock, dir);
        assertEquals(Set.of(), executor.tokenGroups(pat()));
        assertEquals(3, refreshCalls);
        assertThrows(Exception.class, () -> executor.tokenGroups(new TokenRequest("bob", configs.get(0), roles)));
        settings.put("AllowedGroups", "engineering");
        assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
    }

    @Test void refusesTamperedGrant(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        credentials();
        try (var paths = java.nio.file.Files.list(dir)) {
            var file = paths.findFirst().orElseThrow();
            byte[] bytes = java.nio.file.Files.readAllBytes(file);
            bytes[bytes.length - 1] ^= 1;
            java.nio.file.Files.write(file, bytes);
        }
        assertThrows(javax.crypto.AEADBadTagException.class, () -> executor.tokenGroups(pat()));
        assertEquals(0, refreshCalls);
    }

    @Test void missingStoredGrantSkipsTokenEndpoint(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        var failure = assertThrows(GrantFailure.class, () -> executor.tokenGroups(pat()));
        assertEquals(GrantFailure.Reason.GRANT_NOT_FOUND, failure.reason());
        assertEquals(0, tokenCalls);
    }

    @Test void missingRefreshTokenSkipsRenewal(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        omitRefreshToken = true;
        authenticate(credentials());
        var failure = assertThrows(GrantFailure.class, () -> executor.tokenGroups(pat()));
        assertEquals(GrantFailure.Reason.LOGIN_MISSING_REFRESH_TOKEN, failure.reason());
        assertEquals(0, refreshCalls);
    }

    @Test void changedSubjectCannotAuthorize(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        credentials();
        tokenModifier = b -> b.subject("changed");
        assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
    }

    @Test void idTokenGrantNeedsFreshSignedIdentity(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        enableRefresh(dir);
        settings.put("GroupsSource", "id_token");
        credentials();
        assertEquals(Set.of("engineering","platform"), executor.tokenGroups(pat()));
        omitRefreshIdToken = true;
        assertThrows(Exception.class, () -> executor.tokenGroups(pat()));
    }

    @ParameterizedTest @ValueSource(strings = {"api","scim"})
    void authenticatedLookupChecksUniqueActiveIdentityAndGroups(String mode) throws Exception {
        settings.put("PatMode", mode);
        settings.put("PatLookupUrl", issuer + "/users");
        settings.put("PatLookupToken", "service-credential");
        boolean scim = mode.equals("scim");
        Map<String,Object> user = new LinkedHashMap<>(Map.of("active",true, "sub","subject-123",
            "preferred_username","alice", "id","123", "userName","alice",
            "groups", scim ? List.of(Map.of("display","engineering")) : List.of("engineering")));
        Map<String,Object> page = new LinkedHashMap<>(Map.of("totalResults",1, "Resources", List.of(user)));
        server.createContext("/tenant/users", exchange -> {
            if (!"Bearer service-credential".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                respond(exchange,401,"{}"); return;
            }
            respond(exchange,200,JSON.toJson(scim ? page : user));
        });
        assertEquals(Set.of("engineering"),executor.tokenGroups(pat()));
        user.put("active", false);
        assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
        user.put("active", true);
        user.put(scim ? "userName" : "preferred_username","mallory");
        assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
        user.put(scim ? "userName" : "preferred_username","alice");
        if (scim) {
            page.put("totalResults",2);
            assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
            page.put("totalResults",1);
        }
        settings.put("AllowedGroups","platform");
        assertThrows(IllegalArgumentException.class, () -> executor.tokenGroups(pat()));
    }
}
