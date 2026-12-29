package cd.go.authorization.oidc;

import cd.go.authorization.oidc.models.Identity;
import cd.go.authorization.oidc.models.OidcConfiguration;
import com.google.gson.*;
import com.thoughtworks.go.plugin.api.logging.Logger;
import com.nimbusds.jose.*;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jwt.*;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;

/** OIDC wire protocol. Every endpoint is administrator-configured or discovered from the trusted issuer. */
public final class OidcClient {
    private static final Logger LOG = Logger.getLoggerFor(OidcClient.class);
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    private final Clock clock;
    public OidcClient(Clock clock) { this.clock = clock; }

    public record Metadata(String issuer, String authorizationEndpoint, String tokenEndpoint,
                           String jwksUri, String userinfoEndpoint, Set<String> algorithms) {}

    public Metadata discover(OidcConfiguration config) throws Exception {
        config.requireValid();
        String issuer = config.get("IssuerUrl");
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        JsonObject data = get(Endpoint.DISCOVERY, config.endpoint(base + "/.well-known/openid-configuration"), null);
        if (!issuer.equals(Identity.required(data, "issuer"))) throw new IllegalArgumentException("Discovery issuer does not match IssuerUrl");
        String authorization = endpoint(data, "authorization_endpoint", config);
        String token = endpoint(data, "token_endpoint", config);
        String jwks = endpoint(data, "jwks_uri", config);
        String userinfo = data.has("userinfo_endpoint") ? endpoint(data, "userinfo_endpoint", config) : null;
        if (config.get("GroupsSource").equals("userinfo") && userinfo == null)
            throw new IllegalArgumentException("The configured issuer must expose UserInfo for GroupsSource=userinfo");
        if (!strings(data, "response_types_supported").contains("code"))
            throw new IllegalArgumentException("Issuer does not advertise authorization code flow");
        if (data.has("code_challenge_methods_supported") && !strings(data, "code_challenge_methods_supported").contains("S256"))
            throw new IllegalArgumentException("Issuer does not support PKCE S256");
        Set<String> methods = data.has("token_endpoint_auth_methods_supported")
            ? strings(data, "token_endpoint_auth_methods_supported") : Set.of("client_secret_basic");
        if (!methods.contains(config.get("TokenEndpointAuthMethod")))
            throw new IllegalArgumentException("Issuer does not support the configured token endpoint authentication method");
        Set<String> algorithms = strings(data, "id_token_signing_alg_values_supported");
        if (Collections.disjoint(algorithms, config.list("SigningAlgorithms")))
            throw new IllegalArgumentException("Issuer does not support the configured signing algorithms");
        DebugLog.event("OIDC discovery validated");
        return new Metadata(issuer, authorization, token, jwks, userinfo, algorithms);
    }
    private static String endpoint(JsonObject data, String key, OidcConfiguration config) {
        return config.endpoint(Identity.required(data, key)).toString();
    }
    private static Set<String> strings(JsonObject data, String key) {
        if (!data.has(key) || !data.get(key).isJsonArray()) throw new IllegalArgumentException("Invalid discovery metadata");
        Set<String> values = new HashSet<>();
        for (JsonElement element : data.getAsJsonArray(key)) {
            if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) throw new IllegalArgumentException("Invalid discovery metadata");
            values.add(element.getAsString());
        }
        return values;
    }

    public JsonObject token(OidcConfiguration config, Metadata metadata, Map<String, String> parameters) throws Exception {
        Map<String, String> form = new LinkedHashMap<>(parameters);
        String authorization = null;
        switch (config.get("TokenEndpointAuthMethod")) {
            case "client_secret_basic" -> authorization = "Basic " + Base64.getEncoder().encodeToString(
                (encode(config.get("ClientId")) + ":" + encode(config.get("ClientSecret"))).getBytes(StandardCharsets.UTF_8));
            case "client_secret_post" -> {
                form.put("client_id", config.get("ClientId"));
                form.put("client_secret", config.get("ClientSecret"));
            }
            case "none" -> form.put("client_id", config.get("ClientId"));
            default -> throw new IllegalArgumentException("Unsupported token authentication method");
        }
        HttpRequest.Builder request = request(config.endpoint(metadata.tokenEndpoint()))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form(form)));
        if (authorization != null) request.header("Authorization", authorization);
        boolean refresh = "refresh_token".equals(parameters.get("grant_type"));
        String action = refresh ? "Refresh token renewal" : "Token exchange";
        DebugLog.event(action + " started auth_method=" + config.get("TokenEndpointAuthMethod"));
        JsonObject result = send(Endpoint.TOKEN, request.build());
        if ("refresh".equals(config.get("PatMode")) && "authorization_code".equals(parameters.get("grant_type"))) {
            String summary = exchangeSummary(result, config.list("Scopes").contains("offline_access"));
            if (present(result, "refresh_token")) LOG.info(summary + DebugLog.context());
            else LOG.warn(summary + DebugLog.context());
        }
        if (!"Bearer".equalsIgnoreCase(Identity.required(result, "token_type")))
            throw new IllegalArgumentException("Only Bearer access tokens are supported");
        Identity.required(result, "access_token");
        DebugLog.event(action + " completed");
        return result;
    }

    // Only derived flags and a bounded lifetime. Never log token values, arbitrary scopes or provider errors.
    static String exchangeSummary(JsonObject tokens, boolean requested) {
        String granted = "unknown";
        if (present(tokens, "scope")) {
            String scope = tokens.get("scope").getAsString();
            if (scope.chars().allMatch(c -> c >= 32 && c <= 126 && c != '"' && c != 92))
                granted = Boolean.toString(Arrays.asList(scope.split(" +")).contains("offline_access"));
        }
        String lifetime = "unknown";
        JsonElement expires = tokens.get("expires_in");
        if (expires != null && expires.isJsonPrimitive() && expires.getAsJsonPrimitive().isNumber()) {
            try {
                long seconds = expires.getAsBigDecimal().longValueExact();
                if (seconds > 0 && seconds <= 365L * 86400) lifetime = Long.toString(seconds);
            } catch (ArithmeticException | NumberFormatException ignored) {
                // Diagnostics must not affect the token validation result.
            }
        }
        return "OIDC authorization-code response access_token_present=" + present(tokens, "access_token")
            + " id_token_present=" + present(tokens, "id_token")
            + " refresh_token_present=" + present(tokens, "refresh_token")
            + " offline_access_requested=" + requested + " offline_access_granted=" + granted
            + " expires_in=" + lifetime;
    }

    private static boolean present(JsonObject tokens, String name) {
        JsonElement value = tokens.get(name);
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
            && !value.getAsString().isBlank();
    }

    public JsonObject userinfo(OidcConfiguration config, Metadata metadata, String accessToken, String subject) throws Exception {
        if (metadata.userinfoEndpoint() == null) throw new IllegalArgumentException("Issuer has no UserInfo endpoint");
        JsonObject claims = get(Endpoint.USERINFO, config.endpoint(metadata.userinfoEndpoint()), "Bearer " + accessToken);
        if (!subject.equals(Identity.required(claims, "sub"))) throw new IllegalArgumentException("UserInfo subject mismatch");
        DebugLog.event("UserInfo subject validated");
        return claims;
    }

    public JsonObject validateIdToken(OidcConfiguration config, Metadata metadata, String token,
                                      String nonce, boolean requireNonce, String accessToken) throws Exception {
        DebugLog.event("ID token validation started");
        SignedJWT jwt = SignedJWT.parse(token);
        String algorithm = jwt.getHeader().getAlgorithm().getName();
        if (!config.list("SigningAlgorithms").contains(algorithm) || !metadata.algorithms().contains(algorithm))
            throw new IllegalArgumentException("ID token signing algorithm is not allowed");
        if (jwt.getHeader().getType() != null && !JOSEObjectType.JWT.equals(jwt.getHeader().getType()))
            throw new IllegalArgumentException("Unexpected ID token type");
        JWKSet jwks = JWKSet.parse(get(Endpoint.JWKS, config.endpoint(metadata.jwksUri()), null).toString()).toPublicJWKSet();
        DefaultJWTProcessor<com.nimbusds.jose.proc.SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(jwt.getHeader().getAlgorithm(), new ImmutableJWKSet<>(jwks)));
        processor.setJWTClaimsSetVerifier((claims, context) -> { /* Mandatory checks below use the injectable clock. */ });
        JWTClaimsSet claims = processor.process(jwt, null);
        Instant now = clock.instant();
        if (!config.get("IssuerUrl").equals(claims.getIssuer()) ||
            claims.getAudience() == null || !claims.getAudience().contains(config.get("ClientId")))
            throw new IllegalArgumentException("ID token issuer or audience mismatch");
        String authorizedParty = claims.getStringClaim("azp");
        if ((claims.getAudience().size() > 1 && authorizedParty == null) ||
            (authorizedParty != null && !authorizedParty.equals(config.get("ClientId"))))
            throw new IllegalArgumentException("ID token authorized party mismatch");
        if (claims.getExpirationTime() == null || !claims.getExpirationTime().toInstant().isAfter(now.minusSeconds(60)) ||
            claims.getIssueTime() == null || claims.getIssueTime().toInstant().isAfter(now.plusSeconds(60)) ||
            !claims.getExpirationTime().after(claims.getIssueTime()) ||
            (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().toInstant().isAfter(now.plusSeconds(60))))
            throw new IllegalArgumentException("ID token is expired or has invalid timestamps");
        String tokenNonce = claims.getStringClaim("nonce");
        if ((requireNonce || tokenNonce != null) && !constantTimeEquals(nonce, tokenNonce))
            throw new IllegalArgumentException("ID token nonce mismatch");
        String atHash = claims.getStringClaim("at_hash");
        if (atHash != null) {
            byte[] hash = MessageDigest.getInstance("SHA-" + algorithm.substring(2))
                .digest(accessToken.getBytes(StandardCharsets.US_ASCII));
            String expected = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(hash, hash.length / 2));
            if (!constantTimeEquals(expected, atHash)) throw new IllegalArgumentException("Access token hash mismatch");
        }
        JsonObject result = JsonParser.parseString(claims.toString()).getAsJsonObject();
        Identity.required(result, "sub");
        DebugLog.event("ID token validated algorithm=" + algorithm);
        return result;
    }

    public long tokenExpiry(JsonObject tokens) {
        JsonElement expires = tokens.get("expires_in");
        if (expires == null || !expires.isJsonPrimitive() || !expires.getAsJsonPrimitive().isNumber())
            throw new IllegalArgumentException("Token endpoint must return numeric expires_in");
        long seconds;
        try { seconds = expires.getAsBigDecimal().longValueExact(); }
        catch (ArithmeticException e) { throw new IllegalArgumentException("Invalid token lifetime"); }
        if (seconds <= 0 || seconds > 365L * 86400) throw new IllegalArgumentException("Invalid token lifetime");
        return clock.instant().plusSeconds(seconds).getEpochSecond();
    }

    private JsonObject get(Endpoint endpoint, URI uri, String authorization) throws Exception {
        HttpRequest.Builder request = request(uri).GET();
        if (authorization != null) request.header("Authorization", authorization);
        return send(endpoint, request.build());
    }
    private HttpRequest.Builder request(URI uri) {
        return HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15)).header("Accept", "application/json");
    }
    public JsonObject lookup(OidcConfiguration config, String query, boolean scim) throws Exception {
        URI uri = config.endpoint(config.get("PatLookupUrl") + "?" + query);
        return send(scim ? Endpoint.SCIM : Endpoint.USER_API, request(uri).setHeader("Accept", scim ? "application/scim+json, application/json" : "application/json")
            .header("Authorization", "Bearer " + config.get("PatLookupToken")).GET().build());
    }
    private enum Endpoint { DISCOVERY, TOKEN, JWKS, USERINFO, SCIM, USER_API }

    static final class EndpointFailure extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private final Endpoint endpoint;
        private final int status;

        private EndpointFailure(Endpoint endpoint, int status) {
            super("OIDC endpoint returned HTTP " + status);
            this.endpoint = endpoint;
            this.status = status;
        }

        String diagnostic() {
            return "endpoint=" + endpoint + " status=" + status;
        }
    }

    private JsonObject send(Endpoint endpoint, HttpRequest request) throws Exception {
        long start = System.nanoTime();
        HttpResponse<byte[]> response;
        try {
            response = http.send(request, ignored -> new LimitedBodySubscriber());
        } catch (Exception e) {
            DebugLog.event("HTTP request failed endpoint=" + endpoint + " duration_ms=" + DebugLog.elapsed(start));
            throw e;
        }
        DebugLog.event("HTTP response endpoint=" + endpoint + " status=" + response.statusCode()
            + " duration_ms=" + DebugLog.elapsed(start));
        // Never include response bodies, authorization codes, or tokens in diagnostics.
        if (response.statusCode() != 200) throw new EndpointFailure(endpoint, response.statusCode());
        String contentType = response.headers().firstValue("Content-Type").orElse("").split(";", 2)[0].trim();
        if (!"application/json".equalsIgnoreCase(contentType) && !(endpoint == Endpoint.SCIM && "application/scim+json".equalsIgnoreCase(contentType))) throw new IllegalArgumentException("OIDC endpoint must return application/json");
        JsonElement result = JsonParser.parseString(new String(response.body(), StandardCharsets.UTF_8));
        if (!result.isJsonObject()) throw new IllegalArgumentException("OIDC endpoint must return a JSON object");
        return result.getAsJsonObject();
    }
    private static final class LimitedBodySubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private long received;
        public CompletionStage<byte[]> getBody() { return delegate.getBody(); }
        public void onSubscribe(Flow.Subscription subscription) { this.subscription = subscription; delegate.onSubscribe(subscription); }
        public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) received += buffer.remaining();
            if (received > MAX_RESPONSE_BYTES) {
                subscription.cancel();
                delegate.onError(new IllegalArgumentException("OIDC response exceeds size limit"));
            } else delegate.onNext(buffers);
        }
        public void onError(Throwable error) { delegate.onError(error); }
        public void onComplete() { delegate.onComplete(); }
    }
    public static String form(Map<String, String> parameters) {
        return parameters.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
            .collect(java.util.stream.Collectors.joining("&"));
    }
    public static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
    public static boolean constantTimeEquals(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
