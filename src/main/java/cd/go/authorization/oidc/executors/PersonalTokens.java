package cd.go.authorization.oidc.executors;

import cd.go.authorization.oidc.DebugLog;
import cd.go.authorization.oidc.OidcClient;
import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.*;
import com.google.gson.*;
import java.nio.file.Path;
import java.time.Clock;
import java.util.*;

final class PersonalTokens {
    private final OidcClient client;
    private final GrantStore store;
    private final Clock clock;
    record Renewal(Identity identity, String access, long expires, long idExpires) {}

    PersonalTokens(OidcClient client, Path directory, Clock clock) {
        this.clock = clock;
        this.client = client;
        store = new GrantStore(directory);
    }
    void verifyStorage() throws Exception { store.verify(); }

    void register(AuthConfig auth, Identity identity, String nonce, String refresh) throws Exception {
        var slot = store.new Slot(auth.id(), auth.settings(), identity.username());
        synchronized (slot.lock) {
            var existing = slot.read();
            if (existing != null && !existing.subject().equals(identity.subject()))
                throw new IllegalArgumentException("Username already bound to another subject");
            slot.save(new GrantStore.Grant(identity.subject(), nonce, refresh));
        }
    }

    Set<String> groups(TokenRequest request) throws Exception {
        AuthConfig auth = Objects.requireNonNull(request.auth_config());
        OidcConfiguration config = auth.settings();
        String user = request.username();
        if (user == null || user.isBlank() || user.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Invalid username");
        if ("disabled".equals(config.get("PatMode"))) throw new IllegalArgumentException("PAT disabled");
        config.requireValid();
        DebugLog.event("PAT validation started mode=" + config.get("PatMode"));
        if ("refresh".equals(config.get("PatMode")))
            return renew(auth.id(), config, user, null, client.discover(config)).identity().groups();
        boolean scim = "scim".equals(config.get("PatMode"));
        String query = scim ? OidcClient.form(Map.of("filter", "userName eq " + new Gson().toJson(user), "count", "2"))
            : OidcClient.form(Map.of("username", user));
        JsonObject profile = client.lookup(config, query, scim);
        if (scim) {
            JsonArray users = profile.getAsJsonArray("Resources");
            if (!profile.has("totalResults") || !profile.getAsJsonPrimitive("totalResults").isNumber() ||
                profile.get("totalResults").getAsBigDecimal().intValueExact() != 1 || users == null || users.size() != 1)
                throw new IllegalArgumentException("Expected one SCIM user");
            profile = users.get(0).getAsJsonObject();
        }
        if (!new JsonPrimitive(true).equals(profile.get("active"))) throw new IllegalArgumentException("Inactive user");
        if (!scim) {
            Identity identity = Identity.from(profile, profile, config, Identity.Source.API);
            if (!user.equals(identity.username())) throw new IllegalArgumentException("Lookup username mismatch");
            return identity.groups();
        }
        if (!user.equals(Identity.required(profile, "userName"))) throw new IllegalArgumentException("SCIM username mismatch");
        JsonObject normalized = new JsonObject();
        normalized.addProperty("sub", Identity.required(profile, "id"));
        normalized.addProperty("preferred_username", user);
        JsonArray groups = new JsonArray();
        if (profile.has("groups")) {
            for (JsonElement group : profile.getAsJsonArray("groups"))
                groups.add(Identity.required(group.getAsJsonObject(), "display"));
        }
        normalized.add("groups", groups);
        // SCIM primary is not proof of email verification.
        if (profile.has("emails")) {
            for (JsonElement value : profile.getAsJsonArray("emails")) {
                var email = value.getAsJsonObject();
                if (new JsonPrimitive(true).equals(email.get("primary"))) {
                    if (normalized.has("email")) throw new IllegalArgumentException("Ambiguous email");
                    normalized.addProperty("email", Identity.required(email, "value"));
                    normalized.add("email_verified", email.get("verified"));
                }
            }
        }
        var policy = new OidcConfiguration(Map.of("UsernameClaim", "preferred_username",
            "AllowedGroups", config.get("AllowedGroups"), "AllowedEmailDomains", config.get("AllowedEmailDomains"),
            "RequireVerifiedEmail", config.get("RequireVerifiedEmail")));
        return Identity.from(normalized, normalized, policy, Identity.Source.SCIM).groups();
    }

    Renewal renew(String id, OidcConfiguration config, String username, String expectedSubject,
                  OidcClient.Metadata metadata) throws Exception {
        var slot = store.new Slot(id, config, username);
        synchronized (slot.lock) {
            var grant = slot.read();
            if (grant == null) throw new GrantFailure(GrantFailure.Reason.GRANT_NOT_FOUND);
            if (grant.refresh().isBlank()) throw new GrantFailure(GrantFailure.Reason.LOGIN_MISSING_REFRESH_TOKEN);
            if (expectedSubject != null && !expectedSubject.equals(grant.subject()))
                throw new GrantFailure(GrantFailure.Reason.GRANT_SUBJECT_MISMATCH);
            JsonObject tokens = client.token(config, metadata, Map.of("grant_type", "refresh_token", "refresh_token", grant.refresh()));
            String access = Identity.required(tokens, "access_token");
            long expiry = client.tokenExpiry(tokens);
            JsonObject claims = null;
            long idExpiry = 0;
            if (tokens.has("id_token")) {
                claims = client.validateIdToken(config, metadata, Identity.required(tokens, "id_token"), grant.nonce(), false, access);
                if (!grant.subject().equals(Identity.required(claims, "sub"))) throw new IllegalArgumentException("Changed subject");
                idExpiry = claims.get("exp").getAsLong();
            }
            if (tokens.has("refresh_token"))
                slot.save(new GrantStore.Grant(grant.subject(), grant.nonce(), Identity.required(tokens, "refresh_token")));
            JsonObject profile;
            if ("userinfo".equals(config.get("GroupsSource"))) {
                profile = client.userinfo(config, metadata, access, grant.subject());
            } else {
                if (claims == null || idExpiry <= clock.instant().getEpochSecond())
                    throw new IllegalArgumentException("Refresh requires a current ID token");
                profile = claims;
            }
            Identity identity = Identity.from(profile, profile, config);
            if (!username.equals(identity.username())) throw new IllegalArgumentException("Changed username");
            return new Renewal(identity, access, expiry, idExpiry);
        }
    }
}
