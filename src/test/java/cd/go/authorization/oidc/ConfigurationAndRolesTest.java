package cd.go.authorization.oidc;

import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.RoleConfig;
import com.google.gson.*;
import org.junit.jupiter.api.Test;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class ConfigurationAndRolesTest {
    private Map<String, String> valid() {
        return new HashMap<>(Map.of("IssuerUrl", "https://issuer.example.com/realm", "ClientId", "gocd", "ClientSecret", "secret"));
    }
    @Test void secureDefaultsAndConditionalSecretValidation() {
        var settings = valid();
        assertTrue(new OidcConfiguration(settings).validate().isEmpty());
        settings.remove("ClientSecret");
        assertFalse(new OidcConfiguration(settings).validate().isEmpty());
        settings.put("TokenEndpointAuthMethod", "none");
        assertTrue(new OidcConfiguration(settings).validate().isEmpty());
    }
    @Test void unsupportedPromptValuesAreRejected() {
        var settings = valid();
        for (String value : List.of("invalid", "login consent", "none")) {
            settings.put("Prompt", value);
            assertTrue(new OidcConfiguration(settings).validate().stream().anyMatch(e -> e.get("key").equals("Prompt")));
        }
    }
    @Test void insecureAlgorithmsAndUnknownSettingsAreRejected() {
        var settings = valid(); settings.put("SigningAlgorithms", "none,HS256"); settings.put("SkipTlsVerify", "true");
        var errors = new OidcConfiguration(settings).validate();
        assertTrue(errors.stream().anyMatch(e -> e.get("key").equals("SigningAlgorithms")));
        assertTrue(errors.stream().anyMatch(e -> e.get("key").equals("SkipTlsVerify")));
    }
    @Test void developmentHttpIsRestrictedToLoopbackAndRequiresExplicitOptIn() {
        var settings = valid(); settings.put("IssuerUrl", "http://127.0.0.1:8080/realm");
        assertFalse(new OidcConfiguration(settings).validate().isEmpty());
        settings.put("AllowInsecureHttp", "true");
        assertTrue(new OidcConfiguration(settings).validate().isEmpty());
        var config = new OidcConfiguration(settings);
        assertThrows(Exception.class, () -> config.endpoint("http://idp.example.com"));
        assertThrows(Exception.class, () -> config.endpoint("https://user:password@idp.example.com"));
        assertThrows(Exception.class, () -> config.endpoint("https://idp.example.com/#fragment"));
    }
    @Test void effectiveDefaultsProduceStableFingerprintsButPolicyChangesDoNot() {
        var settings = valid(); String initial = new OidcConfiguration(settings).fingerprint();
        settings.put("GroupsClaim", "groups");
        assertEquals(initial, new OidcConfiguration(settings).fingerprint());
        settings.put("AllowedGroups", "engineering");
        assertNotEquals(initial, new OidcConfiguration(settings).fingerprint());
    }
    @Test void mapsExactGroupsWithinTheirOwnAuthConfigIncludingLdapStyleNames() {
        String group = "CN=Platform Team,OU=Groups,DC=example,DC=com";
        List<RoleConfig> roles = List.of(
            new RoleConfig("deploy", "company", Map.of("Groups", group)),
            new RoleConfig("all", "company", Map.of("Groups", group + "\nengineering", "Match", "all")),
            new RoleConfig("other", "unrelated", Map.of("Groups", group)),
            new RoleConfig("case", "company", Map.of("Groups", group.toLowerCase(Locale.ROOT))));
        assertEquals(List.of("deploy"), RoleMapper.roles("company", Set.of(group), roles));
        assertEquals(List.of("deploy", "all"), RoleMapper.roles("company", Set.of(group, "engineering"), roles));
        assertEquals(List.of(), RoleMapper.roles("company", Set.of(), roles));
    }
    @Test void invalidOrEmptyRoleMappingsCannotGrantAccess() {
        assertFalse(RoleMapper.validate(Map.of("Groups", "")).isEmpty());
        assertFalse(RoleMapper.validate(Map.of("Groups", "eng", "Match", "wildcard")).isEmpty());
        assertThrows(Exception.class, () -> RoleMapper.roles("company", Set.of(),
            List.of(new RoleConfig("admin", "company", Map.of("Groups", "", "Match", "all")))));
    }
    @Test void nestedGroupClaimsAndLiteralDottedKeysAreSupported() {
        JsonObject claims = JsonParser.parseString("{\"sub\":\"subject\",\"realm_access\":{\"roles\":[\"engineering\"]}}").getAsJsonObject();
        assertEquals(Set.of("engineering"), Identity.groups(claims, "realm_access.roles"));
        claims.add("realm_access.roles", new Gson().toJsonTree(List.of("literal")));
        assertEquals(Set.of("literal"), Identity.groups(claims, "realm_access.roles"));
        assertEquals(Set.of(), Identity.groups(claims, "missing"));
        claims.addProperty("groups", 123);
        assertThrows(Exception.class, () -> Identity.groups(claims, "groups"));
    }
    @Test void emailDomainRestrictionsRequireExactDomainAndVerifiedEmail() {
        var settings = valid(); settings.put("AllowedEmailDomains", "example.com"); settings.put("RequireVerifiedEmail", "false");
        var config = new OidcConfiguration(settings);
        JsonObject profile = JsonParser.parseString("{\"sub\":\"subject\",\"email\":\"alice@example.com\",\"email_verified\":true}").getAsJsonObject();
        assertEquals("subject", Identity.from(profile, profile, config).username());
        profile.addProperty("email", "alice@attackerexample.com");
        assertThrows(Exception.class, () -> Identity.from(profile, profile, config));
        profile.addProperty("email", "alice@example.com"); profile.addProperty("email_verified", false);
        assertThrows(Exception.class, () -> Identity.from(profile, profile, config));
        profile.addProperty("email_verified", "true");
        assertThrows(Exception.class, () -> Identity.from(profile, profile, config));
    }
    @Test void sessionHandlesAreOneUseWhenConsumedAndCapacityIsBounded() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-07T12:00:00Z"), ZoneOffset.UTC);
        var store = new SessionStore<String>(clock, 1, 10, 10);
        String handle = store.put("value", clock.instant().plusSeconds(60).getEpochSecond(), 5);
        assertThrows(Exception.class, () -> store.put("extra", clock.instant().plusSeconds(60).getEpochSecond(), 5));
        assertEquals("value", store.consume(handle));
        assertThrows(Exception.class, () -> store.consume(handle));
        String expired = store.put("expired", clock.instant().minusSeconds(1).getEpochSecond(), 5);
        assertThrows(Exception.class, () -> store.get(expired));
    }
    @Test void weightsAreReleasedOnResizeRemovalAndExpiry() {
        Clock clock = Clock.fixed(Instant.EPOCH, ZoneOffset.UTC);
        var store = new SessionStore<String>(clock, 4, 8, 10);
        String first = store.put("first", 100, 6);
        assertThrows(IllegalArgumentException.class, () -> store.put("oversized", 200, 9));
        String second = store.put("second", 200, 4);
        assertThrows(IllegalArgumentException.class, () -> store.resize(second, 5));
        assertEquals("first", store.get(first));
        store.resize(first, 2);
        store.resize(second, 8);
        store.remove(second);
        store.put("expired", -1, 8);
        assertEquals("first", store.get(first));
        store.put("replacement", 100, 8);
    }
}
