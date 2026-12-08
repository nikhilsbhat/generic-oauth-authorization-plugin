package cd.go.authorization.oidc;

import cd.go.authorization.oidc.models.OidcConfiguration;
import cd.go.authorization.oidc.models.RoleMapper;
import cd.go.authorization.oidc.requests.Requests.RoleConfig;
import com.google.gson.*;
import org.junit.jupiter.api.Test;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/** Verify that the editable local realm and GoCD role-mapping fixtures agree. */
class OidcFixtureTest {
    @Test void configuredUsersMatchTheExpectedRolesUsingTheRealPluginMapper() throws Exception {
        Gson json = new Gson();
        JsonObject realm = JsonParser.parseString(Files.readString(Path.of("dev/oidc/gocd-local-realm.json"))).getAsJsonObject();
        JsonObject fixture = JsonParser.parseString(Files.readString(Path.of("dev/oidc/role-mappings.json"))).getAsJsonObject();
        JsonObject expected = fixture.getAsJsonObject("expected_roles_by_user");
        List<RoleConfig> mappings = Arrays.asList(json.fromJson(fixture.get("role_configs"), RoleConfig[].class));
        Set<String> knownGroups = new HashSet<>();
        for (JsonElement group : realm.getAsJsonArray("groups")) knownGroups.add(group.getAsJsonObject().get("name").getAsString());
        for (RoleConfig mapping : mappings) {
            assertTrue(RoleMapper.validate(mapping.configuration()).isEmpty(), mapping.name());
            assertEquals("local-oidc", mapping.auth_config_id());
            assertTrue(knownGroups.containsAll(OidcConfiguration.groupLines(mapping.configuration().get("Groups"))), mapping.name());
        }
        Set<String> users = new HashSet<>();
        for (JsonElement entry : realm.getAsJsonArray("users")) {
            JsonObject user = entry.getAsJsonObject();
            String username = user.get("username").getAsString();
            assertTrue(users.add(username), "Duplicate fixture user");
            assertTrue(expected.has(username), "Missing expected role list for " + username);
            Set<String> groups = new LinkedHashSet<>();
            for (JsonElement group : user.getAsJsonArray("groups")) {
                String path = group.getAsString();
                assertTrue(path.startsWith("/") && path.indexOf('/', 1) < 0, "Fixture expects flat group names");
                assertTrue(knownGroups.contains(path.substring(1)), "Unknown group for " + username);
                groups.add(path.substring(1));
            }
            List<String> expectedRoles = Arrays.asList(json.fromJson(expected.get(username), String[].class));
            assertEquals(expectedRoles, RoleMapper.roles("local-oidc", groups, mappings), username);
            assertEquals(List.of(), RoleMapper.roles("other-issuer", groups, mappings), "Roles crossed auth configuration boundary");
        }
        assertEquals(expected.keySet(), users, "Expected role matrix must cover exactly the configured users");
    }
}
