package cd.go.authorization.oidc.models;

import cd.go.authorization.oidc.DebugLog;
import cd.go.authorization.oidc.requests.Requests.RoleConfig;
import java.util.*;

public final class RoleMapper {
    private RoleMapper() {}
    public static List<Map<String, String>> validate(Map<String, String> settings) {
        List<Map<String, String>> errors = new ArrayList<>();
        if (settings == null || OidcConfiguration.groupLines(settings.getOrDefault("Groups", "")).isEmpty())
            errors.add(Map.of("key", "Groups", "message", "At least one group is required"));
        if (settings != null) {
            if (!Set.of("any", "all").contains(settings.getOrDefault("Match", "any")))
                errors.add(Map.of("key", "Match", "message", "Use any or all"));
            settings.keySet().stream().filter(k -> !Set.of("Groups", "Match").contains(k))
                .forEach(k -> errors.add(Map.of("key", k, "message", "Unknown role configuration field")));
        }
        return errors;
    }
    public static List<String> roles(String configId, Set<String> groups, List<RoleConfig> roles) {
        Set<String> result = new LinkedHashSet<>();
        for (RoleConfig role : roles == null ? List.<RoleConfig>of() : roles) {
            if (!Objects.equals(configId, role.auth_config_id())) continue;
            if (!validate(role.configuration()).isEmpty()) throw new IllegalArgumentException("Invalid role mapping");
            Set<String> expected = OidcConfiguration.groupLines(role.configuration().get("Groups"));
            boolean matches = "all".equals(role.configuration().getOrDefault("Match", "any"))
                ? groups.containsAll(expected) : !Collections.disjoint(groups, expected);
            DebugLog.role(role.name(), role.configuration().getOrDefault("Match", "any"), matches);
            if (matches) result.add(Objects.requireNonNull(role.name()));
        }
        return List.copyOf(result);
    }
}
