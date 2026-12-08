package cd.go.authorization.oidc.executors;

import cd.go.authorization.oidc.models.OidcConfiguration;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class ConfigurationExecutor {
    private ConfigurationExecutor() {}
    public static List<Map<String, Object>> authMetadata() {
        return OidcConfiguration.FIELDS.stream().map(field -> Map.<String, Object>of("key", field.key(), "metadata",
            Map.of("required", field.required(), "secure", field.secure()))).toList();
    }
    public static List<Map<String, Object>> roleMetadata() {
        return List.of(Map.of("key", "Groups", "metadata", Map.of("required", true, "secure", false)),
            Map.of("key", "Match", "metadata", Map.of("required", false, "secure", false)));
    }
    public static Map<String, String> view(String resource) throws IOException {
        return Map.of("template", resource(resource));
    }
    public static String resource(String path) throws IOException {
        try (var stream = ConfigurationExecutor.class.getResourceAsStream("/" + path)) {
            if (stream == null) throw new IOException("Missing plugin resource");
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
