package cd.go.authorization.oidc.requests;

import cd.go.authorization.oidc.models.OidcConfiguration;
import java.util.List;
import java.util.Map;

public final class Requests {
    private Requests() {}
    public record AuthConfig(String id, Map<String, String> configuration) {
        public OidcConfiguration settings() { return new OidcConfiguration(configuration); }
    }
    public record RoleConfig(String name, String auth_config_id, Map<String, String> configuration) {}
    public record TokenRequest(String username, AuthConfig auth_config, List<RoleConfig> role_configs) {}
    public record Login(List<AuthConfig> auth_configs, String authorization_server_callback_url) {}
    public record Callback(List<AuthConfig> auth_configs, Map<String, String> auth_session) {}
    public record Authentication(Map<String, String> credentials, List<AuthConfig> auth_configs, List<RoleConfig> role_configs) {}
}
