package cd.go.authorization.oidc;

import cd.go.authorization.oidc.executors.*;
import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.*;
import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import com.thoughtworks.go.plugin.api.*;
import com.thoughtworks.go.plugin.api.annotation.Extension;
import com.thoughtworks.go.plugin.api.exceptions.UnhandledRequestTypeException;
import com.thoughtworks.go.plugin.api.logging.Logger;
import com.thoughtworks.go.plugin.api.request.GoPluginApiRequest;
import com.thoughtworks.go.plugin.api.response.*;
import java.time.Clock;
import java.util.*;

@Extension
public final class OidcPlugin implements GoPlugin {
    public static final String PLUGIN_ID = "cd.go.authorization.oidc";
    private static final Gson JSON = new Gson();
    private static final Logger LOG = Logger.getLoggerFor(OidcPlugin.class);
    private static final String PREFIX = "go.cd.authorization.";
    private final OidcClient client;
    private final AuthenticationExecutor authentication;

    public OidcPlugin() {
        Clock clock = Clock.systemUTC();
        client = new OidcClient(clock);
        authentication = new AuthenticationExecutor(client, clock);
    }
    @Override public void initializeGoApplicationAccessor(GoApplicationAccessor accessor) { }
    @Override public GoPluginIdentifier pluginIdentifier() { return new GoPluginIdentifier("authorization", List.of("2.0")); }

    @Override public GoPluginApiResponse handle(GoPluginApiRequest request) throws UnhandledRequestTypeException {
        String name = request.requestName();
        switch (name) {
            case PREFIX + "authorization-server-url", PREFIX + "fetch-access-token", PREFIX + "authenticate-user",
                 PREFIX + "is-valid-user", PREFIX + "get-user-roles", PREFIX + "auth-config.verify-connection" -> {
                try (DebugLog trace = new DebugLog()) {
                    DebugLog.event("Request started operation=" + name.substring(PREFIX.length()));
                    var result = dispatch(request, name);
                    trace.completed(result.responseCode());
                    return result;
                }
            }
            default -> { return dispatch(request, name); }
        }
    }

    private GoPluginApiResponse dispatch(GoPluginApiRequest request, String name) throws UnhandledRequestTypeException {
        try {
            return switch (name) {
                case PREFIX + "get-capabilities" -> success(Map.of("supported_auth_type", "web", "can_authorize", true,
                    "can_search", false, "can_get_user_roles", true));
                case PREFIX + "get-icon" -> success(Map.of("content_type", "image/svg+xml", "data", Base64.getEncoder()
                    .encodeToString(ConfigurationExecutor.resource("icon.svg").getBytes(java.nio.charset.StandardCharsets.UTF_8))));
                case PREFIX + "auth-config.get-metadata" -> success(ConfigurationExecutor.authMetadata());
                case PREFIX + "auth-config.get-view" -> success(ConfigurationExecutor.view("auth-config.template.html"));
                case PREFIX + "auth-config.validate" -> success(configuration(request).validate());
                case PREFIX + "auth-config.verify-connection" -> verifyConnection(configuration(request));
                case PREFIX + "role-config.get-metadata" -> success(ConfigurationExecutor.roleMetadata());
                case PREFIX + "role-config.get-view" -> success(ConfigurationExecutor.view("role-config.template.html"));
                case PREFIX + "role-config.validate" -> success(RoleMapper.validate(properties(request)));
                case PREFIX + "authorization-server-url" -> success(authentication.authorizationUrl(parse(request, Login.class)));
                case PREFIX + "fetch-access-token" -> success(authentication.fetchAccessToken(parse(request, Callback.class), request.requestParameters()));
                case PREFIX + "authenticate-user" -> success(authentication.authenticate(parse(request, Authentication.class)));
                case PREFIX + "is-valid-user", PREFIX + "get-user-roles" -> {
                    TokenRequest lookup = parse(request, TokenRequest.class);
                    if (lookup.auth_config() == null || "disabled".equals(lookup.auth_config().settings().get("PatMode")))
                        yield response(403, Map.of("message", "Personal access tokens are disabled"));
                    Set<String> groups = authentication.tokenGroups(lookup);
                    DebugLog.event("PAT validation completed active=true groups=" + groups.size());
                    yield name.equals(PREFIX + "is-valid-user") ? success(Map.of())
                        : success(RoleMapper.roles(lookup.auth_config().id(), groups, lookup.role_configs()));
                }
                default -> throw new UnhandledRequestTypeException(name);
            };
        } catch (UnhandledRequestTypeException e) {
            throw e;
        } catch (Exception e) {
            // Exception messages can contain provider responses, JSON, URLs, or credentials; do not log them.
            String operation = switch (name) {
                case PREFIX + "is-valid-user" -> "PAT account validation";
                case PREFIX + "get-user-roles" -> "PAT role lookup";
                case PREFIX + "fetch-access-token" -> "callback";
                default -> "OIDC request";
            };
            String check = Arrays.stream(e.getStackTrace())
                .filter(frame -> frame.getClassName().startsWith("cd.go.authorization.oidc."))
                .findFirst().map(frame -> frame.getMethodName() + ":" + frame.getLineNumber()).orElse("unknown");
            String reason = e instanceof GrantFailure failure ? " reason=" + failure.reason().name() : "";
            if (e instanceof OidcClient.EndpointFailure failure) reason = " " + failure.diagnostic();
            LOG.warn(operation + " failed (" + e.getClass().getSimpleName() + ")" + reason + " check=" + check + DebugLog.context());
            return response(403, Map.of("message", "OIDC request failed. Check configuration or sign in again."));
        }
    }
    private GoPluginApiResponse verifyConnection(OidcConfiguration config) {
        var errors = config.validate();
        if (!errors.isEmpty()) return success(Map.of("status", "validation-failed", "message", "Invalid OIDC configuration", "errors", errors));
        try {
            client.discover(config);
            if (config.get("PatMode").equals("refresh")) authentication.verifyStorage();
            return success(Map.of("status", "success", "message", "Discovery and advertised capabilities verified; client credentials are checked during login"));
        } catch (Exception e) {
            DebugLog.event("Connection verification failed" + (e instanceof OidcClient.EndpointFailure failure
                ? " " + failure.diagnostic() : ""));
            return success(Map.of("status", "failure", "message", "Unable to verify OIDC discovery, capabilities or grant storage"));
        }
    }
    private static Map<String, String> properties(GoPluginApiRequest request) {
        Map<String, String> properties = JSON.fromJson(request.requestBody(), new TypeToken<Map<String, String>>() {}.getType());
        return properties == null ? Map.of() : properties;
    }
    private static OidcConfiguration configuration(GoPluginApiRequest request) { return new OidcConfiguration(properties(request)); }
    private static <T> T parse(GoPluginApiRequest request, Class<T> type) {
        return Objects.requireNonNull(JSON.fromJson(request.requestBody(), type));
    }
    private static GoPluginApiResponse success(Object value) { return response(200, value); }
    private static GoPluginApiResponse response(int status, Object value) {
        return new DefaultGoPluginApiResponse(status, JSON.toJson(value));
    }
}
