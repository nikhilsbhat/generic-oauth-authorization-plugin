package cd.go.authorization.oidc;

import com.google.gson.*;
import com.thoughtworks.go.plugin.api.annotation.Extension;
import com.thoughtworks.go.plugin.api.exceptions.UnhandledRequestTypeException;
import com.thoughtworks.go.plugin.api.request.DefaultGoPluginApiRequest;
import com.thoughtworks.go.plugin.api.response.GoPluginApiResponse;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class OidcPluginTest {
    private final OidcPlugin plugin = new OidcPlugin();
    private GoPluginApiResponse request(String name, String body) throws Exception {
        DefaultGoPluginApiRequest request = new DefaultGoPluginApiRequest("authorization", "2.0", "go.cd.authorization." + name);
        request.setRequestBody(body);
        return plugin.handle(request);
    }
    @Test void isDiscoverableAndDeclaresOnlySupportedCapabilities() throws Exception {
        assertTrue(OidcPlugin.class.isAnnotationPresent(Extension.class));
        var response = request("get-capabilities", "");
        assertEquals(200, response.responseCode());
        var capabilities = JsonParser.parseString(response.responseBody()).getAsJsonObject();
        assertEquals("web", capabilities.get("supported_auth_type").getAsString());
        assertTrue(capabilities.get("can_authorize").getAsBoolean());
        assertFalse(capabilities.get("can_search").getAsBoolean());
        assertTrue(capabilities.get("can_get_user_roles").getAsBoolean());
    }
    @Test void configMetadataMarksSecretsSecureAndBothViewsExposeAllFields() throws Exception {
        var metadata = JsonParser.parseString(request("auth-config.get-metadata", "").responseBody()).getAsJsonArray();
        var template = JsonParser.parseString(request("auth-config.get-view", "").responseBody()).getAsJsonObject().get("template").getAsString();
        for (JsonElement entry : metadata) {
            String key = entry.getAsJsonObject().get("key").getAsString();
            assertTrue(template.contains("ng-model=\"" + key + "\""), key);
            if (key.equals("ClientSecret") || key.equals("PatEncryptionKey") || key.equals("PatLookupToken")) assertTrue(entry.getAsJsonObject().getAsJsonObject("metadata").get("secure").getAsBoolean());
        }
        assertTrue(request("role-config.get-view", "").responseBody().contains("Groups"));
        assertEquals(2, JsonParser.parseString(request("role-config.get-metadata", "").responseBody()).getAsJsonArray().size());
    }
    @Test void invalidConfigurationReturnsFieldErrors() throws Exception {
        var response = request("auth-config.validate", "{}");
        assertEquals(200, response.responseCode());
        assertFalse(JsonParser.parseString(response.responseBody()).getAsJsonArray().isEmpty());
        assertEquals("validation-failed", JsonParser.parseString(request("auth-config.verify-connection", "{}").responseBody())
            .getAsJsonObject().get("status").getAsString());
    }
    @Test void unconfiguredPersonalAccessTokenValidationFailsClosed() throws Exception {
        assertEquals(403, request("is-valid-user", "{\"username\":\"alice\"}").responseCode());
    }
    @Test void unknownRequestsAreExplicitlyRejected() {
        assertThrows(UnhandledRequestTypeException.class, () -> request("unknown", "{}"));
    }
    @Test void errorsDoNotExposeSecretsOrRawRequests() throws Exception {
        String secret = "do-not-return-client-secret";
        var response = request("authenticate-user", "{\"credentials\":{\"access_token\":\"" + secret + "\"}}");
        assertEquals(403, response.responseCode());
        assertFalse(response.responseBody().contains(secret));
    }
    @Test void iconIsValidBase64Svg() throws Exception {
        var icon = JsonParser.parseString(request("get-icon", "").responseBody()).getAsJsonObject();
        assertEquals("image/svg+xml", icon.get("content_type").getAsString());
        assertTrue(new String(Base64.getDecoder().decode(icon.get("data").getAsString()), StandardCharsets.UTF_8).contains("<svg"));
    }
}
