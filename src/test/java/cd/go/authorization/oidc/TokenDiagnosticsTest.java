package cd.go.authorization.oidc;

import com.google.gson.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class TokenDiagnosticsTest {
    @Test void outputsOnlyDerivedFields() {
        JsonObject tokens = new JsonObject();
        tokens.addProperty("access_token", "secret-access");
        tokens.addProperty("id_token", "secret-id");
        tokens.addProperty("refresh_token", "secret-refresh");
        tokens.addProperty("expires_in", 3600);
        tokens.addProperty("scope", "openid secret-scope offline_access groups");
        tokens.addProperty("error_description", "secret-error");
        assertEquals("OIDC authorization-code response access_token_present=true id_token_present=true"
            + " refresh_token_present=true offline_access_requested=true offline_access_granted=true expires_in=3600",
            OidcClient.exchangeSummary(tokens, true));
    }

    @Test void distinguishesAbsentScopeFromExplicitScopeWithoutOfflineAccess() {
        JsonObject tokens = new JsonObject();
        assertTrue(OidcClient.exchangeSummary(tokens, true).contains("offline_access_granted=unknown"));
        tokens.addProperty("scope", "openid other_offline_access");
        assertTrue(OidcClient.exchangeSummary(tokens, true).contains("offline_access_granted=false"));
        tokens.addProperty("scope", "offline_access");
        assertTrue(OidcClient.exchangeSummary(tokens, false).contains("offline_access_requested=false"));
    }

    @Test void malformedFieldsCannotInjectLogText() {
        JsonObject tokens = new JsonObject();
        tokens.addProperty("refresh_token", "  ");
        tokens.addProperty("expires_in", "secret");
        tokens.addProperty("scope", "openid\nsecret");
        tokens.add("access_token", new JsonArray());
        tokens.add("id_token", JsonNull.INSTANCE);
        assertEquals("OIDC authorization-code response access_token_present=false id_token_present=false"
            + " refresh_token_present=false offline_access_requested=true offline_access_granted=unknown expires_in=unknown",
            OidcClient.exchangeSummary(tokens, true));
    }
}
