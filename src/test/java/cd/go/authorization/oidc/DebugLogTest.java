package cd.go.authorization.oidc;

import cd.go.authorization.oidc.models.*;
import cd.go.authorization.oidc.requests.Requests.RoleConfig;
import com.google.gson.JsonParser;
import com.thoughtworks.go.plugin.api.request.DefaultGoPluginApiRequest;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import static org.junit.jupiter.api.Assertions.*;

@ResourceLock(Resources.SYSTEM_OUT)
class DebugLogTest {
    // The GoCD API writes to stdout when no server logging service is attached.
    static String capture(Executable action) {
        var buffer = new ByteArrayOutputStream();
        PrintStream saved = System.out;
        try (var stream = new PrintStream(buffer, true, StandardCharsets.UTF_8)) {
            System.setOut(stream);
            assertDoesNotThrow(action);
        } finally {
            System.setOut(saved);
        }
        return buffer.toString(StandardCharsets.UTF_8);
    }

    static <T> T trace(Callable<T> action) throws Exception {
        try (var log = new DebugLog()) {
            T result = action.call();
            log.completed(200);
            return result;
        }
    }

    static Set<String> ids(String logs, String key) {
        return Pattern.compile(key + "=([a-f0-9-]{36})").matcher(logs).results()
            .map(match -> match.group(1)).collect(Collectors.toSet());
    }

    @Test void pluginCorrelatesFailuresAndCleansUpWorkerThread() {
        var plugin = new OidcPlugin();
        var request = new DefaultGoPluginApiRequest("authorization", "2.0", "go.cd.authorization.authenticate-user");
        request.setRequestBody("{\"credentials\":{\"session_handle\":\"do-not-log\"}}");
        String logs = capture(() -> {
            for (int i = 0; i < 2; i++) {
                assertEquals(403, plugin.handle(request).responseCode());
                assertEquals("", DebugLog.context());
            }
        });
        assertTrue(logs.contains("Request started operation=authenticate-user"));
        assertTrue(logs.contains("Request completed status=403 duration_ms="));
        assertEquals(2, ids(logs, "request_id").size());
        assertFalse(logs.contains("do-not-log"));
    }

    @Test void logsDeniedGroupAndRoleDecisionsWithoutUntrustedText() {
        var profile = JsonParser.parseString("""
            {"sub":"subject","preferred_username":"private-user","groups":["private-group"]}
            """).getAsJsonObject();
        var config = new OidcConfiguration(Map.of("AllowedGroups", "restricted-group", "UsernameClaim", "preferred_username"));
        String logs = capture(() -> trace(() -> {
            assertThrows(IllegalArgumentException.class, () -> Identity.from(profile, profile, config));
            return RoleMapper.roles("config", Set.of(), List.of(new RoleConfig("bad\\nrole\ninjected",
                "config", Map.of("Groups", "private-group"))));
        }));
        assertTrue(logs.contains("configured=true allowed=false"));
        assertTrue(logs.contains("role=[redacted] match=any matched=false"));
        assertFalse(logs.contains("private-") || logs.contains("restricted-group") || logs.contains("injected"));
    }
}
