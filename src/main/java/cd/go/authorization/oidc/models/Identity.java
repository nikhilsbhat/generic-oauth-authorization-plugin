package cd.go.authorization.oidc.models;

import cd.go.authorization.oidc.DebugLog;
import com.google.gson.*;
import java.util.*;

public record Identity(String subject, String username, String displayName, String email, Set<String> groups) {
    public static Identity from(JsonObject claims, JsonObject groupClaims, OidcConfiguration config) {
        return from(claims, groupClaims, config, "id_token".equals(config.get("GroupsSource")) ? Source.ID_TOKEN : Source.USERINFO);
    }

    public enum Source { USERINFO, ID_TOKEN, SCIM, API }

    public static Identity from(JsonObject claims, JsonObject groupClaims, OidcConfiguration config, Source source) {
        String subject = required(claims, "sub");
        String username = required(claims, config.get("UsernameClaim"));
        String name = string(claims, config.get("DisplayNameClaim"));
        String email = string(claims, config.get("EmailClaim"));
        if (config.flag("RequireVerifiedEmail") && !email.isBlank()) {
            JsonElement verified = claims.get("email_verified");
            if (verified == null || !verified.isJsonPrimitive() || !verified.getAsJsonPrimitive().isBoolean() || !verified.getAsBoolean())
                throw new IllegalArgumentException("A verified email address is required");
        }
        if (!config.list("AllowedEmailDomains").isEmpty()) {
            int separator = email.lastIndexOf('@');
            if (separator <= 0 || !config.list("AllowedEmailDomains").stream()
                .anyMatch(d -> d.equalsIgnoreCase(email.substring(separator + 1))))
                throw new IllegalArgumentException("Email domain is not allowed");
            JsonElement verified = claims.get("email_verified");
            if (verified == null || !verified.isJsonPrimitive() || !verified.getAsJsonPrimitive().isBoolean() || !verified.getAsBoolean())
                throw new IllegalArgumentException("Domain restrictions require a verified email address");
        }
        Set<String> groups = groups(groupClaims, config.get("GroupsClaim"));
        DebugLog.event("Groups resolved source=" + source.name().toLowerCase(Locale.ROOT) + " count=" + groups.size());
        var allowed = config.list("AllowedGroups");
        boolean denied = !allowed.isEmpty() && Collections.disjoint(groups, allowed);
        DebugLog.event("Login group restriction configured=" + !allowed.isEmpty() + " allowed=" + !denied);
        if (denied)
            throw new IllegalArgumentException("User is not in an allowed group");
        return new Identity(subject, username, name.isBlank() ? username : name, email, groups);
    }

    /** Exact top-level key first, otherwise dot-separated nested keys (e.g. realm_access.roles). */
    public static JsonElement claim(JsonObject claims, String path) {
        if (claims.has(path)) return claims.get(path);
        JsonElement current = claims;
        for (String part : path.split("\\.")) {
            if (!current.isJsonObject() || !current.getAsJsonObject().has(part)) return JsonNull.INSTANCE;
            current = current.getAsJsonObject().get(part);
        }
        return current;
    }
    public static String string(JsonObject claims, String path) {
        JsonElement value = claim(claims, path);
        if (value.isJsonNull()) return "";
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString())
            throw new IllegalArgumentException("Identity claim must be a string");
        return value.getAsString();
    }
    public static String required(JsonObject claims, String path) {
        String value = string(claims, path);
        if (value.isBlank() || value.chars().anyMatch(c -> Character.isISOControl(c)))
            throw new IllegalArgumentException("Required identity claim is missing or invalid");
        return value;
    }
    public static Set<String> groups(JsonObject claims, String path) {
        JsonElement value = claim(claims, path);
        if (value.isJsonNull()) return Set.of();
        Set<String> result = new LinkedHashSet<>();
        if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()) {
            if (!value.getAsString().isBlank()) result.add(value.getAsString());
        } else if (value.isJsonArray()) {
            for (JsonElement item : value.getAsJsonArray()) {
                if (!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString())
                    throw new IllegalArgumentException("Groups must contain only strings");
                if (!item.getAsString().isBlank()) result.add(item.getAsString());
            }
        } else throw new IllegalArgumentException("Groups claim must be a string or an array of strings");
        return Set.copyOf(result);
    }
    public Map<String, String> goUser() {
        return Map.of("username", username, "display_name", displayName, "email_id", email);
    }
}
