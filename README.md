# GoCD Generic OIDC Authorization Plugin

[![shields](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/nikhilsbhat/generic-oauth-authorization-plugin/blob/main/LICENSE)
[![shields](https://godoc.org/github.com/nikhilsbhat/generic-oauth-authorization-plugin?status.svg)](https://godoc.org/github.com/nikhilsbhat/generic-oauth-authorization-plugin)
[![shields](https://img.shields.io/github/v/tag/nikhilsbhat/generic-oauth-authorization-plugin.svg)](https://github.com/nikhilsbhat/generic-oauth-authorization-plugin/tags)
[![shields](https://img.shields.io/github/downloads/nikhilsbhat/generic-oauth-authorization-plugin/total.svg)](https://github.com/nikhilsbhat/generic-oauth-authorization-plugin/releases)

A native GoCD authorization plugin for standards-compliant OpenID Connect providers. Authenticate through your identity provider, map its groups to GoCD roles, and keep GoCD responsible for permissions on pipelines, configuration repositories, environments, and other resources.

The plugin uses OIDC discovery and configurable claim mappings. To connect another issuer, register a client with that provider and configure its issuer URL, client credentials, scopes, and claims in GoCD. The provider must support Authorization Code flow with PKCE S256 and issue signed ID tokens using a configured signing algorithm.

**Provider testing** — Automated integration checks use Keycloak 26.8.2 with GoCD 25.1.0 (archived server in the 25.2.0 Docker runtime) and stock GoCD 26.1.0. They cover OIDC login, pipeline permissions, fresh sign-in after logout and personal access tokens. A deployment using Ory Hydra also reported success after configuring the client and scopes. SCIM and custom API lookups have fixture coverage.

## Installation

Build the plugin JAR, copy it to the GoCD server’s `plugins/external/` directory, restart the server, and configure the OIDC client and role mappings. Follow the [step-by-step installation guide](INSTALL.md).

## Features

- Issuer discovery through `/.well-known/openid-configuration`, including issuers with path components.
- Authorization Code flow with mandatory PKCE S256, session-bound state, nonce validation, and one-use callbacks.
- Signed ID token validation through the discovered JWKS endpoint, including issuer, audience, authorized party, expiry, issuance time, not-before, nonce, and access-token hash when supplied.
- Configurable username, display name, email, and group claims. Nested claim paths such as `realm_access.roles` are supported; an exact top-level key takes precedence.
- Groups from UserInfo (default) or fresh signed ID tokens.
- Exact group-to-role mappings using `any` or `all` matching, scoped to an authentication configuration.
- Optional login restrictions by group and verified email domain.
- Confidential clients using `client_secret_basic` or `client_secret_post`, and public clients using `none`.
- Refresh-token rotation, bounded session lifetime, HTTPS enforcement, and fail-closed reauthentication.
- Optional [personal access tokens](#personal-access-tokens) using encrypted OIDC refresh grants, SCIM or an account API.
- Native GoCD configuration and role forms, validation, connection verification, and plugin icon.

OIDC standardizes identity, not an arbitrary provider's directory or group API. Configure your provider to expose groups in UserInfo or ID tokens. This project does not claim support for every provider-specific API or oauth2-proxy feature. Reverse proxying, Redis sessions, header forwarding, routing, and TLS termination are outside this native plugin's scope.

## Build

Requires a JDK supported by the bundled Gradle release (17 or newer; locally built and tested on JDK 26). Source and bytecode target Java 17. The wrapper is pinned to Gradle 9.9.3 with a distribution SHA-256 checksum. Dependencies come from Maven Central; no remote Gradle scripts execute during the build.

```sh
./gradlew clean build
```

The plugin JAR is `build/libs/generic-oauth-authorization-plugin-<version>.jar`. Runtime dependencies are included under `lib/`, following the GoCD plugin layout; the GoCD API is excluded. `check` verifies the JAR layout as well as running tests.

The plugin requires **GoCD 25.1.0 or later** and uses authorization extension API **2.0**. Install the JAR in the GoCD server's `plugins/external` directory and check **Admin → Plugins**. Set GoCD's externally visible site URL to HTTPS before configuring login.

## Local disposable GoCD server and OIDC stack

For GoCD + Keycloak in Docker, with the plugin and role mappings preconfigured:

```sh
make gocd/up
make gocd/check   # real GoCD login and pipeline view checks
make gocd/job     # optional agent, job execution, and artifact check
make gocd/purge
```

GoCD is at `http://localhost:18153/go` and this stack's Keycloak at
`http://localhost:28080`. Both are isolated from the standalone OIDC fixture.
Editable config and lifecycle details are in [`dev/gocd/`](dev/gocd/README.md).

## Local disposable OIDC server

A Docker Keycloak fixture is stored in [`dev/oidc/`](dev/oidc/README.md), including
editable users, groups, client settings, claim mappings, and an expected GoCD role matrix. With Docker running:

```sh
make oidc/up
make oidc/check
make oidc/purge
```

Edit `dev/oidc/gocd-local-realm.json` and run `make oidc/reset` to recreate the
server from the updated configuration. This is for GoCD running on this Mac;
the issuer is `http://localhost:18080/realms/gocd-local`. See the fixture README
for credentials, GoCD settings, and configuration overrides.

## Configure your provider

1. Register an OIDC client for GoCD, enabling Authorization Code flow and PKCE S256.
2. Add the GoCD sign-in callback for your environment to the client's allowed redirect URIs. In Keycloak, use **Valid redirect URIs**.

   | GoCD environment                                                          | Redirect URI                                                               |
   |---------------------------------------------------------------------------|----------------------------------------------------------------------------|
   | Combined Docker stack (`make gocd/up`, default port)                      | `http://localhost:18153/go/plugin/cd.go.authorization.oidc/authenticate`   |
   | GoCD running on your Mac on port 8153, with the standalone OIDC fixture   | `http://localhost:8153/go/plugin/cd.go.authorization.oidc/authenticate`    |
   | Deployed GoCD (replace `gocd.example.com` with your public host and port) | `https://gocd.example.com/go/plugin/cd.go.authorization.oidc/authenticate` |

   Match the browser-facing scheme, host, port, and path exactly, with no trailing slash. Behind a reverse proxy, use GoCD's public HTTPS address. To confirm the exact callback, click the plugin icon and inspect the decoded `redirect_uri` in the authorization request to your provider.

3. Permit the required scopes and expose the desired identity/group claims. Change the default scope list if your issuer does not support a `groups` scope.
4. Enable refresh tokens if you want sessions to continue after the access token expires. Some issuers require an additional scope such as `offline_access` or a client setting. ID-token group mode requires refresh tokens and new ID tokens on refresh.

Endpoints discovered from an issuer are trusted configuration. Only administrators should manage authentication configurations. Production endpoints and GoCD's callback must use HTTPS with valid certificates; redirects from back-channel endpoints are rejected.

## GoCD authentication configuration

Create an authorization configuration using plugin ID **`cd.go.authorization.oidc`**.

| Property                  | Default                       | Purpose                                                                                                                            |
|---------------------------|-------------------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `IssuerUrl`               | Required                      | Exact issuer identifier; must match discovery and ID token `iss`, including trailing slash if present.                             |
| `ClientId`                | Required                      | Registered OIDC client ID.                                                                                                         |
| `ClientSecret`            | Empty                         | Secure GoCD property; required unless client authentication is `none`.                                                             |
| `TokenEndpointAuthMethod` | `client_secret_basic`         | `client_secret_basic`, `client_secret_post`, or `none`.                                                                            |
| `Scopes`                  | `openid profile email groups` | Space/comma-separated scopes; `openid` is mandatory.                                                                               |
| `Prompt`                  | Empty                         | Empty permits provider SSO; `login` requests fresh sign-in, `select_account` account choice, or `consent` consent. One value only. |
| `UsernameClaim`           | `sub`                         | Stable GoCD username. For LDAP migration, deliberately select a claim matching existing usernames.                                 |
| `DisplayNameClaim`        | `name`                        | Display name; falls back to username.                                                                                              |
| `EmailClaim`              | `email`                       | Email address, if provided.                                                                                                        |
| `GroupsClaim`             | `groups`                      | A string or array of exact group names; supports nested paths.                                                                     |
| `GroupsSource`            | `userinfo`                    | Authoritative group/profile source: `userinfo` or `id_token`.                                                                      |
| `AllowedGroups`           | Empty                         | Optional newline-separated groups; membership in any listed group permits login.                                                   |
| `AllowedEmailDomains`     | Empty                         | Optional space/comma-separated exact domains; requires `email_verified: true`.                                                     |
| `RequireVerifiedEmail`    | `true`                        | If an email is present, require boolean `email_verified: true`. Domain restrictions always require it.                             |
| `SigningAlgorithms`       | `RS256`                       | Explicit algorithm allowlist: RS256/384/512, PS256/384/512, ES256/384/512.                                                         |
| `SessionMaxSeconds`       | `43200`                       | Absolute session lifetime, 60–86400 seconds.                                                                                       |
| `AllowInsecureHttp`       | `false`                       | Development only: allows HTTP exclusively for literal loopback hosts.                                                              |

**Verify Connection** checks discovery, endpoint URLs, and advertised capabilities. It cannot prove that client credentials, redirect registration, or claim mappings are correct; those are exercised during login. Token responses must include a numeric `expires_in`. UserInfo mode also requires a JSON UserInfo response. Signed/encrypted UserInfo and encrypted ID tokens are not supported.

GoCD exposes one login entry for this plugin. If several authentication configurations exist, **the first configuration starts new logins**. Callback handling and existing sessions remain bound to their original configuration ID and settings. There is no issuer chooser in this version.

Example configuration fragment (use GoCD's UI to enter/encrypt the client secret):

```xml
<authConfigs>
  <authConfig id="company-oidc" pluginId="cd.go.authorization.oidc">
    <property><key>IssuerUrl</key><value>https://identity.example.com</value></property>
    <property><key>ClientId</key><value>gocd</value></property>
    <property><key>ClientSecret</key><encryptedValue>GOCD_ENCRYPTED_SECRET</encryptedValue></property>
    <property><key>UsernameClaim</key><value>preferred_username</value></property>
    <property><key>GroupsSource</key><value>userinfo</value></property>
    <property><key>GroupsClaim</key><value>groups</value></property>
  </authConfig>
</authConfigs>
```

See [personal access tokens](#personal-access-tokens) for the optional PAT settings.

## Map groups to GoCD roles

Use **Admin → Roles** to create or update a plugin role associated with your OIDC authentication configuration. `Groups` contains one exact, case-sensitive group name per line; commas and spaces inside names are preserved. `Match` is `any` (default) or `all`. An empty mapping cannot grant a role.

```xml
<roles>
  <pluginRole name="pipeline-deployers" authConfigId="company-oidc">
    <property><key>Groups</key><value>engineering
platform</value></property>
    <property><key>Match</key><value>any</value></property>
  </pluginRole>
</roles>
```

Continue referencing `pipeline-deployers` in GoCD resource permissions. The plugin returns existing GoCD role names; it does not create roles or modify pipeline/configuration-repository permissions.

## Migrate from LDAP

1. Keep a working administrator login while evaluating OIDC. Back up GoCD configuration.
2. Configure the issuer to emit groups corresponding to the groups you currently map in LDAP. Names need not be identical if you update the role mappings.
3. Choose a stable username claim. The default `sub` will usually differ from LDAP usernames; map an appropriate claim if preserving usernames and individual assignments is required. Ensure the selected claim is unique and managed by trusted administrators.
4. Test login and permissions using a temporary OIDC role before changing existing roles.
5. Update existing plugin roles to reference the OIDC authentication configuration and replace LDAP-specific properties with `Groups`/`Match`. Preserve role names to retain resource permission references. A role has one authentication configuration; LDAP and OIDC mappings do not simultaneously back the same role.
6. Test authorized access, denied access, group removal, and administrator recovery before retiring LDAP.

## Reauthentication and session behavior

GoCD schedules reauthentication; the plugin cannot make a group change take effect before GoCD asks it to authenticate again.

- **UserInfo mode:** query UserInfo on every authentication, checking `sub` against the original signed ID token. Refresh an access token near expiry if a refresh token exists. UserInfo is authoritative for profile and groups; missing groups yield no mapped roles, never stale ID-token membership.
- **ID token mode:** use the validated initial ID token for the first authentication only while it remains unexpired. If the callback-to-authentication handoff is delayed past expiry, refresh before using its groups. Every subsequent authentication refreshes tokens and requires a new, validated ID token. Missing refresh tokens, omitted new ID tokens, refresh failures, or changed subjects fail closed and require a new login.
- Group freshness ultimately depends on the provider's UserInfo/refresh behavior. A provider returning stale claims cannot give immediate revocation. ID token mode does not independently detect a disabled account before token expiry; configure the provider's refresh/revocation policies accordingly.
- Any failed authentication invalidates that plugin session. Changes to authentication settings invalidate its sessions. Username or subject changes require a new login.
- GoCD receives an opaque session handle. The plugin keeps up to 1,000 pending logins for five minutes and 10,000 authenticated sessions until their configured deadline. Pending logins have a 64 KiB per-entry and 4 MiB total budget. Authenticated sessions have a 256 KiB per-entry and 32 MiB total budget. These budgets estimate retained strings and object overhead. Concurrent HTTP responses, temporary claim parsing, and GoCD's own session data also consume heap.
- UserInfo mode retains the subject, username, tokens, and session bookkeeping. ID-token mode also keeps the mapped identity until the initial authentication, then obtains fresh claims on reauthentication. Store lookups and insertions reclaim expired entries in expiry order. An idle store is cleaned on its next access. Capacity exhaustion rejects new sessions. A refresh that exceeds its budget invalidates the affected session.
- Restarting GoCD, reloading the plugin, or reaching the absolute session lifetime requires login again. Sessions are not persisted/shared between server instances. Logout is managed by GoCD; provider single logout, token revocation on logout, and back-channel logout are not implemented.
- Discovery and JWKS are fetched during authentication; key changes are picked up without a stale key cache. Provider outages deny authentication. This is deliberately simple and may require caching work for large deployments.

## Personal access tokens

GoCD owns personal access token (PAT) creation, expiration and revocation. The [authorization extension](https://plugin-api.gocd.org/current/authorization/#is-valid-user) asks the plugin to validate a username and resolve roles without a browser session. Choose one method in **Admin → Authorization Configurations**. No LDAP service or plugin is required.

| PatMode              | Configuration                                                            | Validation                                                                          |
|----------------------|--------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| `disabled` (default) | Leave the new fields empty                                               | Deny token authentication                                                           |
| `refresh`            | Include `offline_access` in Scopes and set `PatEncryptionKey`            | Refresh the user's grant with the configured OIDC client and resolve current claims |
| `scim`               | Set `PatLookupUrl` to a SCIM 2.0 Users endpoint and set `PatLookupToken` | Query the active user and group display names                                       |
| `api`                | Set `PatLookupUrl` to a user lookup endpoint and set `PatLookupToken`    | Query an active profile with OIDC-style claims                                      |

### OIDC refresh setup

1. Enable authorization code and refresh grants on the provider. Allow offline access, including any required user consent or preapproval. For Keycloak grant the realm role `offline_access` and allow the client scope. For Hydra check your consent application grants the requested scope and the client supports refresh. Keep the token endpoint auth method registered for your client, including `client_secret_post` where applicable.
2. Set **Personal access tokens** to `refresh`. Use scopes such as `openid email profile groups offline_access`. Generate a dedicated random storage key with `openssl rand -base64 32` and enter it in **Refresh storage key**. Keep it secret and stable across upgrades. Leave both lookup fields empty.
3. Configure a protected, writable, persistent directory for the GoCD service user. The default is `.gocd-oidc-grants` under the JVM user's home. For Docker, use a persistent volume and set the GoCD JVM option `-Dgocd.oidc.grants=/godata/oidc-grants`. Restrict directory access to the GoCD service account. Use one running server per store. The filesystem must support atomic replacement.
4. Use **Verify Connection**, save, then sign out and sign in via OIDC. Verification checks discovery and storage writability. Only a real login tests offline grant issuance. Open **Access Tokens** at `/go/access_tokens`. If no refresh token was issued, token authentication will remain unavailable.
5. Generate a token, log out, then test `GET /go/api/current_user` with a bearer token and API v1 Accept header. Check allowed and denied pipeline access. Revoke the test token. Existing tokens tied to another authentication configuration should be rotated before retiring that configuration.

Enabling refresh mode stores an AES-256-GCM encrypted grant at every successful OIDC callback, even before a PAT is created. Each user has one current grant per issuer, client, username mapping, storage key and GoCD auth configuration ID. The latest login replaces the grant for that subject. Browser and PAT refreshes share rotation locks. Browser sessions remain in memory. A provider outage or missing, revoked or expired grant prevents fresh PAT validation. A new login can restore access for **all unrevoked GoCD tokens** of the same user. ID-token group mode requires a new signed ID token on refresh.

Keep the store and key protected separately and monitor disk usage. Grant files persist until removed. To rotate keys, revoke existing GoCD tokens and provider grants, retire old files, configure a fresh key and require login again. An unreadable or tampered file can prevent login for the affected identity. Investigate before removing it. Preserve an independent recovery administrator.

### Hydra client settings

Check the registration for the specific GoCD client. Its `grant_types` must include `authorization_code` and `refresh_token`. Match `TokenEndpointAuthMethod` to the client registration, for example `client_secret_post`. Allow the exact GoCD callback URI. Include `offline_access` in the client scopes, the GoCD request and the consent application's approved scopes. If your login application also requires `offline`, add it in both places. One working configuration used `openid profile email groups offline_access offline`.

### Diagnose missing refresh tokens

In refresh mode, look for `OIDC authorization-code response` in the GoCD plugin logs after a fresh sign-in. The log includes token presence flags, the requested and reported offline scope, and the bounded token lifetime. It omits credential and token values. `offline_access_granted=unknown` means the token response omitted a usable scope field. Even if it reports `true`, verify `refresh_token_present=true`. If the refresh token is missing, have the identity team check the registered client's grant types, the consent decision and the authorization-code exchange for that client.

### SCIM and custom API setup

Use an administrator-controlled HTTPS URL without a query and a dedicated read-only service bearer token. The lookup service must be authoritative for the same identities and application access as the issuer. Neither mode stores user refresh grants. Verify Connection checks OIDC discovery. Test lookup by opening the token page as an eligible user.

- SCIM sends a filtered GET for `userName eq "alice"` with count 2. It requires exactly one resource with matching case, `active: true`, an ID and group names in `groups[].display`. The primary email requires an explicit boolean `verified` extension if verification is enabled. Standard SCIM primary status alone does not prove verification. Domain restrictions require a verified primary email.
- API mode appends `?username=alice` and expects one JSON object with `active: true`, `sub`, and the configured username, group and email claims. The username must match exactly. This endpoint is a separate management API, distinct from OIDC UserInfo.

All modes apply the same allowed-group and domain policies and GoCD role mappings. Use stable, non-reassigned usernames. Revoke GoCD tokens before changing identity sources or reassigning accounts. Lookup services must enforce account eligibility. GoCD caches account and role checks, so provider changes may take time to appear. Use GoCD revocation for immediate intervention. Agent registration is independent of PAT authentication.

## Debug logging

To troubleshoot this plugin, append the following [GoCD plugin logging option](https://plugin-api.gocd.org/current/plugin-structure/#logging) to the server JVM options and restart the server. Keep your existing JVM options. In the GoCD Docker image, use `GOCD_SERVER_JVM_OPTS`.

```text
-Dplugin.cd.go.authorization.oidc.log.level=debug
```

Reproduce the problem, then filter the server logs for `plugin-cd.go.authorization.oidc`. For example, on Kubernetes with a deployment named `gocd-server` in the `gocd` namespace, run

```sh
kubectl logs -n gocd deployment/gocd-server --since=10m | grep -F 'plugin-cd.go.authorization.oidc'
```

- Follow `request_id` for one GoCD plugin call. Follow `flow_id` across the browser redirect, callback and subsequent session checks. A callback without a recognized login handle has only a request ID. PAT lookups are independent requests.
- Check `endpoint`, HTTP `status` and `duration_ms` to locate slow or failing provider calls. The final request status is the plugin response code. **Verify Connection** can return a failure in a 200 response.
- Check the group source and count, login restriction result and each applicable role's `match` and `matched` values. For PATs, check the validation mode and refresh or lookup result.

Debug output includes GoCD role names and timing information. Restrict log access. Role names outside the supported log format (1–128 ASCII letters, digits, dots, hyphens, underscores or @ signs) appear as `[redacted]`. The plugin omits user and group claim values, credentials, tokens, session handles, authorization URLs and raw request and response bodies.

Remove the JVM option and restart to restore the default INFO level. See the [disposable stack instructions](dev/gocd/README.md#debug-logging) for local testing.

## Development

```sh
make security  # Scan production Java code and bundled dependencies (Docker and Trivy required)
make lint   # Check main and test Java sources for compiler warnings
make test   # Run the plugin test suite
make build  # Package the plugin and verify the JAR layout
make local/check  # Run compiler lint, tests and JAR verification
make local/build  # Alias for make build
make mock/publish  # Preview the release locally with JReleaser
```

The layout mirrors the reference plugin: `OidcPlugin` is the extension entry point; `requests` contains GoCD request models; `executors` handles configuration and authentication; `models` contains settings, identity claims, and role mapping. `OidcClient` owns discovery, transport, and JOSE verification; `SessionStore` owns bounded temporary state.

Tests use an in-process HTTP OIDC provider with RSA-signed tokens. They cover login, PKCE, state/replay, claims/signatures, UserInfo subject binding, group removal, role isolation, refresh rotation, configuration changes, and native GoCD configuration requests. CI also builds on Java 17, 21, and 25.

For manual GitHub publication from a tagged checkout, see [make publish](CONTRIBUTING.md#publish-from-a-local-checkout).

Before a public release, verify installation and reauthentication against a real GoCD instance and at least one OIDC provider, including the LDAP migration and API-token limitations above. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## References and license

- [GoCD authorization extension API](https://plugin-api.gocd.org/current/authorization/)
- [Google OAuth authorization plugin](https://github.com/gocd-contrib/google-oauth-authorization-plugin)
- [LDAP authorization plugin](https://github.com/gocd/gocd-ldap-authorization-plugin)
- [oauth2-proxy](https://github.com/oauth2-proxy/oauth2-proxy), a feature reference rather than a runtime dependency
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
