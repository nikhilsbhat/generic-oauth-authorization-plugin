# Install Generic OIDC Authorization for GoCD

This guide installs the plugin on an existing GoCD server. The plugin requires GoCD 25.1.0 or later. Integration checks passed with Keycloak 26.8.2 on GoCD 25.1.0 and 26.1.0. To try it in a disposable Docker stack first, follow the [local setup guide](dev/gocd/README.md).

## 1. Get the plugin JAR

Download the plugin JAR from the assets of the version you want on the [GitHub Releases page](https://github.com/nikhilsbhat/generic-oauth-authorization-plugin/releases).

GoCD 25.1.0 support starts with plugin v0.0.2. Personal access token support starts with v0.0.3.

To build an unreleased version from source, open the repository root and use the bundled Gradle wrapper with a supported JDK (17 or newer).

```sh
./gradlew clean build
```

The build runs the tests, verifies the package layout, and produces `build/libs/generic-oauth-authorization-plugin-<version>.jar`. Transfer this JAR to the GoCD server if you built it on another machine.

## 2. Install it on the GoCD server

1. Keep a working administrator login while setting up OIDC. If the server already uses LDAP, leave that configuration enabled while testing.
2. Place the JAR in the server's `plugins/external/` directory and make it readable by the GoCD service account. For the official GoCD Docker image, place it under `plugins/external/` in the persistent data volume mounted at `/godata`. Installation is server-side only.
3. Restart the GoCD server. Open **Admin → Plugins** and confirm **Generic OIDC Authorization** is active. Its plugin ID is `cd.go.authorization.oidc`. On upgrade, keep a single copy of the plugin JAR in the external directory. [GoCD plugin installation guide](https://docs.gocd.org/current/extension_points/plugin_user_guide.html)

## 3. Register GoCD with your OIDC provider

Set GoCD's site URL to its public HTTPS address. Register a client with the provider, enable Authorization Code flow with PKCE **S256**, and allow the exact sign-in redirect URI. For a GoCD server at `https://gocd.example.com/go`, register:

```text
https://gocd.example.com/go/plugin/cd.go.authorization.oidc/authenticate
```

Record the issuer URL, client ID, and, for a confidential client, its secret and token endpoint authentication method. Configure the provider to return the groups you want to map to GoCD roles. The default group source is UserInfo. [Provider requirements and local callback examples](README.md#configure-your-provider)

## 4. Configure sign-in and access

1. Under **Admin → Authorization Configurations**, add a configuration, give it an ID such as `company-oidc`, and select **Generic OIDC Authorization**.
2. Enter the issuer URL, client ID, token endpoint authentication method, and client secret if required. Set the scopes and group claim to match the provider. The default username claim is `sub`. If existing LDAP users need to retain individual GoCD permissions, choose a trusted, unique claim matching their current GoCD usernames. Use **Verify Connection**, then save. [Configuration settings](README.md#gocd-authentication-configuration)
3. Under **Admin → Roles**, create a plugin role associated with `company-oidc`. For example, create `pipeline-viewers`, enter `engineering` as its group, then grant the role **View** access to a test pipeline group. For multiple groups, enter one exact group name per line and choose **any** or **all**. [Role mappings](README.md#map-groups-to-gocd-roles)

## 5. Verify a real login

Open GoCD in a private browser window, click the plugin icon, and sign in with a provider account in the mapped group. Confirm the expected GoCD username and access to the test pipeline. Repeat in a fresh session with an account that has no grants for that pipeline and confirm it cannot view it. If you're replacing LDAP, verify existing automation and role assignments before switching them over. [LDAP migration guide](README.md#migrate-from-ldap)

## Optional personal access tokens

Follow the [PAT setup](README.md#personal-access-tokens) to enable OIDC refresh, SCIM or a user lookup API. The default is disabled. Keep a recovery administrator and test allowed and denied API operations before migrating automation.

If upgrading from a refresh-mode preview, preserve the authorization configuration ID, encryption key and grant storage volume. Sign in again and verify a token before rotating automation credentials.

If upgrading from the LDAP preview, remove the old PAT directory settings before upgrading. Keep any independent LDAP authentication used by existing automation until you have rotated those credentials. Install only one plugin JAR. Sign in again through OIDC after saving the new configuration.
