# Disposable local OIDC server

## Which login should I use?

If you started **`make gocd/up`**, use the combined Docker stack:

| Account | Where to sign in | Credentials |
| --- | --- | --- |
| GoCD recovery administrator | <http://localhost:18153/go> → username/password form | `local-admin` / `local-admin-local-only` |
| OIDC test user | <http://localhost:18153/go> → **Generic OIDC Authorization** icon → Keycloak form | For example `alice` / `alice-local-only`; full list below |
| Keycloak administrator | <http://localhost:28080/admin/> | `admin` / `admin-local-only` |

**The OIDC test users do not authenticate through GoCD's username/password
form.** Click the plugin icon instead. They belong to Keycloak realm `gocd-local`,
not the `master` realm used by the Keycloak admin console. Conversely, the
Keycloak administrator account is not a GoCD administrator account. The OIDC
client secret is application configuration, not a user's password.

For a clean test, open a private browser window, visit GoCD at port **18153**,
click the plugin icon, and enter `alice` / `alice-local-only` on the Keycloak
form. Its URL should contain `/realms/gocd-local/`. Normal SSO can otherwise
reuse a previous user's active Keycloak session without showing a form.

The port **18080** instructions below apply only to the alternative standalone
**`make oidc/up`** fixture with GoCD running directly on the Mac at port 8153.
That standalone container was stopped when switching to the combined stack;
do not use port 18080 for the running Docker GoCD setup. Both fixtures share
the same checked-in realm/users file. See [the combined-stack guide](../gocd/README.md).

## Standalone fixture

Keycloak 26.8.2 runs in Docker; GoCD and the browser run on this Mac. The realm,
users, groups, OIDC client, and claim mappers are versioned in this directory.
Only port **18080 on 127.0.0.1** is published. This fixture uses HTTP and known
test credentials for local development only.

## Start and inspect

From the repository root, with Docker/Colima running:

```sh
make oidc/config
make oidc/up
make oidc/status
make oidc/check
make oidc/test-mappings
```

`oidc/up` waits for readiness (up to 180 seconds); the first image pull can take
longer. `oidc/check` performs real Authorization Code + PKCE S256 logins using the
seeded users and checks their UserInfo groups. It captures the callback without
contacting GoCD, so this check works before GoCD is installed. It does not prove
GoCD permission enforcement or independently validate token signatures.

- Admin console: <http://localhost:18080/admin/>
- Issuer: `http://localhost:18080/realms/gocd-local`
- Discovery: <http://localhost:18080/realms/gocd-local/.well-known/openid-configuration>
- Admin login: `admin` / `admin-local-only`
- Client ID: `gocd`
- Client secret: `gocd-local-client-secret`
- Registered callback: `http://localhost:8153/go/plugin/cd.go.authorization.oidc/authenticate`
- Flow: Authorization Code; PKCE **S256 is required**. Password grant and service
  accounts are disabled on the GoCD client. Access tokens expire in 120 seconds
  to exercise refresh behavior; refresh tokens rotate.

| Username | Password | Groups |
| --- | --- | --- |
| `alice` | `alice-local-only` | `engineering` |
| `bob` | `bob-local-only` | `engineering`, `platform` |
| `carol` | `carol-local-only` | `platform`, `security` |
| `dave` | `dave-local-only` | `engineering`, `platform`, `security` |
| `erin` | `erin-local-only` | `engineering`, `configrepo-admins` |
| `frank` | `frank-local-only` | `platform` |
| `eve` | `eve-local-only` | None |

All seven users have verified `@example.test` email addresses. Eve is intended
to test no-role/denied access; the identity provider authenticates her, while GoCD
role mappings and optional `AllowedGroups` control resource/login access.

## Connect the GoCD plugin

Install the built plugin in your local GoCD server and create an authentication
configuration with ID **`local-oidc`** using plugin `cd.go.authorization.oidc`:

| Property | Local value |
| --- | --- |
| `IssuerUrl` | `http://localhost:18080/realms/gocd-local` |
| `ClientId` | `gocd` |
| `ClientSecret` | `gocd-local-client-secret` |
| `TokenEndpointAuthMethod` | `client_secret_basic` |
| `Scopes` | `openid profile email groups` |
| `UsernameClaim` | `preferred_username` |
| `DisplayNameClaim` | `name` |
| `EmailClaim` | `email` |
| `GroupsClaim` | `groups` |
| `GroupsSource` | `userinfo` |
| `RequireVerifiedEmail` | `true` |
| `SigningAlgorithms` | `RS256` |
| `AllowInsecureHttp` | `true` (loopback development only) |

Set GoCD's local external site URL to `http://localhost:8153/go`. The actual URL
GoCD supplies as callback must exactly match the registered callback above. If
GoCD uses HTTPS, a different port, or a different context path, override the
callback as described below. Do not change your production GoCD site URL for
this fixture.

## Editable GoCD role mappings and expected access

**`dev/oidc/role-mappings.json`** stores the GoCD role configurations and an
explicit `expected_roles_by_user` matrix. These are separate from Keycloak
groups: Keycloak supplies membership; the GoCD plugin maps it to GoCD roles.

| GoCD role | Required groups | Match |
| --- | --- | --- |
| `local-viewers` | engineering, platform, security, configrepo-admins | any |
| `local-deployers` | engineering | any |
| `local-platform-admins` | engineering and platform | all |
| `local-configrepo-admins` | configrepo-admins | any |
| `local-security-reviewers` | platform and security | all |

| User | Expected GoCD roles (all prefixed `local-`) |
| --- | --- |
| alice | viewers, deployers |
| bob | viewers, deployers, platform-admins |
| carol | viewers, security-reviewers |
| dave | viewers, deployers, platform-admins, security-reviewers |
| erin | viewers, deployers, configrepo-admins |
| frank | viewers |
| eve | None |

Render an XML fragment for GoCD without applying it automatically:

```sh
make oidc/roles
```

Create the corresponding GoCD plugin roles against authentication configuration
`local-oidc`, and assign their actual resource permissions in GoCD. Names such
as `local-configrepo-admins` do not grant permissions by themselves. The JSON
file is a fixture, not an automatically imported GoCD server configuration.

```sh
make oidc/test-mappings
```

This runs the **actual Java plugin role mapper** against the realm memberships
and asserts the expected matrix. It needs a JDK but does not need Docker or a
running GoCD server. Update expectations when deliberately changing test
membership or role rules. `make oidc/check` independently checks real Keycloak
logins and emitted group claims. GoCD permission enforcement still needs live
GoCD testing.

Keep existing LDAP configurations/roles for automation while testing, as
described in the root README. `GroupsSource=id_token` can also be tested: groups
are included in both ID tokens and UserInfo.

## Change configuration whenever needed

Edit **`dev/oidc/gocd-local-realm.json`** for:

- users and their passwords (`users`);
- group definitions (`groups`) and user membership (`users[].groups`);
- client options and PKCE (`clients`);
- scopes and group/profile/email claim mappings (`clientScopes`).

Edit **`dev/oidc/role-mappings.json`** for GoCD role rules and expected per-user
roles. Realm edits require a reset; role-mapping-only edits do not require a
Keycloak reset, but must be reflected in your GoCD role configuration.

Then apply a fresh copy of the realm configuration:

```sh
make oidc/config
make oidc/reset
make oidc/check
make oidc/test-mappings
```

**Reset deletes this local server's runtime data and sessions**, then imports the
JSON again. Keycloak skips startup import when a realm already exists; merely
restarting a container does not apply realm-file edits. Prefer editing JSON for
repeatable changes. You can make temporary changes in the admin console, but
they disappear on reset/down/purge. Membership changes may be reflected according
to Keycloak's claim/session behavior and GoCD's reauthentication interval.

For ports, admin credentials, the GoCD callback, or client secret, copy the
example file:

```sh
cp dev/oidc/.env.example dev/oidc/.env
# Edit dev/oidc/.env, then:
make oidc/reset
```

Compose loads `.env` from `dev/oidc/`. Shell environment variables override it.
The import file's `${GOCD_CLIENT_SECRET}` and `${GOCD_REDIRECT_URI}` placeholders
are resolved by Keycloak using the container environment. `.env` is gitignored.
Update the GoCD plugin settings too when changing its secret or the issuer port.
Keep this dedicated fixture's realm and client IDs as `gocd-local` and `gocd`,
or update the smoke-check script accordingly.

## Stop, purge, or recreate

```sh
make oidc/logs     # Follow logs; Ctrl-C only stops following
make oidc/down    # Delete containers/network; container-local DB is deleted
make oidc/purge   # Also remove any volumes belonging to this Compose project
make oidc/up      # Import the committed configuration into a new container
```

No database/data volume is created. Keycloak stores its development database in
the container's writable layer. Both down and purge discard runtime data; the
JSON and other repo files remain. Docker retains the downloaded image as a
reusable cache. These targets operate only on Compose project `gocd-oidc-dev`;
they do not run a global Docker prune, remove other projects, or stop Colima.

This localhost issuer works only when GoCD runs on the same Mac. In a GoCD
container or on another machine, `localhost` refers to that container/machine;
the issuer/networking and TLS setup must be redesigned rather than changing
only the browser URL.

References: [Keycloak Docker guide](https://www.keycloak.org/getting-started/getting-started-docker),
[realm import](https://www.keycloak.org/server/importExport), and
[health checks](https://www.keycloak.org/observability/health).
