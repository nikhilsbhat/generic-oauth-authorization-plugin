# Disposable GoCD + OIDC stack

This is a complete local Docker Compose fixture, separate from the standalone
OIDC fixture. Its layout follows the linked [git-path-material plugin example](https://github.com/TWChennai/gocd-git-path-material-plugin/blob/master/docker-compose.yml):
a GoCD server, an optional agent, a mounted plugin JAR, a seed XML configuration,
and a custom startup script. It does not mount your SSH keys or disable SSH checks.

## Start

From the repository root, with Docker running and a JDK installed:

```sh
make gocd/up
make gocd/status
make gocd/check
```

The target builds the plugin, renders seed files under `dev/gocd/.generated/`,
and starts GoCD 26.1.0 and Keycloak 26.8.2. Both images support ARM64. Ports are
bound to loopback only:

| Service | URL | Login |
| --- | --- | --- |
| GoCD | <http://localhost:18153/go> | OIDC users, or `local-admin` / `local-admin-local-only` |
| Keycloak admin | <http://localhost:28080/admin/> | `admin` / `admin-local-only` |
| OIDC issuer | `http://localhost:28080/realms/gocd-local` | Client `gocd` |

The standalone `make oidc/up` server on port 18080 is independent and can remain
running. These targets use Compose project **`gocd-auth-dev`**, not `gocd-oidc-dev`.
The default GoCD port 8153 on the host is also left available.

At GoCD's login page, select Generic OIDC Authorization to use the Keycloak users.
The realm uses the same editable seven-user fixture under `dev/oidc/`. Each user
has password `<username>-local-only` (for example, `alice` / `alice-local-only`).
These accounts work **only on the Keycloak form reached through the plugin**,
not on GoCD's username/password form. That form uses `local-admin` /
`local-admin-local-only`. Keycloak's own admin console instead uses `admin` /
`admin-local-only` and is not the sign-in page for regular `gocd-local` users.
See the [account and login-screen table](../oidc/README.md#which-login-should-i-use).

The password-file account is a **local recovery/admin account**. It is separate
from the OIDC plugin and can be used for test API calls. OIDC users can create
personal tokens through the separate refresh configuration described below.
All passwords and registration keys in this fixture are public development
credentials; do not expose it or use these values in production.

## Logout and choosing test users

The local fixture sets `Prompt` to `login`. Each click on the plugin icon
starts a new authentication request and Keycloak asks the user to sign in.
To allow silent SSO, clear **Login prompt** in the running `local-oidc`
authorization configuration and remove `Prompt` from `auth-config.json`
for future fixture resets. The generic plugin defaults to provider SSO.

The fixture enables plugin-directory monitoring every five seconds for local
development. Released GoCD disables hot reload by default. Reloading a plugin
clears its process-local OIDC sessions and requires a fresh GoCD login; it does
not implement provider single logout.

GoCD logout and Keycloak logout are separate. `prompt=login` does not terminate
the Keycloak session, revoke its tokens, or sign out other applications. Use
Keycloak's account/admin console to end provider sessions when testing global
logout. Provider-initiated and back-channel logout remain unsupported.

## Included config and permissions

- `compose.yaml`: images, ports, temporary storage, and optional agent.
- `server-entrypoint.sh`: install the built JAR and seed GoCD configuration.
- `server-config.xml`: GoCD startup configuration and a manual `oidc-smoke`
  pipeline in group `oidc-demo`.
- `auth-config.json`: editable OIDC plugin settings.
- `password.properties`: local password-file recovery login.
- `material/smoke.sh`: deterministic local pipeline material; no external clone
  or production credentials are needed.
- `../oidc/gocd-local-realm.json`: OIDC users, groups, client, and claim mappings.
- `../oidc/role-mappings.json`: GoCD group-to-role rules.

`prepare.py` renders the issuer/secret/callback from Compose environment settings
and injects the shared role mappings into GoCD's seed configuration. It creates
a small throwaway local Git repository for the pipeline under `.generated/`.
That repository is separate from this project's Git history and does not use
your commit-signing configuration.

Pipeline group permissions are preconfigured:

| Permission on `oidc-demo` | GoCD role |
| --- | --- |
| View | `local-viewers` |
| Operate | `local-deployers` |
| Administer pipeline group | `local-platform-admins` |

`local-configrepo-admins` also receives a `config_repo` administer policy and
`local-security-reviewers` a `config_repo` view policy. The fixture does not
create an external configuration repository. `local-admin` is the only seeded
GoCD system administrator; role names containing "admin" do not otherwise make
users system administrators.

For a baseline: Alice can view/operate, Bob can administer the pipeline group,
Frank can view, and Eve has no mapped resource roles. GoCD reauthentication is
shortened to ten seconds for local group-change testing. Provider claim/session
freshness still applies.

## Optional agent and test job

```sh
make gocd/agent
```

This starts a Wolfi-based GoCD agent with a local auto-registration key.
To automatically run the fixture job and verify its artifact:

```sh
make gocd/job
```

The job target starts the agent if needed, waits for registration, schedules
only the local `oidc-smoke` pipeline, and checks for a passed stage and uploaded
`smoke/smoke.txt`. It creates test build history in this disposable server.

 Alternatively, after it
appears in GoCD, manually trigger `oidc-smoke`. The `agent-smoke` job runs a local
shell script and publishes `smoke.txt` as a build artifact. The agent uses GoCD's
native registration/communication path, independent of browser OIDC login.

## Change configuration

Edit the checked-in files above, then:

```sh
make gocd/reset
```

Reset purges this stack and recreates GoCD and Keycloak using the repository
configuration. If you want the agent again, run `make gocd/agent` afterward.
Changes made only through the GoCD or Keycloak UI are temporary.

For ports, client secret, or bootstrap admin credentials:

```sh
cp dev/gocd/.env.example dev/gocd/.env
# edit dev/gocd/.env
make gocd/reset
```

The callback is derived automatically as
`http://localhost:<GOCD_PORT>/go/plugin/cd.go.authorization.oidc/authenticate`.
The issuer is `http://localhost:<OIDC_PORT>/realms/gocd-local`. `.env` is local
and gitignored. Keep the GoCD version aligned with the configuration schema and
plugin compatibility; an arbitrary version override is not guaranteed to work.

## Stop and purge

```sh
make gocd/logs
make gocd/down
make gocd/purge
```

Both down and purge remove this stack's containers, network, and any project
volumes. GoCD `/godata` and `/go-working-dir` use tmpfs, so its database, logs,
artifacts, config history, and sessions also disappear on a server stop/restart.
Keycloak uses container-local storage and disappears when its container is
removed. The repo config and ignored generated bootstrap files remain. Pulled
Docker images remain cached. Nothing invokes a global Docker prune or modifies
an existing GoCD installation.

## Why the shared network namespace?

OIDC requires the browser and GoCD to use the same issuer URL. The plugin only
allows development HTTP to literal loopback hosts. The server therefore shares
Keycloak's network namespace, where `localhost:<OIDC_PORT>` reaches Keycloak.
GoCD still listens on internal port 8153, published through Keycloak's namespace
as host port 18153. The optional agent reaches it at `http://keycloak:8153/go`.
This avoids disabling issuer checks or allowing arbitrary HTTP endpoints.

Reference: [official GoCD server image](https://hub.docker.com/r/gocd/gocd-server/).

## Verification targets

`make gocd/check` confirms the recovery account can use the API, the custom plugin
is active, all configured Keycloak users complete actual GoCD OIDC callbacks,
and pipeline viewing is allowed/denied according to viewer-role membership.
It signs Alice out of GoCD while retaining her Keycloak cookies and verifies
that Keycloak presents a fresh sign-in form. If the login prompt is cleared,
the check expects Keycloak to reuse the active SSO session.
It does not yet assert every operate/admin/config-repo permission or every
provider-specific flow. `make gocd/job` separately verifies agent registration,
job execution, and artifact transfer. Run the Java suite with `./gradlew build`.

## Personal access token checks

The combined stack enables refresh mode with a generated disposable storage key. The Keycloak fixture grants the seven test users offline access. The grant files live on GoCD's temporary data volume. A fresh stack discards them. Existing imported realms must be recreated to pick up role changes. Use `make gocd/reset` only if you are ready to discard **all** local fixture state.

Run `make gocd/check` to test login, pipeline access, fresh sign-in and PAT creation for Bob and Eve. It logs out, checks bearer identity, verifies pipeline access is allowed for Bob and denied for Eve, revokes the test tokens and checks rejection. Run `make gocd/job` for the agent and artifact test.

## Debug logging

Start the disposable server with OIDC debug output and reproduce a login in the browser or run the fixture checks.

```sh
OIDC_LOG_LEVEL=debug make gocd/up
make gocd/check
make gocd/logs | grep -F 'plugin-cd.go.authorization.oidc'
```

Run `OIDC_LOG_LEVEL=info make gocd/up` to restore INFO. Changing the level recreates the disposable GoCD server and resets its temporary data. See [debug logging](../../README.md#debug-logging) for how to trace a login.
