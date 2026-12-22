GRADLE ?= ./gradlew
SEMGREP = docker run --rm -v "$(CURDIR)/src/main/java:/src:ro" -w /src semgrep/semgrep:1.145.0 semgrep
TRIVY ?= trivy
GOCD_COMPOSE = docker compose --project-name gocd-auth-dev --project-directory dev/gocd --file dev/gocd/compose.yaml
OIDC_COMPOSE = docker compose --project-name gocd-oidc-dev --project-directory dev/oidc --file dev/oidc/compose.yaml

.PHONY: help local/check local/build mock/publish publish security security/code security/deps lint test build gocd/job gocd/check gocd/up gocd/prepare gocd/down gocd/purge gocd/reset gocd/logs gocd/status gocd/config gocd/agent oidc/up oidc/down oidc/purge oidc/reset oidc/logs oidc/status oidc/config oidc/check oidc/roles oidc/test-mappings

help:
	@printf '%s\n' \
	  'make security     Scan Java code and packaged dependencies' \
	  'make lint         Check main and test Java sources for compiler warnings' \
	  'make test         Run the plugin test suite' \
	  'make build        Build and verify the plugin JAR' \
	  'make local/check  Run Java lint, tests and JAR verification' \
	  'make local/build  Build the verified plugin JAR (alias for build)' \
	  'make mock/publish Build and preview the GitHub release locally' \
	  'make publish      Publish the tagged commit to GitHub with JReleaser' \
	  'make gocd/up      Build plugin and start disposable GoCD + Keycloak' \
	  'make gocd/agent   Also start an auto-registering test agent' \
	  'make gocd/reset   Recreate GoCD stack from repo configuration' \
	  'make gocd/purge   Delete only GoCD stack containers/network/data' \
	  'make gocd/job     Run local test job and verify uploaded artifact' \
	  'make gocd/check   Verify real GoCD OIDC logins and pipeline view access' \
	  'make gocd/logs    Follow GoCD logs' \
	  'make oidc/up      Start local Keycloak and wait until healthy' \
	  'make oidc/down    Remove the local server (all runtime state is disposable)' \
	  'make oidc/purge   Remove this Compose project and any project volumes' \
	  'make oidc/reset   Purge and recreate from dev/oidc/gocd-local-realm.json' \
	  'make oidc/logs    Follow Keycloak logs' \
	  'make oidc/status  Show container status' \
	  'make oidc/config  Validate Compose configuration without printing secrets' \
	  'make oidc/check   Verify discovery and real PKCE login for seeded users' \
	  'make oidc/roles   Print GoCD role XML from dev/oidc/role-mappings.json' \
	  'make oidc/test-mappings  Test the configured user/group/role matrix'

security: security/code security/deps

security/code:
	$(SEMGREP) scan --config p/java --metrics=off --error --strict .

security/deps:
	$(GRADLE) jar
	$(TRIVY) rootfs --no-progress --scanners vuln --severity HIGH,CRITICAL --exit-code 1 build/libs

lint:
	$(GRADLE) -PcompilerLint testClasses

test:
	$(GRADLE) test

local/check:
	$(GRADLE) -PcompilerLint check

local/build: build

build:
	$(GRADLE) build

mock/publish:
	JRELEASER_DRY_RUN=true JRELEASER_GITHUB_TOKEN=dry-run $(GRADLE) clean build jreleaserFullRelease

publish:
	@test -n "$${JRELEASER_GITHUB_TOKEN:-$$GITHUB_TOKEN}" || { echo "Set JRELEASER_GITHUB_TOKEN or GITHUB_TOKEN to publish." >&2; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "Commit your release changes first or use make mock/publish." >&2; exit 1; }
	$(GRADLE) clean build
	@set -- build/libs/generic-oauth-authorization-plugin-*.jar; \
	version=$${1#build/libs/generic-oauth-authorization-plugin-}; \
	tag=v$${version%.jar}; \
	git tag --points-at HEAD | grep -Fxq "$$tag" || { echo "HEAD must be tagged $$tag to publish." >&2; exit 1; }
	@JRELEASER_GITHUB_TOKEN="$${JRELEASER_GITHUB_TOKEN:-$$GITHUB_TOKEN}" $(GRADLE) jreleaserFullRelease

oidc/up:
	$(OIDC_COMPOSE) up --detach --wait --wait-timeout 180

oidc/down:
	$(OIDC_COMPOSE) down --remove-orphans

oidc/purge:
	$(OIDC_COMPOSE) down --volumes --remove-orphans

oidc/reset:
	$(MAKE) oidc/purge
	$(MAKE) oidc/up

oidc/logs:
	$(OIDC_COMPOSE) logs --follow --tail 100 keycloak

oidc/status:
	$(OIDC_COMPOSE) ps

oidc/config:
	$(OIDC_COMPOSE) config --quiet
	python3 -m json.tool dev/oidc/gocd-local-realm.json > /dev/null

oidc/check:
	python3 dev/oidc/verify.py

oidc/roles:
	python3 dev/oidc/render_roles.py

oidc/test-mappings:
	./gradlew test --tests '*OidcFixtureTest'

gocd/prepare:
	$(GRADLE) jar
	python3 dev/gocd/prepare.py

gocd/config:
	$(GOCD_COMPOSE) config --quiet

gocd/up: gocd/prepare
	$(GOCD_COMPOSE) up --detach --wait --wait-timeout 240

gocd/agent: gocd/up
	$(GOCD_COMPOSE) --profile agents up --detach --wait --wait-timeout 240

gocd/down:
	$(GOCD_COMPOSE) --profile agents down --volumes --remove-orphans

gocd/purge: gocd/down

gocd/reset:
	$(MAKE) gocd/purge
	$(MAKE) gocd/up

gocd/logs:
	$(GOCD_COMPOSE) logs --follow --tail 100 server

gocd/status:
	$(GOCD_COMPOSE) --profile agents ps

gocd/check:
	python3 dev/gocd/verify.py

gocd/job: gocd/agent
	python3 dev/gocd/run_job.py
