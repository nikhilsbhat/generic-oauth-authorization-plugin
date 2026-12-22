# Contributing

Build and test with `./gradlew clean build` using Java 17 or newer supported by the wrapper. Keep changes provider-independent where the OIDC standard permits it. Provider-specific behavior should be explicit, documented, and covered by protocol tests.

Follow the existing `cd.go.authorization.oidc` packages. Separate GoCD request dispatch, authentication orchestration, configuration/identity models, and OIDC transport. Do not add secrets, real tokens, or production configuration to tests or issues.

For changes to authentication or authorization, add tests demonstrating both permitted and denied behavior. Pay particular attention to tenant/configuration isolation, role removal, signature/claim validation, refresh rotation, and provider failures. Never grant roles based on unverified browser input or an unverified JWT payload.

Pull requests should explain the resulting behavior, compatibility implications, and validation performed. New provider compatibility claims need a reproducible configuration and live verification; generic protocol tests alone do not prove compatibility with every provider.

## Publish a GitHub Release

Gradle builds the GoCD plugin JAR. JReleaser reads [jreleaser.yml](jreleaser.yml) to generate release notes and checksums and upload the release assets to GitHub. Gradle takes the version from the release tag at HEAD (for example, `v0.0.1` produces version `0.0.1`). Untagged builds use `0.0.0-SNAPSHOT`.

1. Commit the changes you want to release and confirm the commit has passed CI.
2. Preview the release locally from a checkout with the GitHub `origin` configured. This clean build runs the tests and uses a placeholder token for the dry run.

   ```sh
   make mock/publish
   ```

   Inspect the JAR in `build/libs/`, the release notes in `build/jreleaser/release/CHANGELOG.md`, and the checksums in `build/jreleaser/checksums/checksums_sha256.txt`.

3. Push the release commit and its matching tag. For version `0.0.1`, run these commands from the commit you intend to release.

   ```sh
   git push origin main
   git tag -a v0.0.1 -m "Release v0.0.1"
   git push origin v0.0.1
   ```

4. Follow the **Release** workflow in GitHub Actions. It checks out the tag, runs a clean build and tests, verifies the JAR filename matches the tag, and publishes using the workflow's `GITHUB_TOKEN` with `contents: write` permission. The installable JAR appears under **Assets** on the [Releases page](https://github.com/nikhilsbhat/generic-oauth-authorization-plugin/releases).

### Publish from a local checkout

Use `make publish` for a tagged release that needs manual publication, for example after a failed workflow run. Check out the existing release tag with a clean working tree and export `JRELEASER_GITHUB_TOKEN` or `GITHUB_TOKEN` with repository contents write access. The target requires a release tag at HEAD, builds and tests that version, and publishes through JReleaser. A tag push already starts the automatic release, so use one publishing path per version.
