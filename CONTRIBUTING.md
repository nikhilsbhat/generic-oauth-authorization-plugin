# Contributing

Build and test with `./gradlew clean build` using Java 17 or newer supported by the wrapper. Keep changes provider-independent where the OIDC standard permits it. Provider-specific behavior should be explicit, documented, and covered by protocol tests.

Follow the existing `cd.go.authorization.oidc` packages. Separate GoCD request dispatch, authentication orchestration, configuration/identity models, and OIDC transport. Do not add secrets, real tokens, or production configuration to tests or issues.

For changes to authentication or authorization, add tests demonstrating both permitted and denied behavior. Pay particular attention to tenant/configuration isolation, role removal, signature/claim validation, refresh rotation, and provider failures. Never grant roles based on unverified browser input or an unverified JWT payload.

Pull requests should explain the resulting behavior, compatibility implications, and validation performed. New provider compatibility claims need a reproducible configuration and live verification; generic protocol tests alone do not prove compatibility with every provider.

There is no automatic release/publishing workflow yet. Before publishing, choose the public repository/vendor URL, verify the JAR in GoCD, review dependency/security updates, and document supported versions and known limitations.
