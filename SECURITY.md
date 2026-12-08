# Security

This is a pre-release implementation. Automated tests do not constitute a security audit or live GoCD compatibility certification.

Please report suspected vulnerabilities privately to the project maintainers using the hosting platform's private vulnerability reporting once the public repository is established. No dedicated reporting address is configured yet. Do not include real secrets or tokens in public issues. Deployers should review changes affecting authentication before upgrading.

Security properties implemented here include mandatory PKCE S256, one-use session-bound login state, nonce verification, asymmetric signature allowlists, issuer/audience/authorized-party/time checks, UserInfo subject checks, exact group matching, authentication-configuration isolation, bounded sessions, and fail-closed revalidation. Provider endpoints require HTTPS outside explicitly enabled loopback development. TLS verification cannot be disabled.

Administrators configure the trusted issuer and its discovered endpoints. Network egress controls should match your deployment's trust model. Client secrets are GoCD secure properties; provider tokens live in plugin process memory. The credentials returned to GoCD contain an opaque bearer handle and must still be protected as credentials. Request and provider response bodies must never be logged.

Read the README's reauthentication, session, logout, and API-token limitations before deployment. This plugin cannot guarantee instantaneous revocation, offer standard username-only directory validation, or compensate for stale claims issued by the identity provider.

## Automated scans

Run `make security` from the project root. Docker runs Semgrep on the production Java sources using the registry's Java rules. The scan fails on a rule finding or a scan error. Trivy scans the built plugin JAR and its bundled dependencies for published vulnerabilities, failing on high or critical findings. Install the Trivy CLI and allow access to the scanner image, rules, and vulnerability databases. Run either check separately with `make security/code` or `make security/deps`.
