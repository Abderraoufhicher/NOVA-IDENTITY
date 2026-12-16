# Security model and release checklist

## Trust boundaries
- NOVA Identity authenticates a person and issues OIDC tokens.
- Each product authorizes access to its own data and functions. An identity token is not a product role or subscription.
- OAuth client IDs identify applications, not users. Client secrets are shown once and stored as Argon2 password hashes.
- Redirect URIs are exact-match allow-listed. PKCE S256 is mandatory.

## Before production
- [ ] Use a persistent RSA key pair from a secret manager; plan overlapping key IDs and a safe rotation procedure.
- [ ] Configure PostgreSQL backups, migrations, TLS, secure cookies, HSTS, trusted proxy settings and strict host validation.
- [ ] Put rate limiting, bot protection and abuse monitoring at the edge; add login throttling and alerting.
- [ ] Implement email verification, password reset, MFA/passkeys, recovery codes and administrator step-up authentication.
- [ ] Add consent records and a user-facing authorized-applications/revoke-sessions screen.
- [ ] Complete refresh-token reuse detection, family-wide revocation, logout propagation and session management tests.
- [ ] Add CSRF protections for browser mutations and security headers/CSP.
- [ ] Validate OIDC behavior with a maintained conformance suite and independent security review.
- [ ] Configure audit retention, privacy policy, data retention/deletion and incident response.
- [ ] Do not enable ERP/E-Commerce production login until both products validate issuer, audience, nonce, state, PKCE and signing keys.

This checklist is intentionally explicit: the initial repository is not yet a certified or production-ready identity provider.