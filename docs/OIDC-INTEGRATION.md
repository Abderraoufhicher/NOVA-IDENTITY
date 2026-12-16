# Integrating a NOVA product

Each NOVA product is an independent OIDC client. Do not share product databases, password hashes, sessions, roles, or authorization decisions.

## Required client configuration
- Issuer: `https://identity.<your-domain>`
- Discovery: `/.well-known/openid-configuration`
- Grant: Authorization Code
- PKCE: S256 is mandatory, including confidential clients
- Scopes: `openid profile email` as needed
- Redirect URI: exact registered URI, HTTPS outside localhost

## Product implementation
1. Generate cryptographically random `state`, `nonce`, and PKCE verifier/challenge per login transaction. Store them server-side or in a secure, short-lived transaction cookie.
2. Redirect to `/oauth/authorize` with `response_type=code`, `client_id`, exact `redirect_uri`, requested `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`.
3. Require the user to authenticate at the identity service. Validate `state` before exchanging the code.
4. POST the code, exact redirect URI, client ID, client authentication (confidential client), and `code_verifier` to `/oauth/token`.
5. Validate ID token signature using JWKS, exact issuer, audience/client ID, expiry, nonce and authorized algorithm. Validate access tokens independently.
6. Use the stable `sub` as the external identity key. Keep product-specific membership, subscription, roles and permissions in the product database.
7. Rotate refresh tokens; securely store them server-side. Revoke on logout and account compromise.

## Existing-account migration
Do not silently merge by email. Require a verified email on both sides plus a deliberate account-linking flow, or require re-authentication to both accounts. Preserve local product IDs and map them to the identity subject in a migration table. Keep an auditable link/unlink history and a recovery path. Never export or copy password hashes.

The current service is an initial provider foundation. Before connecting production products, complete the security checklist and verify all OIDC conformance and edge cases with an independent OIDC test suite.