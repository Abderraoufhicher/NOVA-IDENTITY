# NOVA Identity

Central identity and access platform for the NOVA product family. Independent of every business product and designed for future applications.

## Architecture
- FastAPI identity service with OIDC discovery, authorization-code flow, PKCE (S256), RS256 JWT access/ID tokens, refresh-token rotation with reuse-family revocation, revocation, UserInfo and JWKS.
- PostgreSQL in production; SQLite for local development and tests.
- Product integrations are registered as OAuth/OIDC clients. Each client has its own redirect URI allow-list, allowed scopes and active status.
- Product authorization remains in each product. An identity login does not grant ERP, commerce, or future product permissions.
- React administration portal for registering product clients and managing the central user directory, including account deactivation and session revocation.

## Security boundaries
Never share password hashes or sessions between products. Link existing accounts only through an explicit, verified account-linking process. Use HTTPS, secure cookies, strong SECRET_KEY, persistent RSA signing keys, rate limiting at the edge, and managed secrets in production. Do not use the development signing key in production.

## Local development
```bash
cp .env.example .env
python -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements-dev.txt
cd backend && alembic upgrade head && cd ..
uvicorn backend.app.main:app --reload
```
API docs: http://localhost:8000/docs

Frontend:
```bash
cd frontend && npm install && npm run dev
```

## Product onboarding
1. Create a confidential or public OIDC client in the NOVA Identity admin API.
2. Register exact HTTPS redirect URIs and allowed scopes.
3. Configure the product with issuer URL, client ID, client secret (confidential clients only), and exact callback URL.
4. Use Authorization Code + PKCE (S256); validate issuer, audience, signature, nonce, state and expiry.
5. Map the stable OIDC sub to a local product identity. Keep product roles/permissions local.
6. Test logout, refresh rotation, revoked sessions and account linking before enabling production traffic.

See docs/OIDC-INTEGRATION.md, docs/DEPLOYMENT.md, and docs/SECURITY.md.

## Status
Initial implementation foundation with passing GitHub Actions CI. Production rollout is not yet approved: email verification and recovery delivery, MFA/passkeys, consent UI, end-user session management, formal OIDC conformance testing, independent security review, and per-product SSO integration remain outstanding. Do not direct production traffic to this service until these controls are completed.