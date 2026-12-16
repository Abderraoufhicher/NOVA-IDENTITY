# NOVA Identity

Central identity and access platform for the NOVA product family. Independent of every business product and designed to onboard future applications without redesigning the identity core.

## Initial product ecosystem

| Product | Repository | OIDC client ID | Product-owned authorization |
|---|---|---|---|
| NOVA ERP Core | `Abderraoufhicher/NOVA-ERP-CORE` | `nova-erp` | ERP roles, company memberships, permissions and business data |
| NOVA E-Commerce | `Abderraoufhicher/NOVA-ECOMMERCE` | `nova-ecommerce` | Store memberships, commerce roles, subscriptions and commerce data |
| NOVA E-Invoicing | `Abderraoufhicher/NOVA-E-INVOICING` | `nova-einvoicing` | Invoice workspaces, finance permissions, subscriptions and invoice data |

These are the first planned relying-party integrations. Listing a product here does not mean that its live SSO integration is already complete.

## Architecture

- FastAPI identity service with OIDC discovery, authorization-code flow, PKCE (S256), RS256 JWT access/ID tokens, refresh-token rotation with reuse-family revocation, revocation, UserInfo and JWKS.
- PostgreSQL in production; SQLite for local development and tests.
- Product integrations are registered as OAuth/OIDC clients. Each client has its own exact redirect URI allow-list, allowed scopes, audience and active status.
- Product authorization remains in each product. A central login does not grant ERP, commerce, or invoicing permissions.
- React administration portal for registering product clients and managing the central user directory, including account deactivation and session revocation.

## Extensibility

A future NOVA product is onboarded by registering a new OIDC client and configuring that product to trust the NOVA issuer. The core identity service must not need product-specific business logic for ordinary onboarding.

Every client registration must define:
- unique client ID and confidential/public client type;
- exact redirect and post-logout redirect URI allowlists;
- allowed scopes and grant types;
- audience and token policy;
- environment-specific credentials and lifecycle status.

Never commit client secrets or signing keys. Public clients must use PKCE and must not contain a client secret.

## Security boundaries

Never share password hashes or sessions between products. Each product maps the stable identity key `(iss, sub)` to its local account and keeps its own roles, tenant memberships, permissions and subscriptions. Link existing accounts only through an explicit, verified account-linking process; matching email alone is not sufficient.

Use HTTPS, secure cookies, strong secrets, persistent RSA signing keys, key rotation, rate limiting, CSRF protections, strict host validation and managed secrets in production. Do not use development signing keys in production.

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

See [OIDC integration contract](docs/OIDC-INTEGRATION.md), [security checklist](docs/SECURITY.md), and [deployment guide](docs/DEPLOYMENT.md).

## Release status

This repository contains the initial identity-provider foundation. Production rollout is not yet approved. Email verification and recovery delivery, MFA/passkeys, consent UI, end-user session management, formal OIDC conformance testing, independent security review, and verified end-to-end integration in each product remain outstanding. Do not direct production traffic to this service until these controls are completed.
