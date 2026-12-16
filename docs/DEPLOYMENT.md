# Deployment

Deploy NOVA Identity as its own service and database, isolated from NOVA ERP and NOVA E-Commerce.

1. Provision PostgreSQL and a least-privilege database role.
2. Configure `.env` from `.env.example` in the host secret manager. `ISSUER` must exactly equal the public HTTPS issuer URL.
3. Generate an RSA signing key pair (at least 3072-bit); store PEM values in `JWT_PRIVATE_KEY` and `JWT_PUBLIC_KEY`. Persist the same keys across restarts and backups. Never use the development defaults.
4. Configure `ADMIN_EMAILS` and a high-entropy one-time `ADMIN_BOOTSTRAP_TOKEN`. Register the administrator using the matching `X-NOVA-Bootstrap-Token` header, then remove the bootstrap token from the runtime environment. Do not expose this token to the frontend.
5. Set `SECURE_COOKIES=true`, terminate TLS at a trusted reverse proxy, and configure edge rate limits.
6. Run database migrations before starting multiple instances. The current initial schema uses SQLAlchemy create_all for bootstrap; replace this with reviewed Alembic migrations before production.
7. Run `uvicorn app.main:app --host 0.0.0.0 --port 8000` from `backend` (or `uvicorn backend.app.main:app` from repository root).
8. Configure a health check at `/health` and verify discovery and JWKS endpoints.

The frontend is a static Vite application. Set `VITE_API_BASE_URL` to the identity API origin and configure the reverse proxy to serve the frontend and API under the intended identity domain. Never expose secrets to the frontend.

## Current limitations
Email delivery/verification, MFA, password recovery, consent UI, end-user session management, complete logout propagation, formal Alembic migrations, robust login throttling, and OIDC conformance testing remain required before production rollout.