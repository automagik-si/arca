# Arca Live Bulletin

`ghcr.io/automagik-si/arca-live-bulletin:<commit-sha>` serves a data-driven bulletin on port `5177`. Run the Python 3.12 image with a read-only root filesystem. The image uses UID and GID `10001`.

Set `PUBLIC_BASE_URL` to the external HTTPS origin, `OIDC_ISSUER` to the provider's issuer URL, and `ALLOWED_DOMAINS` to a comma-separated list of permitted domains. Register `/auth/callback` on the public origin as the OIDC redirect URI. The provider must support authorization code flow with S256 PKCE and EdDSA ID tokens. Google sign-in requires an allowed `verified_domain` by default.

Passkey sign-in requires `webauthn` in the `amr` list, an allowed `linked_verified_domain`, and a recent Unix timestamp in `linked_domain_verified_at`. Set `OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS` to the maximum age in seconds. It defaults to `604800` (seven days). Set it to `0` to disable linked-domain sign-in. Invalid values make OIDC unready.

Mount a read-only directory at `/run/arca-secrets/` with one file per secret. Use mode `0400` or `0600` and ensure UID `10001` can read each file.

| File | Purpose |
| --- | --- |
| `OIDC_CLIENT_ID` | OIDC client identifier |
| `OIDC_CLIENT_SECRET` | OIDC client authentication |
| `SESSION_SECRET` | Session signing key, at least 32 characters |
| `INGEST_TOKEN` | Bearer token for state ingestion, at least 24 characters |

Mount a persistent writable volume at `/data` for `state.json`. Send the bulletin as JSON with a string `schema` and the `brand` and `tabs` content expected by the viewer. `POST /api/sync` requires `Authorization: Bearer <INGEST_TOKEN>` and rejects payloads flagged by the PII firewall before writing state.

| Route | Behavior |
| --- | --- |
| `GET /healthz` | Unauthenticated liveness probe |
| `GET /readyz` | Unauthenticated readiness probe. Returns HTTP 503 until authentication and ingestion are configured and the data volume is writable. |
| `GET /` | Bulletin viewer protected by an OIDC session |
| `GET /events` | Session-authenticated SSE stream of bulletin updates. Disable buffering for this route if using a reverse proxy. |
