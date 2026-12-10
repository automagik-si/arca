# Standalone LiteLLM app image

The image runs upstream LiteLLM on TCP 4000 and PostgreSQL 17 on IPv4 loopback in the same Firecracker guest. Use UID and GID `65532`, a writable `/data` volume owned by that identity, and a writable `/tmp` such as a 256 MiB tmpfs. The root filesystem can be read-only. Allow up to 60 seconds for activation and probe `GET /health/liveliness` on port 4000.

Mount these files at `/run/arca-secrets` with read access for UID `65532`.

| File | Purpose |
| --- | --- |
| `LITELLM_MASTER_KEY` | Required admin credential for the LiteLLM API. |
| `LITELLM_SALT_KEY` | Required encryption salt. Keep it stable for the life of the database. |
| `LITELLM_DB_PASSWORD` | Optional PostgreSQL password. Supply the same value on each boot. If omitted at initialization, the image generates and reuses `/data/.pgpass.secret`. |
| `PUBLIC_UPSTREAM_API_KEY`, `PRIVATE_UPSTREAM_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` | Optional provider credentials exported to LiteLLM. |

Register model deployments through the LiteLLM admin API. The database holds model, team, and virtual key state. Keep `/data` and the original credential files together when moving or restoring a deployment. Give each running guest its own volume. Stop the guest with `SIGTERM` and allow the proxy and database to finish shutting down before detaching `/data`.

Startup uses the upstream `ProxyExtrasDBManager.setup_database` to migrate the schema and records success in `/data/.litellm-schema-stamp` so subsequent boots can skip migrations for that version. The upstream `build_request_log_indexes` runs in the background and writes `/data/.litellm-indexes-stamp` on success, so an interrupted build is retried on the next boot. The smoke test uses the same 10-second stop budget as Firecracker's `TimeoutStopSec=10s`.

API docs default to disabled. Set `NO_DOCS=false` to enable them. The image workflow publishes by commit SHA and records the signed index digest and its Cosign verification command in the job summary.
