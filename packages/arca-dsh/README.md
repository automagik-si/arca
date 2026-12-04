# Arca Doctor for DSH

`arca-dsh` is an Apache-2.0 plugin for DeepSeek Harness (DSH). It supports Node
24.9 or later and DSH `>=0.2.2-rc.1 <0.3.0-0`.

Install into a dedicated DSH profile using a full commit SHA or a packed npm artifact.

```sh
dsh plugin --profile <profile> add -w 'github:automagik-si/arca#<commit>&path:/packages/arca-dsh'
```

For a tarball from `npm pack`, pass the absolute tarball path in place of the Git
specifier.

The package bundle contributes an `arca-dsh` row. Enable local tools or the replica
by configuring that row. With neither enabled the row starts no services.

## Local Doctor

Set the `local` configuration on the `arca-dsh` row in your profile.

```yaml
- id: arca-dsh
  config:
    local:
      socketPath: /run/arca/arca.sock
      viewerTokenPath: /path/to/arca-viewer.token
```

Use a local Arca bearer scoped to the read verbs and `action_propose`, stored in a
regular file with mode `0400`. The plugin rereads it on every MCP request. The
local Doctor restricts the profile’s agents to Arca reads and `arca_propose`.
`arca_propose` records a pending change for the owner to approve through Arca’s
normal approval flow. The local profile needs DSH’s `agents` and `tools` services.

Trusted applications can also import `arca-dsh/arca-client` and
`arca-dsh/arca-tools` to compose their own integration.

## Cloud Doctor replica

Use `cloudDoctor: true` on the `arca-dsh` row, or install `arca-dsh` as a dependency
without adding it to the profile’s bundle list. For the dependency-only setup,
use `profile/package.json` as the profile manifest template and copy
`cloud-doctor.patch.yml` to the profile’s `cordis.patch.yml`. The latter mounts
`arca-dsh/replica` directly. Configure a model in DSH and start `dsh --profile <profile>`.

| Environment variable | Purpose |
| --- | --- |
| `DOCTOR_PROVIDER`, `DOCTOR_MODEL`, `DOCTOR_ISSUER` | DSH inference route and verified identity issuer. |
| `DOCTOR_ARCA_ORIGIN` | Canonical Arca HTTPS origin without a trailing slash. |
| `DOCTOR_ROUTER_ORIGIN` | Optional. Omit it or leave it empty for direct single-node mode. For multi-node failover, set it to the router’s canonical `https://` origin without a trailing slash. |
| `DOCTOR_REPLICA_ID`, `DOCTOR_FLEET_TOKEN` | Replica identifier and bearer for authenticating requests to the replica. Keep the bearer separate from the proxy’s other credentials. |
| `DOCTOR_NATS_SERVERS`, `DOCTOR_NATS_CREDS` | Comma-separated NATS URLs and a scoped credentials file. |
| `DOCTOR_NATS_BUCKET` | Shared, pre-provisioned JetStream KV bucket. Defaults to `CLOUD_DOCTOR`. Use a file-backed bucket with three replicas and a lifetime covering the invite journey. Grant access to the bucket keys and stream info. |
| `DOCTOR_HOST`, `DOCTOR_PORT` | Listener bind address and port. Defaults to loopback on port 8788. Put TLS ingress in front of it and restrict access to the trusted proxy or fleet router. |
| `DOCTOR_DEPLOY_IDLE_MS` | Timeout between deploy stream reads in milliseconds. Defaults to 30000. |
| `DOCTOR_CHIEF_TIMEOUT_MS` | Optional Chief chat timeout in milliseconds. Defaults to 30000 and accepts integers from 1000 to 120000. |

The trusted proxy must verify the caller’s identity and invitation on every
request, strip client-supplied `x-doctor-*` headers, and forward the verified
`x-doctor-issuer`, `x-doctor-subject` and `x-doctor-invite`. It may also send a
percent-encoded `x-doctor-name` and the bound `x-doctor-session` cookie value.
Guest sessions can chat. Arca authorizes writes against the signed-in session.
The replica requires the fleet bearer for `GET /health`, `/v1/doctor/*` and
`/v1/chief/chat` in both modes. In direct mode it sends no heartbeat. With a
router configured, it uses the same bearer to post its health to the router’s
`/internal/heartbeat` once per second.

`POST /v1/doctor/message` takes `{turnId, message?}`. Explicit user actions use
`{turnId, action}` with `install`, `retry` or `notify`. Notifications also take a
`product` of `genie`, `omni` or `mykes`. The proxy must reuse the same `turnId`
when submitting again. Read `GET /v1/doctor/history` or stream a turn with
`GET /v1/doctor/stream?turn=<turnId>` and resume committed events using
`Last-Event-ID`. Open a `ready` event’s HTTPS workspace URL only on an explicit
user click. A retry can create a new deploy only after Arca confirms zero charge.
Arca must enforce consent, session authorization and idempotency for project and
deploy requests. Its deploy stream must begin with a current progress, ready or
failed snapshot. The replica caps Doctor request bodies at 24 KiB and allows
one pending turn per invite thread with a 30-minute expiry. Each thread has
room for 24 chat turns and 8 action turns.

### Chief of Staff chat

Send `POST /v1/chief/chat` with `Authorization: Bearer <DOCTOR_FLEET_TOKEN>`
and a JSON body of up to 64 KiB. Include `threadId` (1–128 ASCII letters,
digits, underscores, or hyphens) and `message` (a nonempty string of up to 4000
characters). The caller can include `history` (up to 40 `{role, text}` entries
with `user` or `assistant` roles and up to 4000 characters per entry) and
`context` (a JSON object with current fleet data). The `x-doctor-issuer` and
`x-doctor-subject` headers are optional.

The optional `actions` allowlist accepts up to 32 distinct names in the form
`[a-z][a-z0-9_]{1,63}`. Supply names such as `inspect_incident` or objects
containing `name` and an optional `description` of up to 300 characters.

A successful request returns `200` with `Cache-Control: no-store` and a JSON
object containing `reply` (Portuguese text) and `proposal` (`null` or an object
with an allowlisted `action` and a JSON `parameters` object). The caller uses
the proposal for operator confirmation.

`POST /v1/doctor/voice` requires the same fleet bearer and returns
`501` with the JSON error `voice_unsupported` and `Cache-Control: no-store`.

Run `npm ci` and `npm test` in this package with Node 24.11.0 to verify the
runtime, both patches, and the contents of the npm artifact.
