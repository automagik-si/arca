# Arca Doctor for DSH

`arca-dsh` is an Apache-2.0 plugin for DeepSeek Harness (DSH)
`>=0.3.0-rc.1 <0.4.0-0`. The package requires Node 24.9 or later. When running
DSH, use a Node version supported by its CLI (`^24.22.3 || >=26.13.1` for DSH
`0.3.0-rc.1`).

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
normal approval flow. The local profile needs DSH’s `agents` and `tools` services
and the native tool registry enabled by `@deepseek-ai/dsh-base`.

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

The trusted proxy must verify the caller’s identity and invitation on every
request, strip client-supplied `x-doctor-*` headers, and forward the verified
`x-doctor-issuer`, `x-doctor-subject` and `x-doctor-invite`. It may also send a
percent-encoded `x-doctor-name` and the bound `x-doctor-session` cookie value.
Guest sessions can chat. Arca authorizes writes against the signed-in session.
The replica requires the fleet bearer for `GET /health` and `/v1/doctor/*` in
both modes. In direct mode it sends no heartbeat. With a router configured, it
uses the same bearer to post its health to the router’s `/internal/heartbeat`
once per second.

`POST /v1/doctor/message` takes `{turnId, message?}`. When the body omits its own
`turnId`, the replica mints `turn-` and 32 hex digits and returns it as `{turnId}`.
Only the body's own fields count. Explicit user actions use
`{turnId, action}` with `install`, `retry` or `notify`. Notifications also take a
`product` of `genie`, `omni` or `mykes`. The proxy must reuse the same `turnId`
when submitting again. Read `GET /v1/doctor/history` or stream a turn with
`GET /v1/doctor/stream?turn=<turnId>` and resume committed events using
`Last-Event-ID`. Open a `ready` event’s HTTPS workspace URL only on an explicit
user click. A retry can create a new deploy only after Arca confirms zero charge.
Arca must enforce consent, session authorization and idempotency for project and
deploy requests. Its deploy stream must begin with a current progress, ready or
failed snapshot. The replica caps request bodies at 24 KiB and allows one pending
turn per invite thread with a 30-minute expiry. Each thread has room for 24 chat
turns and 8 action turns.

Run `npm ci` and `npm test` in this package with Node 24.11.0 to verify the
runtime, both patches, and the contents of the npm artifact.
