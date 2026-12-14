# Arca GPU fabric

Run `arca gpu-fabric check --config fabric.json` to validate the configuration, then `arca gpu-fabric serve --config fabric.json` to start the gateway. Both commands accept `--mode mock` to require mock burst providers. This example uses two local inference servers.

```json
{
  "listen": "127.0.0.1:8090",
  "receiptsPath": "fabric-receipts.jsonl",
  "tier0": {
    "provider": "owned",
    "endpoint": "http://127.0.0.1:8000",
    "model": "chat"
  },
  "tier1": {
    "provider": "mock",
    "instanceId": "burst",
    "endpoint": "http://127.0.0.1:8001",
    "model": "chat",
    "canary": true,
    "dphUsd": 1.25
  },
  "policy": {
    "dailyBudgetUsd": 1.0,
    "tier0Slots": 2,
    "wakeConcurrency": 2,
    "wakeQueueMs": 100,
    "tier0MaxContext": 8192,
    "reconcileIntervalS": 60,
    "bootGraceS": 300,
    "zombieGraceS": 300,
    "idleStopS": 300,
    "drainGraceS": 30,
    "schedulingTimeoutS": 45
  }
}
```

The floor admits inference while a rental starts. Set `X-Arca-Tier: 1` to request burst capacity explicitly. Use compatible serving models on both tiers. A request that names the floor's model stays on the floor if the burst slot declares a different `model`. New streams switch after readiness checks succeed. An open stream holds its backend while data arrives. Connections to a backend time out after two seconds. The proxy waits up to `policy.responseHeaderTimeoutS` (default 30 seconds) for response headers and up to `policy.streamInactivityS` (default 60 seconds) between chunks.

Read `GET /_arca/fabric/status` on the loopback listener. To expose inference on another interface, set `adminListen` to a separate loopback socket address. Health, readiness, metrics and model-list requests are answered locally. The receipt journal requires mode `0600`. Startup repairs a trailing record that lacks its newline and restores the last 64 lifecycle receipts, the latest `spend_tick` per slot, spend and rental clocks under the journal lock. A corrupt complete record leaves the file untouched and blocks paid wakes. Check preflight rejects corrupt complete records, lines over 64 KiB and unreadable rental timestamps. During service, `journal.state` reports `opening`, `ready` or `degraded`, and recent receipts remain available in memory. Status exposes cumulative `journal.write_errors` and `journal.dropped_receipts` if persistence fails or its 64-record retry queue fills. A write that takes ten seconds, a failed write or a full queue degrades the journal until a later write syncs. The counters keep their totals after recovery. Rates estimate hourly **compute rental** in USD. Retained storage has its own charges.

## Budget and rental lifetime

Paid burst is disabled by default. Set `policy.dailyBudgetUsd` to a positive amount to allow it. The UTC week starts on Monday and defaults to seven daily budgets. Set `weeklyBudgetUsd` or `perRunBudgetUsd` for additional limits. A run covers all burst slots in the service and continues across restarts with an active lease. The ledger uses configured `dphUsd` for active compute, `storageDphUsd` for stopped disks and recorded `transfer_micros` charges. These are estimates, so configure rates for each paid slot. The gateway warns at 80%, refuses paid wakes at 100% and drains active paid rentals for destruction. A degraded journal also blocks paid wakes. Spend is counted and checked against each budget every second. The journal itemizes it as one `spend_tick` per slot every `reconcileIntervalS`, before each lifecycle receipt and at shutdown. After a crash, billing resumes from the last recorded time.

Both `leaseTtlS` and `stoppedDiskTtlS` default to 7200 seconds. Set either in `policy` or override it per slot. A lease can last at most 21600 seconds. Set `pinned` with a nonblank `pinReason` to retain a stopped disk and receive an alert instead of a budget-triggered deletion. Lease expiry still applies. During a forced drain, new traffic stays on the floor and existing streams have up to `drainGraceS` seconds to finish. Use `dryRun` to report these destruction decisions without issuing them.

The standalone Rust `offer_gate` module screens candidate hosts before selection. It bounds warm and preferred-region choices against the cheapest eligible compute-plus-storage price. Set `preferredRegions` in priority order, optionally supply `fallbackRegions` and use `preferredRegionMaxPremiumPct` to change the default 15% premium. Zero permits only offers tied for the lowest price.

## Registered slots

Services on the same host can add inference backends while the gateway runs. The registry is available only on the loopback control listener.

```sh
curl http://127.0.0.1:8090/_arca/fabric/slots --json '{
  "slot_id": "gpu-a",
  "endpoint": "http://127.0.0.1:8002",
  "models": ["chat-large"],
  "tier": "tier1",
  "lease_ttl_s": 120
}'
```

Repeat the request before `lease_ttl_s` elapses to renew the lease. Leases longer than 3600 seconds are shortened to that limit. `GET /_arca/fabric/slots` lists the slots and `DELETE /_arca/fabric/slots/{id}` removes one. An expired or removed slot receives no new requests, and its open streams can finish. The registry holds up to 64 slots with up to 16 models each and is empty after a restart.

Optional fields:

- `weight`, from 1 to 100, sets the share of streams among slots in the same tier. The default is 1.
- `tags` holds up to 16 labels.
- `canary` selects the check for each model: `chat` (the default), `embeddings`, or `models` to check only that the backend lists the model.

On the default listener, registered slots that serve the requested `model` are ordered by tier (`tier0`, `tier0_5`, `tier1`, `fallback`). The configured floor and burst slots take priority for their own models. A registered slot serves those models while the burst slot wakes or the floor is unavailable. A request wakes only a burst slot that serves its model or declares none. Requests for registered models never wake a paid rental unless the burst slot also declares the model. If every slot for a model is unhealthy, the gateway returns 503. `GET /v1/models` lists only models that a healthy slot can serve now.

A new slot receives requests after its first canary passes. Changing its endpoint, models or canary repeats that check. The gateway then checks each registered slot, the floor and any ready burst slot every `policy.canaryIntervalS` seconds (default 60, from 1 to 3600). It checks again within five seconds of a failure. Two consecutive failures evict the slot and one pass restores it. Configured slots use their readiness checks, including inference when `canary` is true. Canary requests do not count as activity, so they never postpone an idle stop.

The `slots` list in `/_arca/fabric/status` reports health, canary results, streams and lease expiry for every slot. The rental cost of a registered slot is `null` because the service that registered it owns the rental. That service must also stop the rental.

## Compute profiles

Each entry in `profileListeners` binds a distinct `listen` socket to one `profile`. Restrict access to each socket according to its intended callers. The original `listen` socket retains its existing routing and single-attempt behavior. Profile sockets strip the caller's `X-Arca-Profile`, `X-Arca-Custody`, `X-Arca-Country` and `X-Arca-Tier` headers. They apply the same placement rules to inference and model discovery. Declare the model on each static slot that should serve named requests.

- `br_sovereign_prod` requires verified BR residency and at least enterprise custody on owner or enterprise cloud backends. It allows the floor, tier 1 and fallback.
- `br_sovereign_24x7_small` applies the same requirements and excludes fallback.
- `dev_eval_cheap` allows synthetic data on all four tiers without a residency requirement. It excludes unreviewed connectors.

Set `connector`, `custody` and `country` on static slots or registrations. Supply only verified country codes. Enterprise cloud requires `dpaVerified` on static slots or `dpa_verified` on registrations to claim `enterprise_dpa`. Registrations default to `synthetic_only` and infer `notebook` for `tier0_5` or `rental_gpu` elsewhere. The registry trusts the local operator to verify these declarations.

Profile requests try eligible slots in tier order. An upstream 529, 503, 502, transport failure or response header timeout temporarily skips that slot across profile listeners. The gateway tries up to `policy.maxPreFirstByteAttempts` distinct slots (default 3) and stops retrying when it accepts response headers. The jittered delay uses `policy.circuitBreakerBaseS` (default 30) and `policy.circuitBreakerMaxS` (default 90). Check `tripped_until_utc` in slot telemetry. The breaker leaves leases and canary health intact.

## Burst providers

- `vast` requires a numeric `instanceId`, a positive hourly compute estimate in `dphUsd`, and `tokenFile`. The ledger uses the higher of the configured and observed rates for compute and stopped storage. The gateway starts and stops the existing instance, preserving its disk until destruction. If a start response is lost, the lease begins at once. It ends early only after at least three consecutive stopped readings spanning `policy.createReconcileS`, including after a restart. After destruction, configure a new instance ID before reuse. Set `fallback` to a second burst slot to retire a rental that stays in scheduling past the timeout.
- `verda` requires a lowercase UUID for `instanceId`, a positive hourly compute estimate in `dphUsd`, and `deployment` with `instanceType`, `locationCode`, `hostname`, `osVolumeId` and optional `sshKeyIds`. The gateway deletes compute with an empty volume-deletion list. It checks active compute by retained OS volume and redeploys from that volume on the next wake. Set `endpoint` to an inference address that follows the replacement instance. If a create response is lost, the gateway reconciles the retained volume and generation marker. Another create requires at least three empty inspections spanning `policy.createReconcileS` (default 60 seconds).
- `cloudRun` uses the service URL in `endpoint` and requires a positive hourly compute estimate in `dphUsd`. Configure the service for request-based billing with minimum instances zero. The gateway tracks demand, stops probing the idle service, and leaves physical replica scaling to Cloud Run.
- `mock` models compute in process and uses the configured HTTP inference endpoint. Set `mockRunning` to true to exercise watchdog recovery after startup.

Vast and Verda read their bearer credential from a regular file owned by the service user, mode `0600` or `0400`. Arrange renewal of Verda’s short-lived bearer token before expiry. Atomically replace the credential file with the renewed token and the same owner-only permissions. The gateway rereads it for every control request. Credential and journal paths must have symlink-free components. Use `apiBase` to point an adapter at an HTTP loopback test server or HTTPS control plane, including the provider's API version path.

Add `heartbeatUrl` to require a second successful liveness probe. Set `policy.dryRun` to record zombie detections while leaving the affected rental running. For vLLM soft sleep, set `sleepModeEnabled` and `devSleepUrl` on the burst slot and `policy.softSleepIdleS` below `idleStopS`. The dev endpoint requires a loopback, RFC 1918 or CGNAT IP literal. Soft sleep retains the compute reservation until the provider confirms the hard stop.
