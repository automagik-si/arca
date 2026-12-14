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

The floor admits inference while a rental starts. Set `X-Arca-Tier: 1` to request burst capacity explicitly. Use compatible serving models on both tiers. New streams switch after readiness checks succeed. An open stream holds its backend while data arrives. The proxy waits up to `policy.responseHeaderTimeoutS` (default 30 seconds) for response headers and up to `policy.streamInactivityS` (default 60 seconds) between chunks.

Read `GET /_arca/fabric/status` on the loopback listener. To expose inference on another interface, set `adminListen` to a separate loopback socket address. Health, readiness, metrics and model-list requests are answered locally. The receipt journal requires mode `0600`. Startup repairs incomplete trailing records and restores the last 64 receipts, spend and rental clocks under the journal lock. Check preflight rejects interior corruption. During service, `journal.state` reports `opening`, `ready` or `degraded`, and recent receipts remain available in memory. Status exposes cumulative `journal.write_errors` and `journal.dropped_receipts` if persistence fails or its 64-record retry queue fills. Rates estimate hourly **compute rental** in USD. Retained storage has its own charges.

## Budget and rental lifetime

Paid burst is disabled by default. Set `policy.dailyBudgetUsd` to a positive amount to allow it. The UTC week starts on Monday and defaults to seven daily budgets. Set `weeklyBudgetUsd` or `perRunBudgetUsd` for additional limits. A run covers all burst slots in the service and continues across restarts with an active lease. The ledger uses configured `dphUsd` for active compute, `storageDphUsd` for stopped disks and recorded `transfer_micros` charges. These are estimates, so configure rates for each paid slot. The gateway warns at 80%, refuses paid wakes at 100% and drains active paid rentals for destruction. A degraded journal also blocks paid wakes.

Both `leaseTtlS` and `stoppedDiskTtlS` default to 7200 seconds. Set either in `policy` or override it per slot. A lease can last at most 21600 seconds. Set `pinned` with a nonblank `pinReason` to retain a stopped disk and receive an alert instead of a budget-triggered deletion. Lease expiry still applies. During a forced drain, new traffic stays on the floor and existing streams have up to `drainGraceS` seconds to finish. Use `dryRun` to report these destruction decisions without issuing them.

The standalone Rust `offer_gate` module screens candidate hosts before selection. It bounds warm and preferred-region choices against the cheapest eligible compute-plus-storage price. Set `preferredRegions` in priority order, optionally supply `fallbackRegions` and use `preferredRegionMaxPremiumPct` to change the default 15% premium. Zero permits only offers tied for the lowest price.

## Burst providers

- `vast` requires a numeric `instanceId`, a positive hourly compute estimate in `dphUsd`, and `tokenFile`. The ledger uses the higher of the configured and observed rates for compute and stopped storage. The gateway starts and stops the existing instance, preserving its disk until destruction. After destruction, configure a new instance ID before reuse. Set `fallback` to a second burst slot to retire a rental that stays in scheduling past the timeout.
- `verda` requires a lowercase UUID for `instanceId`, a positive hourly compute estimate in `dphUsd`, and `deployment` with `instanceType`, `locationCode`, `hostname`, `osVolumeId` and optional `sshKeyIds`. The gateway deletes compute with an empty volume-deletion list. It checks active compute by retained OS volume and redeploys from that volume on the next wake. Set `endpoint` to an inference address that follows the replacement instance. If a create response is lost, the gateway reconciles the retained volume and generation marker. Another create requires at least three empty inspections spanning `policy.createReconcileS` (default 60 seconds).
- `cloudRun` uses the service URL in `endpoint`. Configure the service for request-based billing with minimum instances zero. The gateway tracks demand, stops probing the idle service, and leaves physical replica scaling to Cloud Run.
- `mock` models compute in process and uses the configured HTTP inference endpoint. Set `mockRunning` to true to exercise watchdog recovery after startup.

Vast and Verda read their bearer credential from a regular file owned by the service user, mode `0600` or `0400`. Arrange renewal of Verda’s short-lived bearer token before expiry. Atomically replace the credential file with the renewed token and the same owner-only permissions. The gateway rereads it for every control request. Credential and journal paths must have symlink-free components. Use `apiBase` to point an adapter at an HTTP loopback test server or HTTPS control plane, including the provider's API version path.

Add `heartbeatUrl` to require a second successful liveness probe. Set `policy.dryRun` to record zombie detections while leaving the affected rental running. For vLLM soft sleep, set `sleepModeEnabled` and `devSleepUrl` on the burst slot and `policy.softSleepIdleS` below `idleStopS`. The dev endpoint requires a loopback, RFC 1918 or CGNAT IP literal. Soft sleep retains the compute reservation until the provider confirms the hard stop.
