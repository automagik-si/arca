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

The floor admits inference while a rental starts. Set `X-Arca-Tier: 1` to request burst capacity explicitly. Use compatible serving models on both tiers. A request that names the floor's model stays on the floor if the burst slot declares a different `model`. A request that the floor cannot serve gets a [cold-start response](#cold-starts) instead. New streams switch after readiness checks succeed. An open stream holds its backend while data arrives. Connections to a backend time out after two seconds. The proxy waits up to `policy.responseHeaderTimeoutS` (default 30 seconds) for response headers and up to `policy.streamInactivityS` (default 60 seconds) between chunks.

By default, a request that waits `policy.wakeQueueMs` for one of the `policy.tier0Slots` goes to the floor anyway. Set the optional `policy.tier0QueueTimeoutS`, from 1 to 3600, to keep the floor within its slots. A request that waits `wakeQueueMs` still wakes the burst slot, and then keeps waiting for a floor slot. If none is free after `tier0QueueTimeoutS`, the gateway answers `503 Service Unavailable` with `{"error":"floor busy, try again shortly"}` and a `Retry-After` of at most 30 seconds. If `tier0QueueTimeoutS` is shorter than `wakeQueueMs`, waiting alone wakes nothing. The gateway's own canary requests need no slot.

Read `GET /_arca/fabric/status` on the loopback listener. To expose inference on another interface, set `adminListen` to a separate loopback socket address. Health, readiness, metrics and model-list requests are answered locally. The receipt journal requires mode `0600`. Startup repairs a trailing record that lacks its newline and restores the last 64 lifecycle receipts, the latest `spend_tick` per slot, spend and rental clocks under the journal lock. A corrupt complete record leaves the file untouched and blocks paid wakes. Check preflight rejects corrupt complete records, lines over 64 KiB and unreadable rental timestamps. During service, `journal.state` reports `opening`, `ready` or `degraded`, and recent receipts remain available in memory. Status exposes cumulative `journal.write_errors` and `journal.dropped_receipts` if persistence fails or its 64-record retry queue fills. A write that takes ten seconds, a failed write or a full queue degrades the journal until a later write syncs. The counters keep their totals after recovery. Rates estimate hourly **compute rental** in USD. Retained storage has its own charges.

## Budget and rental lifetime

Paid burst is disabled by default. Set `policy.dailyBudgetUsd` to a positive amount to allow it. The UTC week starts on Monday and defaults to seven daily budgets. Set `weeklyBudgetUsd` or `perRunBudgetUsd` for additional limits. A run covers all burst slots in the service and continues across restarts with an active lease. The ledger uses configured `dphUsd` for active compute, `storageDphUsd` for stopped disks and recorded `transfer_micros` charges. Vast and Verda slots also use [the rates that the provider reports](#burst-providers). These are estimates, so configure rates for each paid slot. The gateway warns at 80%, refuses paid wakes at 100% and drains active paid rentals for destruction. A degraded journal also blocks paid wakes. Spend is counted and checked against each budget every second. The journal itemizes it as one `spend_tick` per slot every `reconcileIntervalS`, before each lifecycle receipt and at shutdown. After a crash, billing resumes from the last recorded time.

Both `leaseTtlS` and `stoppedDiskTtlS` default to 7200 seconds. Set either in `policy` or override it per slot. A lease can last at most 21600 seconds. Set `pinned` with a nonblank `pinReason` to retain a stopped disk and receive an alert instead of a budget-triggered deletion. Lease expiry still applies. During a forced drain, new traffic stays on the floor and existing streams have up to `drainGraceS` seconds to finish. Use `dryRun` to report these destruction decisions without issuing them.

The standalone Rust `offer_gate` module screens candidate hosts before selection. It bounds warm and preferred-region choices against the cheapest eligible compute-plus-storage price. Set `preferredRegions` in priority order, optionally supply `fallbackRegions` and use `preferredRegionMaxPremiumPct` to change the default 15% premium. Zero permits only offers tied for the lowest price.

## Cold starts

The floor answers first whenever it is healthy and serves the model. If no ready backend can serve a request and a burst slot is waking for it, the gateway answers at once with `503 Service Unavailable`:

```http
HTTP/1.1 503 Service Unavailable
Retry-After: 540
Content-Type: application/json

{"error":"starting, try again in 9 minutes"}
```

`Retry-After` is the rest of `policy.bootGraceS` in seconds, counted from the first request that needed the machine. Once that time is over, the gateway stops promising a machine. It keeps metering and tracking whatever it may have started, and only a new request starts another wake. Set `bootGraceS` to the time that the machine needs to boot and load the model. Set `idleStopS` long enough for the caller to come back. If the budget is spent, the placement policy forbids the slot or nothing serves the model, the gateway starts no machine and answers with a plain 503 instead.

Set the optional `policy.bootHintS`, from 1 to `bootGraceS`, to the time that a boot usually takes. `Retry-After` then counts down from it instead. A boot that takes longer keeps the full `bootGraceS`, and callers are told to come back in at most 60 seconds.

On the default listener, declare the floor's `model`. A floor without one may serve any model, so it receives every request while a burst slot wakes. A floor that declares another model never receives a request for a burst model. If no burst slot is ready or waking, the caller gets a plain 503. Requests for the floor's own model do not keep a burst slot awake, unless that slot declares the same model or none.

## Several models on one machine

A static slot takes either `model` or `models`, a list of up to 16 names. Use `models` when one machine serves, for example, chat and speech behind one endpoint:

```json
"tier0": {
  "provider": "owned",
  "endpoint": "http://127.0.0.1:8000",
  "model": "small-chat",
  "fallbackRewrites": { "large-chat": "small-chat" },
  "textOnly": true
},
"tier1": {
  "provider": "verda",
  "endpoint": "https://burst.example.com",
  "models": ["large-chat", "voice"]
}
```

The slot is ready only when `/v1/models` lists every declared model. It has one idle timer, so a request for any of its models keeps the machine for all of them. With `canary` set to true, the first declared model must answer chat completions.

### Fallback to the floor

`fallbackRewrites` on `tier0` names the floor model that answers for another model while no rental can. In this example:

| Request | While `tier1` is not ready | Wakes `tier1` |
| --- | --- | --- |
| `small-chat`, text | the floor | never |
| `small-chat` with an image | `415` | never |
| `small-chat`, text over `tier0MaxContext` | `400` | never |
| `large-chat`, text | the floor, as `small-chat` | yes |
| `large-chat`, text over `tier0MaxContext` | [cold-start response](#cold-starts) | yes |
| `large-chat` with an image | [cold-start response](#cold-starts) | yes |
| `voice` | [cold-start response](#cold-starts) | yes |

- The gateway changes only `model` in the request body, for plain and streamed requests. The reply names the floor model.
- Once `tier1` is ready, requests go there with their original model name.
- The floor also takes over a text request that fails on `tier1` with 502, 503, 529, a transport error or a response header timeout. This covers the time until the gateway notices an eviction.
- If the budget is spent, the floor keeps answering text, and nothing wakes.
- A rewritten request wakes the rental but does not count as activity on it afterwards.
- `textOnly` tells the gateway that the floor cannot see images, so it never sends the floor one. If only the floor answers for the model, the gateway replies `415 Unsupported Media Type` with `{"error":"this model cannot read images"}` and wakes nothing. With `textOnly` set to `false` (the default), the floor gets the image.
- The gateway finds images in `messages`, `input` and `prompt`, as `image_url`, `input_image` or `image` parts of their content, including tool results. The arguments of a tool call are text, whatever their names. It does not look for audio or video parts.
- The floor never gets a prompt over `policy.tier0MaxContext` tokens (default 8192), so set it to the context of the floor's model. The gateway estimates one token per four bytes of text in `messages`, `input`, `prompt`, `system`, `instructions` and `tools`. Images and the requested answer length, such as `max_tokens`, do not count.
- If a prompt is too long for the floor and no burst slot is ready or can wake for it, the gateway replies `400 Bad Request`. The error has the code `context_length_exceeded`. Its message contains `maximum context length` and the value of `tier0MaxContext`, so that clients can compact the chat.
- Audio requests never fall back.
- Each target must be a model that `tier0` declares.
- `GET /v1/models` lists `large-chat` only while `tier1` is ready.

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
- `verda` rents one spot machine without a kept disk. It requires a lowercase UUID for `instanceId`, a positive hourly compute estimate in `dphUsd`, and a `deployment`. The UUID is only a name for the slot. No two Verda slots may share one, even at different API bases. Set `endpoint` to an inference address that follows each new machine. See [Verda spot machines](#verda-spot-machines).
- `cloudRun` uses the service URL in `endpoint` and requires a positive hourly compute estimate in `dphUsd`. Configure the service for request-based billing with minimum instances zero. The gateway tracks demand, stops probing the idle service, and leaves physical replica scaling to Cloud Run.
- `mock` models compute in process and uses the configured HTTP inference endpoint. Set `mockRunning` to true to exercise watchdog recovery after startup.

Vast and Verda read their credential from a regular file owned by the service user, mode `0600` or `0400`. Vast requires `tokenFile`, which holds a bearer token. Verda requires either `tokenFile` or `oauthCredentialsFile`, never both.

- The gateway rereads `tokenFile` for every control request. Verda's bearer tokens are short-lived, so renew the token before it expires and replace the file atomically with the same owner-only permissions.
- `oauthCredentialsFile` holds a Verda API client as `{"clientId": "...", "clientSecret": "..."}`. The gateway exchanges it for access tokens and keeps them in memory only. It renews a token 60 seconds before expiry, or after three quarters of a lifetime under four minutes. If Verda answers a read or a deletion with 401, the gateway renews the token and repeats the request once. It never repeats a refused create that way. The same request reads a fresh instance list first, within its original deadline. It rereads the file at each renewal.

Credential and journal paths must have symlink-free components. Use `apiBase` to point an adapter at an HTTP loopback test server or HTTPS control plane, including the provider's API version path.

### Verda spot machines

A Verda slot creates a machine for a request and deletes it, with its disk, at every stop. The `deployment` takes:

- `instanceType`, `locationCode`, `hostname` and optional `sshKeyIds`.
- `spot`, which must be `true`. If Verda refuses a spot machine, the gateway never rents an on-demand one instead.
- `image`, the name of an OS image, such as `24.04.cuda12.9-v100.docker`. The gateway refuses an ID, because that could be a volume that you still need.
- `osVolume`, with a `name` and a `size` in GB. Its `onSpotDiscontinue` accepts only `delete_permanently`, the default.
- `startupScriptId`, a script stored at Verda, or `startupScriptFile`, a local script. Set at most one. The file must be a regular file of at most 64 KiB that starts with `#!`, and its path must have no symlinks. The gateway reads it for every create and never records its content.

The check refuses `osVolumeId` and `diskMode`, even when they are null. A slot never keeps a disk between machines.

#### Which machine belongs to the slot

The gateway writes each create to the journal before it sends it. The answer of Verda to that create names the machine by its exact ID. The gateway writes this ID to the journal too, and waits until it is on disk. Only then does it use the machine, and it never deletes any other ID. The same holds after a restart. If the ID cannot be written, the gateway removes the incomplete record from the journal. The slot raises an alert, keeps charging the machine, and neither creates nor deletes anything until the write succeeds.

Each create has the description `fabric-<instanceId>-<generation>` with a new number. A description never proves which machine belongs to the slot. It only shows that a machine may cost money.

Before each create, the gateway reads the instance list. It accepts only a complete answer with status 200. If the read fails, or any active machine has a description that starts with `fabric-<instanceId>-`, it creates nothing.

An active machine with such a description that is not on record blocks the slot. The gateway never uses it, never deletes it, and counts it against the budget. Requests for the slot's model get a 503 or the floor. The slot works again after you delete or rename that machine. Its own machine still ends at the idle stop, the lease limit or the budget limit.

If a recorded machine returns after it went missing, it also blocks the slot and counts, whatever its description says by then. The gateway deletes it by its recorded ID. It also charges the machine for the whole time that it left uncharged, even if another machine ran meanwhile. After an acknowledged deletion, that time starts at the first read without the machine.

The slot remembers up to four earlier machines, across restarts. Each stays on record until at least three reads in a row without it span `policy.createReconcileS`, whatever happens to the others. Until then it also blocks the slot and counts, unless Verda acknowledged its deletion. After that it only gives up its place to a newer one. While four may still run, the slot creates nothing and raises an alert.

Other machines with the name of the slot have no record. When the list shows fewer of them, their count falls only after reads that satisfy the same rule, and only to the most that any of these reads found.

The slot also stops serving when the list cannot be read, when its machine is missing from the list, and when Verda does not report the machine as spot. It serves again after a clean read and a readiness check. If Verda limits the rate of reads, that holds for every slot at the same `apiBase`. Due deletions of recorded machines still go out.

#### What a machine costs

The gateway charges each active machine at the `price_per_hour` that Verda lists for it, plus the configured `storageDphUsd` for its OS volume. This rate can be below or above `dphUsd`. The gateway uses `dphUsd` alone, as an estimate that includes the disk, until the list first shows the machine and when its price is missing or invalid. A price too large to count exhausts the budget.

If several machines count, the highest rate among them applies to each. While one of them is missing from the list, that rate is at least `dphUsd` and never falls. A new rate applies from the read that shows it. The journal records it as `rate_updated`, with the rate in `rate_micros`, so a restart charges the time in between at the same rate. When no machine is left, the slot returns to `dphUsd`.

#### When a machine ends

One request leads to at most one machine. If Verda evicts the machine, has no capacity for it, or keeps it in scheduling past `policy.schedulingTimeoutS`, the slot returns to `stopped`. The next request creates another. After a create that brought up no machine, that waits for a delay that grows to about a minute. If Verda refuses the create itself, the slot sends no other for at least 60 seconds. The same request may try again after that, until `policy.bootGraceS` is over. The 60 seconds are only in memory, so after a restart a new request can create at once.

If two Verda slots serve the same model and the first gives up on a machine in scheduling, the request behind that machine ends. A request that arrives while the machine is being deleted moves to the second slot and keeps its own deadline. If the second slot is blocked, the first one tries again and keeps serving the model.

A machine that is missing from the list is not gone yet. The gateway keeps charging it until Verda lists it as ended, Verda acknowledged its deletion, or three reads in a row span `policy.createReconcileS` (default 60 seconds).

#### What the answer to a create means

| Answer of Verda | What the gateway does |
|---|---|
| 200, 201 or 202 that names exactly one valid machine ID | Writes the ID to the journal, then uses the machine. |
| 401 | Verda created nothing. With `oauthCredentialsFile`, the gateway records `create_unauthorized`, renews the token once, reads a fresh list and tries again. A second 401 in a row, or one with `tokenFile`, counts as a refusal, as below, and renews nothing. |
| 400, 403, 422 or 429 | Verda created nothing. Records `create_refused` and waits at least 60 seconds. A restart ends this wait, because it is only in memory. |
| Any other status, including 408, 409, 499, 203 to 207, every 3xx and every 5xx | Unknown. The slot stays blocked, as below. |
| No answer within 60 seconds, two IDs, an invalid ID, or an ID that contains a credential | Unknown. The slot stays blocked, as below. |

#### When a create gets no usable answer

After an unknown answer, nobody can tell from the instance list which machine it made, because anybody can write a description. So the slot stays blocked, even after a restart:

- It serves nothing and creates nothing. Requests get a 503 or the floor.
- It never uses or deletes a machine that it finds, even if exactly one matches.
- It charges every active machine that carries its name. If it finds none, it charges one machine until `policy.createReconcileS` is over.
- Its alert stays until an operator resolves it. It shows from the start of the gateway, and a failed read does not replace it.

To resolve it, look for machines of the slot in the Verda console and delete them there. Then give the slot a new `instanceId`.

#### Journals of earlier versions

Earlier versions could take over a machine by its description. If the journal shows that such a machine was still active, the slot counts it but neither uses nor deletes it, and waits for an operator as above. The same holds for an earlier machine under `former_machine`, which counts and blocks the slot while Verda lists it. Stop the slot before the upgrade to avoid this. A journal with a machine that kept its disk is refused.

#### Alerts

The `alert` field of each burst slot in `/_arca/fabric/status` says why the slot is blocked. The journal records each new alert as `verda_alarm`, including a failed read of the instance list.

This example keeps the paid slot off until a request names `chat-large`. After 15 idle minutes it deletes the machine with its disk, so an idle slot costs nothing:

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
    "provider": "verda",
    "instanceId": "00000000-0000-4000-8000-000000000001",
    "endpoint": "https://burst.example.com",
    "model": "chat-large",
    "dphUsd": 1.5,
    "oauthCredentialsFile": "verda-client.json",
    "deployment": {
      "instanceType": "example-gpu-type",
      "locationCode": "example-location",
      "hostname": "burst",
      "spot": true,
      "image": "24.04.cuda12.9-v100.docker",
      "osVolume": {
        "name": "burst-os",
        "size": 100,
        "onSpotDiscontinue": "delete_permanently"
      },
      "startupScriptFile": "burst-startup.sh"
    }
  },
  "policy": {
    "dailyBudgetUsd": 6.0,
    "weeklyBudgetUsd": 20.0,
    "idleStopS": 900,
    "bootGraceS": 600
  }
}
```

### Watchdog

The gateway deletes its own machines. If its host dies, they keep running and billing. Run the watchdog on another host to delete them:

```sh
arca gpu-fabric watchdog-check --config watchdog.json
arca gpu-fabric watchdog --config watchdog.json --once
```

```json
{
  "fabricStatusUrl": "http://gateway.internal:8090/_arca/fabric/status",
  "statePath": "watchdog-state",
  "oauthCredentialsFile": "verda-client.json",
  "markerPrefix": "fabric-00000000-0000-4000-8000-000000000001-"
}
```

Each pass asks the gateway for its status and Verda for its machines. It then deletes a machine for one of three reasons:

| Reason | Condition |
| --- | --- |
| `fabric_silent` | the gateway has not answered for `fabricSilenceS` (default 900) |
| `max_age` | the machine is at least `maxAgeS` old (default 14400) |
| `duplicate` | a newer machine of the same slot is running |

The watchdog only touches a machine whose description is exactly `markerPrefix` and a generation number, as the gateway writes it. The prefix is `fabric-<instanceId>-`, with the full `instanceId` of the Verda slot. Run one watchdog for each Verda slot. It ignores every other machine and never deletes a volume by itself.

- `watchdog` runs a pass every `pollIntervalS` (default 60). With `--once`, it runs one pass and exits, for use in a timer. `watchdog-check` only validates the configuration.
- Each pass prints a JSON summary. `problems` lists what the pass could not do, and the next pass tries again. A `--once` run with problems exits with code 3.
- `statePath` keeps the time of the last answer between runs, in a file with mode `0600`. Give each watchdog its own. Time in which the watchdog did not run counts as silence, so run it at least once a minute. If the gateway never answered, the silence starts at the first pass.
- Every deletion is permanent and includes the OS volume of the machine, because a Verda slot never keeps a disk. `deletePermanently` accepts only `true`, the default.
- It trusts only a complete instance list with status 200, as the gateway does. After any other answer, or if a machine in the list has two values for its ID, description or status, the pass deletes nothing and reports a problem.
- `maxAgeS` counts from the creation time of a machine or from the first pass that listed it, whichever is earlier. `statePath` keeps that time for every live machine with the marker, up to 64, so the count goes on if Verda stops giving a creation time. A pass without a usable creation time reports a problem.
- `duplicate` keeps the newest machine, even if the gateway uses an older one.
- It cannot tell that a [create got no usable answer](#when-a-create-gets-no-usable-answer). The machine of such a create goes at `maxAgeS`, or when the gateway falls silent. The slot still waits for an operator.
- Set `maxAgeS` above the `leaseTtlS` of the slot. Otherwise the watchdog deletes machines that the gateway still uses.
- Credentials follow the rules for [burst providers](#burst-providers). `apiBase` is optional.

The gateway serves its status only on a loopback listener. Forward that single path to the watchdog over a private network. Do not forward the whole listener, because it also accepts slot registrations.

### Probes and soft sleep

Add `heartbeatUrl` to require a second successful liveness probe. Set `policy.dryRun` to record zombie detections while leaving the affected rental running. For vLLM soft sleep, set `sleepModeEnabled` and `devSleepUrl` on the burst slot and `policy.softSleepIdleS` below `idleStopS`. The dev endpoint requires a loopback, RFC 1918 or CGNAT IP literal. Soft sleep retains the compute reservation until the provider confirms the hard stop.
