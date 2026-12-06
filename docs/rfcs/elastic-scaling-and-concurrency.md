# Elastic Scaling, Live Resource Envelopes & Replica Concurrency Caps

**Status: Draft — proposed for review.** Current behavior is cited against Arca `dev` at `1dbe27fd`. Memory,
latency and actuation figures are design targets taken from the workload contract; each one is validated in the
implementation slice that introduces it.

This RFC is the `canonical_infra_rfc` named by the open workload contract
[`runtime/elastic-scaling-contract.json`](https://github.com/automagik-si/alexandria/blob/dev/runtime/elastic-scaling-contract.json)
in `automagik-si/alexandria`, `schema_version` `"1.1"`. Every threshold below is the contract's own value, written
with the contract's key name. Where the contract leaves a rule open, this RFC states the reading Arca takes and marks
it as such.

It defines how Arca keeps SSE gateways and GPU inference pools out of OOM saturation, and how it scales them
horizontally and vertically **inside a resource envelope the owner approved with a passkey**. An external
supervisor decides **when** to move. Arca's node kernel decides **whether** the move fits the envelope, performs it in
milliseconds to seconds, and **reverts its own last step** when the replica set degrades afterwards.

## 1. Scope, Principles & Non-Goals

### Principles

1. **Admission before scale-out.** A replica that accepts more streams than it can hold fails for everyone on it.
   Hard per-replica concurrency caps and a host-measured RSS / PSI admission guard refuse work **before** memory
   runs out. Scaling out adds capacity; it never stands in for admission control.
2. **Lean data plane before replicas.** Autoscaling multiplies whatever one replica costs. A data plane that spends
   `~128 MiB` per stream is fixed first (Phase 0); replicas then multiply a `~64 KiB`-per-stream data plane.
3. **The supervisor decides, the kernel actuates, the owner bounds.** The supervisor runs hysteresis, gear policy and
   victim selection. The Arca node kernel checks each step against the envelope, performs it, and watches it. The
   owner sets the envelope on a passkey card. No party holds another's power.
4. **Only host and router measurements move resources.** Allocation and billing never follow a number that tenant
   or workload code reports about itself.
5. **Warm caches are capital.** A GPU replica with a warm radix prefix cache serves most turns without prefill.
   Routing, scale-in and vertical moves are chosen to keep that cache, not only to minimize replica count.

### Non-goals

- **No Kubernetes, no etcd, no external consensus store.** Arca keeps its signed desired-state document and reads
  linked peers for status, as `arca.group` does today (§3).
- **No silent downgrade of passkey ownership.** An envelope never widens itself. Moves inside it need no card; every
  change to the envelope, to tenant caps or to single-writer stateful topology needs the owner's passkey and fails
  closed without one.
- **No GPU VRAM shrinking, and no balloon inflation, under an active KV or radix cache.** A GPU replica gets smaller
  only by being drained and removed.
- **No horizontal scaling of single-writer state.** A PostgreSQL primary or a workspace's data disk is scaled
  vertically (Phase 3) or made highly available as `docs/design/ha-active-active-fabric.md` describes. The card
  classifies every elastic group as `horizontal` or `verticalOnly` (§8.2), and a horizontal step on a
  `verticalOnly` group is refused.
- **No price lists and no billing in the kernel.** The supervisor computes prices. The owner approves per-replica
  hourly rates and per-node hourly ceilings on the card, and the kernel only multiplies those approved numbers by its
  own replica counts (§8.2).

## 2. Problem Statement: Memory & Energy Economics

### 2.1 SSE gateways: a starving event loop must not be multiplied

The contract records a measured incident: one Python uvicorn gateway worker spent about 130 MiB per concurrent SSE
stream and ran out of memory at 4 GiB under 25 streams. Its constants (`phases[0]`, `default_envelopes`) give:

| Quantity | Python fallback | Lean Rust data plane |
|---|---|---|
| Memory per open stream | `memory_per_stream_kib_python_fallback = 131072` KiB (128 MiB) | `memory_per_stream_kib_rust = 64` KiB |
| Stream cap | `python_worker_max_concurrent_streams = 8` per worker | `rust_worker_max_concurrent_streams = 256` per worker |
| Stream state at the cap | 8 × 128 MiB = **1 GiB** | 256 × 64 KiB = **16 MiB** |
| Default envelope | `llm_gateway_python_interim`: 2–6 replicas × 8192 MiB, 4 vCPU, 32 streams | `llm_gateway_rust_target`: 2–8 replicas × 1024 MiB, 2 vCPU, 256 streams |
| Streams at `max_replicas` | 6 × 32 = **192** | 8 × 256 = **2048** |
| Memory and vCPU at `max_replicas` | 48 GiB, 24 vCPU | 8 GiB, 16 vCPU |
| Envelope memory per admitted stream | 48 GiB ÷ 192 = **256 MiB** | 8 GiB ÷ 2048 = **4 MiB** |

Per stream the lean data plane holds about 2,000× less memory (128 MiB against 64 KiB). The contract's headline is
about 100× less RAM and energy **per replica**, a whole-replica figure that this RFC quotes and does not derive from
the per-stream constants. At the default envelopes the Rust target admits 10.7× the streams in one sixth of the
memory. The interim envelope's 32 streams per replica is consistent with four workers at the 8-stream worker cap, one
per vCPU.

Why naive autoscaling makes this worse:

- **CPU-utilization scaling misses the failure.** An SSE worker holding streams mostly waits on upstream tokens: CPU
  stays low while resident memory climbs. A CPU-utilization rule does not fire until the kernel's OOM killer does.
- **OOM cascades.** The killed replica's clients reconnect to the survivors, which pushes them past the same edge.
  Each restart repeats it, and every new replica pays the same per-stream cost.
- **Scale-out subsidizes the bloat.** Six Python replicas reserve 48 GiB for 192 streams. That memory, and the
  energy to keep it resident, buys nothing a lean data plane needs.

The fix comes in phase order: replace the data plane (Phase 0), refuse beyond a hard cap and above the host-measured
RSS / PSI watermark (Phase 1), and only then scale out on router-measured pressure (Phase 2).

### 2.2 GPU inference pools: the warm cache is the capacity

A GPU engine with a radix-tree prefix cache serves a returning session's turn from KV pages it already holds. The
contract's mission cites warm prefix caches near 99.4% hit ratio. That changes what scaling must protect:

- **CPU utilization says nothing.** GPU inference is bound by KV-cache memory and time to first token
  (`paid_p95_ttft_ms`), not by host CPU.
- **Remapping destroys capacity.** With modulo routing, growing `N → N+1` replicas remaps about `N/(N+1)` of sessions.
  Each remapped session re-prefills on a cold replica, time to first token rises everywhere, and a naive autoscaler
  reads that latency as demand and scales out again. Consistent hashing on a tenant-scoped HMAC moves only
  about `1/(N+1)` of **new cold turns** (§7.3.4).
- **Scale-in must be slow and selective.** Removing a replica throws its cache away. The asymmetric hysteresis
  (`gpu_radix_idle_soak_s = 1500`, against `stateless_idle_soak_s = 300`) and cache-aware, cost-first victim selection
  (§7.3.3) remove the replica whose loss costs least.
- **Vertical shrink is an eviction cliff.** Taking VRAM or guest memory from an engine with live KV pages forces
  eviction or OOM mid-generation. The contract forbids it (`never_shrink_gpu_vram_under_active_kv = true`).

## 3. What Stands Today in Arca

- **Tenant caps.** A tenant's caps are its Incus project's `limits.instances`, `limits.containers`,
  `limits.virtual-machines`, `limits.cpu`, `limits.memory` and `limits.disk`
  (`crates/arca-netproject/src/tenant.rs:29-53`). `tenant_caps_set` runs only with a one-shot grant from an approved
  proposal (`crates/arca/src/tenants.rs:1464-1521`). The proposal binds the tenant record's digest as `previous` and
  the exact before and after values as `changes` (`crates/arca/src/tenants.rs:1253-1273`). The approved call derives
  both again and refuses on any drift. It also refuses caps below held usage, beyond the node's tenant capacity or
  beyond the tenant's address block (`crates/arca/src/tenants.rs:1138-1234`). A failed apply attempts to restore the
  previous caps and has an explicit branch for a restoration that itself fails, which it reports
  (`crates/arca/src/tenants.rs:1618-1664`, `crates/arca/src/tenants.rs:1649-1661`, `docs/OWNERSHIP.md:1289-1309`).
  Usage is the sum of the tenant's **service records** in its project (`crates/arca/src/tenants.rs:566-583`):
  nothing else a tenant runs enters it today.
- **Service limits.** `service_reconfigure` renders a container's CPU and memory limits from its CURRENT template
  and puts the difference on the owner's card (`crates/arca/src/service_reconfigure.rs:1-18`,
  `crates/arca/src/service_reconfigure.rs:390-420`). An increase is checked against the tenant's caps with the other
  services' usage (`crates/arca/src/tenants.rs:707-737`). The approved call holds the write gate for the whole change
  and restarts a running service once. If the restart fails it attempts to put the old record back and reports
  separately when that restoration fails (`crates/arca/src/service_reconfigure.rs:911-940`). It then reads
  `limits.cpu` and `limits.memory` back from Incus (`crates/arca/src/service_reconfigure.rs:772-778`,
  `crates/arca/src/service_reconfigure.rs:911-941`, `crates/arca/src/service_reconfigure.rs:600-646`). A service's
  `Limits` also carries disk and network I/O limits and a VM-only `memoryHotplug` flag
  (`crates/arca/src/service.rs:66-87`).
- **Redundancy groups.** `arca.group` is a desired-state plugin whose `apply` does nothing: "Linked kernels supply
  observations only" (`crates/arca/src/group/mod.rs:1`, `crates/arca/src/group/mod.rs:33-53`). Its record holds
  `id`, `name`, `mode` (only `active`), `members` (node, service, optional tenant), `coordinator`, `rollout`
  (`order`, `settleSeconds`, default 30) and `generation` (`crates/arca/src/group/mod.rs:55-97`,
  `crates/arca/src/group/mod.rs:121-134`). `generation` is local: each node raises its own when a card changes its
  record's shared fields (`crates/arca/src/group/mod.rs:456-464`). Each node's passkey card writes only that node's
  entry (Rule 83, `docs/OWNERSHIP.md:1823-1829`), so while a change is being rolled out, different nodes can hold
  different records. It names 2 to `GROUP_MAX_MEMBERS` (16) distinct nodes, one service per
  node (`crates/arca/src/group/mod.rs:100-113`, `crates/arca-api/src/verbs.rs:6644`). Its digest covers `id`, `mode`,
  `members` and `coordinator` (`crates/arca/src/group/mod.rs:154-163`). The local member must declare a health check,
  be the instance Arca recorded and hold no instance snapshot (`crates/arca/src/group/mod.rs:235-279`).
  `group_create` and `group_remove` spend an approved grant (`crates/arca/src/group/mod.rs:386-402`). They are the
  only passkey-only actions: the verifier requires a passkey proof for them, and the kernel refuses to approve them
  in a terminal (`crates/arca-approval/src/statement.rs:167-170`, `crates/arca-approval/src/verifier.rs:177-181`,
  `crates/arca/src/kernel.rs:664-666`). `group_status` reads each peer over `approval.linkedHosts` and probes the
  local member's declared health with a 2 s timeout. It reports `formed` when every member is reachable with the same
  digest (`crates/arca/src/group/mod.rs:506-595`, `docs/OWNERSHIP.md:1821-1829`).
- **Firecracker snapshot restore.** The runner launcher boots each class once, pauses it and writes a `Full`
  snapshot through `/snapshot/create` (`crates/arca-runners/src/firecracker/mod.rs:679-720`). Each job restores it
  through `/snapshot/load` with a tap override, `clock_realtime` and `resume_vm`
  (`crates/arca-runners/src/firecracker/mod.rs:778-810`). The root helper's `JailRestore` gives each job a
  copy-on-write copy of the class's frozen root file through `FICLONE`, a reflink on XFS or btrfs and a full copy
  elsewhere. It hard-links the snapshot files, and falls back to a reflink or a full copy when a hard link fails
  (`crates/arca-fc-helper/src/lib.rs:303-311`, `crates/arca-fc-helper/src/lib.rs:854-882`,
  `crates/arca-fc-helper/src/lib.rs:884-889`, `crates/arca-fc-helper/src/lib.rs:1783-1816`,
  `docs/RUNNERS.md:390-395`). The class key describes the software and hardware a snapshot is compatible with: the
  Firecracker binary, the kernel and root files (each by path, size and modification time, not by content), the class
  size, the host kernel, the host CPU and the launcher's boot settings (`docs/RUNNERS.md:370-376`,
  `crates/arca-runners/src/firecracker/mod.rs:77-93`). The snapshot files live on the host's local storage and are
  never sent anywhere; that, not the key, is what keeps a restore on the host that made it. After a restore the guest
  is reseeded and given its own identity before anything runs (`docs/RUNNERS.md:396-400`).
- **Jailer and cgroup v2.** Every jail runs under the jailer with `--cgroup-version 2`, a parent cgroup of its own
  (`arca-fc/<name>`) and a new PID namespace (`crates/arca-fc-helper/src/lib.rs:33`,
  `crates/arca-fc-helper/src/lib.rs:39`, `crates/arca-fc-helper/src/lib.rs:896-898`,
  `crates/arca-fc-helper/src/lib.rs:955-964`). A workspace jail gets the memory controller and a fixed `memory.max`
  of 5 GiB (`crates/arca-fc-helper/src/lib.rs:997-1006`, `crates/arca-fc-helper/src/workspace.rs:335-341`). A
  workspace cold-boots at 2 vCPUs and 4096 MiB (`crates/arca-microvm/src/boot.rs:9-21`). No code on `dev` writes
  `cpu.max` or `memory.high`, and no microVM has a balloon device. `cold_boot` configures the machine, boot source,
  drives, NIC, vsock and entropy device only (`crates/arca-runners/src/firecracker/mod.rs:606-644`).
- **Host pressure and GPU attribution.** The metrics sampler reads host-wide `/proc/pressure/memory` and
  `/proc/pressure/cpu` `avg10` values (`crates/arca-metrics/src/procfs.rs:134-141`,
  `crates/arca-metrics/src/procfs.rs:252-260`). The `mem-psi-high` alert fires at a memory `some` avg10 of 25 held
  for 60 s (`crates/arca-alerts/src/eval.rs:127-137`, `crates/arca-alerts/src/eval.rs:152`). A remote metrics source
  never supplies its own PSI; the evaluator marks that rule unavailable instead
  (`crates/arca-alerts/src/inputs.rs:17-22`). GPU telemetry attributes each compute process's VRAM to its Incus
  instance from the host (`crates/arca-metrics/src/gpu.rs:1-6`, `crates/arca-metrics/src/gpu.rs:201-211`). The
  record carries the card, the PID, the bytes of VRAM the process holds and its owner: nothing about what the engine
  keeps inside that memory.
- **Health and rollback.** A template declares `health` as a port and an optional HTTP path
  (`crates/arca/src/service.rs:1901-1909`). **Without a path the probe checks only the TCP connection**, and for a
  forwarded port that the proxy keeps it open (`crates/arca/src/service_update.rs:80-116`): such a check stays healthy
  while the service answers HTTP 503. With a path the probe sends `GET <path>`, the template's own path and not
  necessarily `/healthz`, and counts only a 2xx status as healthy, never following a redirect
  (`crates/arca/src/service_update.rs:119-174`). `service_update` waits up to
  `timeoutSeconds` (default 120, at most 900) for health and rolls back to the old image on failure, answering
  `rolled_back` or `rollback_failed` (`crates/arca/src/service_update.rs:1-30`,
  `crates/arca/src/service_update.rs:47-57`, `crates/arca/src/service_update.rs:1637-1699`). Tenant deploys already
  have a journaled provisional window that a caller confirms or rolls back (`crates/arca/src/tenants.rs:216-238`).
- **Approval boundary.** Arca is its own WebAuthn verifier (ES256 and RS256). It requires user presence and user
  verification, and it spends each nonce durably before the action runs (`crates/arca-approval/src/lib.rs:14-18`,
  `docs/OPERATING.md:43-45`). A sign count above 0 must exceed the one kept for that passkey. A synced passkey may
  report 0 on every use, which is accepted while no positive count has been kept, so for such a passkey replay
  protection rests on the durable single-use nonce (`crates/arca-approval/src/passkey.rs:877-919`). An approved
  proposal arms one grant bound
  to the action and its argument digest, spent on first use (`crates/arca/src/kernel.rs:585-594`,
  `crates/arca/src/kernel.rs:712-727`). A proposal lapses after `PLAN_TTL_MS` (15 min), and at most `MAX_WAITING`
  (8) wait at once (`crates/arca-reconcile/src/lib.rs:39`, `crates/arca/src/action_proposal.rs:38`,
  `crates/arca/src/action_proposal.rs:2523`). A grant may also be armed in an admin token's terminal or in the
  owner's signed-in session (`crates/arca/src/kernel.rs:596-612`), except for passkey-only actions and actions that
  delete or erase, which keep the passkey card (`crates/arca/src/action_proposal.rs:315-330`,
  `crates/arca/src/action_proposal.rs:2125-2130`, `crates/arca/src/handlers.rs:2960-2973`). `tenant_caps_set` and
  `service_reconfigure` are neither, so either route can approve them today. A token may run a few actions inside a
  standing policy with no card when its tool allowlist names the verb, as `tenant_create` does within the node's
  default caps (`crates/arca/src/tenants.rs:1489-1520`).
- **Edge.** Arca's edge writes one `reverse_proxy` upstream per route with `flush_interval -1`, so SSE is streamed
  without buffering (`crates/arca/src/route.rs:555-561`). It has no replica pool, weight or drain state. Per-replica
  routing belongs to the workload's own L7 router (§4).
- **Witness and single-writer fencing.** `crates/arca-witness` issues signed, persistent epoch leases for failover
  between paired nodes (`crates/arca-witness/src/lib.rs:1`). A `SignedLease` names the cluster, resource, epoch,
  holder, optional fence target and TTL, signed with the witness's Ed25519 key
  (`crates/arca-witness/src/lease.rs:8-21`). A claim is a compare-and-swap on `expectedEpoch`, the witness itself can
  never hold a lease, and TTLs run from 1 s to 300 s with a 10 s default (`crates/arca-witness/src/store.rs:241-267`,
  `crates/arca-witness/src/store.rs:203-206`, `crates/arca-witness/src/lib.rs:15-20`). The new state is written,
  synced and renamed into place, with the directory synced, before a lease is granted
  (`crates/arca-witness/src/store.rs:360-380`). `arca witness` offers `serve`, `pair`, `status` and `verify`
  (`crates/arca/src/cmd_witness.rs:13-14`). No promotion path consumes a lease yet: fence-first promotion remains
  planned in `docs/design/ha-active-active-fabric.md` (Plane 0, Plane 2). This RFC needs a lease only for
  single-writer topology changes, which need the owner's passkey either way.

## 4. Architecture: Control-Plane Separation

```mermaid
flowchart LR
    OWN["Owner passkey card<br/>WebAuthn, fail closed"]

    subgraph CP["External telemetry and capacity supervisor"]
      SUP["Hysteresis, gear policy,<br/>cost-first victim selection"]
      TR["Audit traces<br/>16 KiB at most, zero inference bytes"]
      SUP --> TR
    end

    subgraph WC["Open workload contract: automagik-si/alexandria v1.1"]
      SCH["Signal schema and thresholds"]
      AIMD["Best-effort AIMD shock absorber"]
      AFF["Tenant-scoped HMAC affinity"]
    end

    RT["Lean Rust L7 router<br/>stream caps, admission, drain weight"]

    subgraph NODE["Arca node kernel: fast local actuator"]
      ENV["Envelope: arca.group + tenant caps + limits"]
      ACT["Actuator: Firecracker snapshot load + reflink clone,<br/>or Incus replica"]
      CG["Host cgroup v2: cpu.max, memory.high, memory.max,<br/>PSI and working-set reader"]
      RB["T+60s watch and automatic rollback"]
      ENV --> ACT
      ACT --> RB
    end

    R1["Replica 1: protected anchor"]
    R2["Replica 2"]
    RN["Replica N"]
    SELF["Guest and engine self-reports"]
    DROP["Dropped: never a trigger"]

    OWN -->|"approves envelope"| ENV
    RT -->|"router signals"| SUP
    CG -->|"node_cross_checked signals"| SUP
    CG -->|"admission watermarks"| RT
    SUP -->|"group_scale inside envelope"| ACT
    ACT --> R2
    ACT --> RN
    RT --> R1
    RT --> R2
    RT --> RN
    WC -.-> RT
    WC -.-> SUP
    SELF -.->|"forbidden source"| DROP
```

**Arca node kernel: the fast local actuator.** It holds the owner-approved envelope (tenant caps from
`tenant_caps_set`, per-service `limits` from `service_reconfigure`, and the proposed `envelope` on `arca.group`).
It refuses any step outside it. It makes replicas by Firecracker `/snapshot/load` over an XFS reflink clone, or by an
Incus replica for container services. It writes host cgroup v2 limits (`cpu.max`, `memory.high`, `memory.max`) and
reads each replica's PSI and working set. It keeps each replica's **lifecycle record** (admitting, draining, drained)
and lists the replicas the router may use. The router reads that list, so a drain reaches the router as an explicit
signal and is never inferred from a health probe. A workload that implements the contract's drain endpoint also
answers `HTTP 503` on its declared HTTP health path once told to drain. A TCP-only health check cannot show that, so
it is corroboration, not the signal. Every step is journaled before its first effect (§7.3.5). For 60 s after each
step the kernel watches the replica set and reverts the step on degradation. The kernel **never starts** a scale step
of its own. It only reverts its own last step, and it ends drains that pass their timeout.

**External telemetry and capacity supervisor: the control plane.** It consumes `router` and `node_cross_checked`
signals, applies hysteresis, gear policy and cost-first victim selection, and calls the kernel. It keeps a compact
audit trace per decision: at most 16 KiB, with zero bytes of inference payload. It also owns the contract's event
stream: it publishes Tier 0 proposals with `Nats-Msg-Id` deduplication, and it turns the kernel's journaled revert
into the contract's rollback event on that stream. The kernel publishes nothing to the stream. It journals each step
and reports the step's outcome when the supervisor reads it back by `opId` (§8.2). The supervisor enforces the
group's fleet-wide hourly budget across nodes, while each kernel enforces its own node's approved share (§8.2). It
holds no grant and cannot change an envelope. With no supervisor, the replica count stays where it is (§9).

**Open workload contract (`automagik-si/alexandria` v1.1).** It defines the signal schema and thresholds, the
best-effort tier's AIMD shock absorber, and tenant-scoped HMAC session affinity. The router and the supervisor
implement it. Arca supplies the host-measured half of its signals and enforces its envelope.

**The router.** It is the contract's `lean_rust_l7_ingress` enforcement layer: an operator-run service in front of
the replicas and outside every replica guest. It counts the streams it proxies, applies the per-replica caps and the
admission guard, routes by affinity and gives a draining replica weight 0. Arca's edge proxies to the router as to any
service.

## 5. Telemetry Trust Boundary

`telemetry_trust_boundary.allowed_sources` is `["router", "node_cross_checked"]`. A `router` signal is measured by
the router on traffic it proxies. A `node_cross_checked` signal is measured by the Arca kernel on the host, or is an
engine figure the kernel accepts only after checking it against a host measurement. A figure that fails its check is
dropped, and the signal counts as missing.

| Signal | Source | How it is measured | What it may drive |
|---|---|---|---|
| `paid_inflight_streams` | `router` | Open paid SSE streams per replica | Scale-out and scale-in ratios; victim order |
| `free_inflight_streams` | `router` | Open best-effort streams per replica | AIMD only; **never** scale-out |
| `paid_queue_wait_ms` | `router` | Time from accept to dispatch to a replica | AIMD decrease; scale-out pressure |
| `paid_p95_ttft_ms` | `router` | p95 time to first token, at the router | Scale-out above `1500` ms |
| `replica_rss_watermark_ratio` | `node_cross_checked` | Replica cgroup working set (`memory.current` less `memory.stat` `inactive_file`) over its `memory.max` | Admission guard at `0.75`; AIMD |
| `cgroup_memory_psi_some_avg10` | `node_cross_checked` | Replica cgroup `memory.pressure`, `some` line, `avg10` | Admission guard at `5.0`; AIMD |
| `kv_cache_usage_pct` | `node_cross_checked` | **Missing today** (see below). Never derived from VRAM bytes | AIMD at `70` / `78` when present |
| `prefix_cache_hit_ratio` | `router` | **Missing today** (see below). Never derived from routing or TTFT | Victim order (`prefix_cache_hit_ratio_asc`) when present |
| `replica_drain_state` | `node_cross_checked` | The kernel's own lifecycle record, which the router reads; a `503` on the replica's HTTP health path corroborates it where the template declares one | Routing weight; victim exclusion |

**What the host cannot measure.** Two of the nine signals have no trusted source yet, and Arca reports them as
**missing** (`null` with a reason) instead of filling them in:

- **KV occupancy.** The host's GPU record holds a process's VRAM bytes and its owner
  (`crates/arca-metrics/src/gpu.rs:201-211`). An engine that reserves a fixed-size KV arena at start holds the same
  VRAM whether its cache is 5% or 95% full, so the host can confirm that the arena exists and belongs to the replica,
  but cannot check an occupancy figure. An engine's own figure is `engine_self_reported` and is dropped.
- **Prefix-cache hits.** A sticky route can deliver a turn to the replica that held the session's prefix after that
  replica evicted it, and TTFT mixes queueing, prefill and decode time. Neither proves a hit. The router may publish
  `affinity_route_ratio`, the share of warm turns it delivered to the replica that last served the session, under that
  name. It is never reported as `prefix_cache_hit_ratio`.

**Missing inputs fail safe.** A missing or stale signal never causes a scale step. For AIMD, a missing
`kv_cache_usage_pct` makes the additive-increase condition unprovable, so the free allowance on that replica only holds
or halves. A missing paid-tier or host signal (`paid_queue_wait_ms`, `paid_p95_ttft_ms`, RSS or PSI) counts as
pressure and halves it: AIMD only ever takes capacity from the free tier. For victim selection, a replica whose
`prefix_cache_hit_ratio` is missing ranks as if its cache were the warmest, so a replica with an unknown cache is never
chosen over one known to be cold. When the key is missing for every candidate it ties them all, and the order falls
through to `paid_inflight_asc`, then to `affinity_route_ratio` ascending, then to the replica id, so the choice is
deterministic.

`forbidden_sources` is `["guest_self_reported", "engine_self_reported"]`. Tenant and workload code is untrusted:
inflated figures would buy paid scale-out at other tenants' expense, and deflated figures would dodge shedding.
Arca already treats outside text in a verb's result as untrusted (`crates/arca-api/src/verbs.rs:68-69`).
Firecracker's balloon documentation states that the host cannot verify the guest's balloon driver, so balloon
statistics are guest-reported and are never a trigger. Each signal carries its source, replica and measurement time.
A signal older than the supervisor's staleness bound counts as missing, and a missing signal never causes a step.

**What cgroup memory PSI does and does not tell.** A cgroup's `memory.pressure` `some avg10` is a running average of
the share of time in which at least one of its tasks was stalled on memory: direct reclaim, refaulting evicted pages,
swap-in, or throttling above `memory.high` ([Linux PSI](https://docs.kernel.org/accounting/psi.html)). The kernel
updates it periodically (every 2 s) as a decaying average of stalls that **have already happened**. It shows reclaim
pressure before the event loop's heartbeats and streams time out, which is what the contract's measured recovery found
(`why_psi`), so `memory_psi_trigger_some_avg10 = 5.0` gates admission: 5% of wall time stalled. It is **not** an
advance warning of every OOM:

- A fast allocation can reach `memory.max` before the average climbs to `5.0`.
- A sample can be stale; a stale reading counts as missing, and the admission guard treats a missing watermark
  reading as at the watermark, so new streams are refused while open ones continue.
- A microVM's host cgroup holds the VMM, not the guest's tasks. Reclaim inside the guest is guest CPU time, not a host
  memory stall, so per-replica PSI for a Firecracker replica shows only host-side pressure on the VMM.

So `5.0` is one admission threshold among four layers: the hard per-replica stream cap, the RSS watermark at `0.75`
(the level signal that catches abrupt growth), `memory.high` below the hard limit (reclaim the host can see) and a
hard `memory.max` that confines an overrun to the one replica. For a microVM replica the stream cap is the primary
guard against guest-internal exhaustion. Arca's host-wide alert at 25 (§3) is a node alarm, not an admission signal.
Per-replica PSI reads the cgroup's `memory.pressure`, which has the same line format as `/proc/pressure/memory`, so
the existing `avg10` parser is reused ([cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)).

## 6. Best-Effort Tier Isolation: the AIMD Shock Absorber

The best-effort (free) tier borrows only capacity the paid tier is not using. Its rules come from
`alex_free_isolation_rule`:

- `never_triggers_paid_scale_out = true`: scale-out ratios count `paid_inflight_streams` only, and
  `shed_alex_free_via_aimd_before_scale_out = true` sheds the free tier before any scale-out is considered.
- **Additive increase** of the free allowance only when paid slack exists **and** `kv_cache_usage_pct < 70` **and**
  `rss_ratio < 0.75` **and** `memory_psi_some_avg10 == 0`.
- **Multiplicative decrease** (×0.5, down to 0) at the first sign of `paid_queue_wait_ms > 0`, a rising
  `paid_p95_ttft_ms`, `kv_cache_usage_pct > 78`, or host RSS / PSI pressure.

```text
every control interval, per replica:
  if any of paid_queue_wait_ms, paid_p95_ttft_ms, rss_ratio, memory_psi_some_avg10 is missing
     or paid_queue_wait_ms > 0 or paid_p95_ttft_ms rose or kv_cache_usage_pct > 78
     or rss_ratio >= 0.75 or memory_psi_some_avg10 >= 5.0:
       free_allowance = floor(free_allowance * 0.5)          # reaches 0
  else if paid_slack > 0 and kv_cache_usage_pct is present and kv_cache_usage_pct < 70
     and rss_ratio < 0.75 and memory_psi_some_avg10 == 0:
       free_allowance = free_allowance + step                # additive
  else:
       hold                                                  # includes kv_cache_usage_pct missing
```

The contract leaves three points open, and this RFC reads them as follows. "Host RSS / PSI pressure" means the
Phase 1 admission watermarks (`0.75`, `5.0`). Between `0` and `5.0` PSI, and between `70` and `78` KV usage, the
allowance **holds**. The router owns the additive `step` size. AIMD runs in the router; Arca's part is the
host-measured RSS and PSI it reads from each replica's cgroup.

## 7. Phased Architecture

### 7.1 Phase 0 — Lean Rust SSE Data Plane

The gateway's streaming path moves to an async Rust SSE proxy at `memory_per_stream_kib_rust = 64`. The Python path
remains only as a fallback at `memory_per_stream_kib_python_fallback = 131072`, and `alert_on_python_fallback = true`
raises an alert whenever a stream takes it. Arca's part is to stream without buffering, which its edge already does
(`flush_interval -1`, §3), and to size replicas from the contract's `default_envelopes`.

### 7.2 Phase 1 — Hard Per-Replica Caps, RSS / PSI Admission Guard & Graceful Drain

The router enforces `phases[1].invariants` at the replica boundary:

| Invariant | Value | Effect |
|---|---|---|
| `python_worker_max_concurrent_streams` | `8` | Hard cap per Python worker |
| `rust_worker_max_concurrent_streams` | `256` | Hard cap per Rust worker |
| `rss_admission_watermark_ratio` | `0.75` | At or above it, the replica admits no new stream |
| `memory_psi_admission_watermark_some_avg10` | `5.0` | At or above it, the replica admits no new stream |
| `health_endpoint_during_drain` | `HTTP 503` | Weight 0 for new streams while open streams finish |
| `never_kill_active_sse_before_drain_timeout_s` | `120` | No open stream is cut before 120 s of drain |

A refused stream is refused **before** it is accepted, with a retryable status. It is never accepted and then
starved. Arca supplies the two watermark signals from the host. It sets the replica's lifecycle record to draining,
the router reads it and gives the replica weight 0, and a workload that implements the drain endpoint answers
`HTTP 503` on its HTTP health path. Arca stops the replica only when its open streams reach zero or
`drain_timeout_s = 120` has passed.

Today a draining member reads `healthy: false` in `group_status` when its template declares an HTTP path, and still
reads healthy when the check is TCP-only (§3). Neither expresses a drain, so Phase 1 adds the explicit lifecycle
record (§8), and a drain is never mistaken for an outage or hidden behind an open port.

The diagram below is the replica lifecycle; the step protocol around it is in §7.3.5. A clone's capacity is reserved
and its operation journaled **before** it is launched, it is published to the router only once ready, and its
operation stays open until the clone is gone or confirmed.

```mermaid
stateDiagram-v2
    [*] --> Reserved: step +1 accepted, opId, reservation and deadline journaled
    Reserved --> Restoring: clone launched
    Reserved --> Released: launch refused
    Restoring --> Warming: snapshot loaded, identity then settings and secrets sent
    Restoring --> Removed: restore fails
    Warming --> Removed: not ready by the startup deadline
    Warming --> Admitting: ready and guard clear, published, 60 s watch opened
    Admitting --> Saturated: at stream cap or RSS 0.75 or PSI 5.0
    Saturated --> Admitting: below cap and guard clear
    Admitting --> Draining: chosen as victim, or watch reverts the scale-out
    Saturated --> Draining: chosen as victim, or watch reverts the scale-out
    Draining --> Admitting: watch reverts the scale-in, undrained
    Draining --> Drained: open streams reach zero
    Draining --> Drained: drain_timeout_s 120 passes
    Drained --> Removed: instance stopped and removed
    Removed --> Released: reservation released, op closed and journaled
    Released --> [*]
```

### 7.3 Phase 2 — Horizontal Snapshot-Backed Replica Auto-Scale / Descale

#### 7.3.1 Replica sources

- **Firecracker services.** Each replica class keeps one `Full` snapshot, taken after the workload is up and
  **before** any tenant secret reaches the guest. This is the runner path of §3 applied to services: boot once,
  pause, `/snapshot/create`, then per replica a `JailRestore`-style jail with an XFS `reflink=1` copy of the frozen
  root and `/snapshot/load` with `resume_vm`. Identity, settings and secrets are sent over vsock after the restore,
  in the order a workspace start uses today: a preceding `Identity` request installs the identity, then
  `WorkspaceStart` carries the settings and secrets (`crates/arca-microvm/src/start.rs:85-90`,
  `crates/arca-fc-agent/src/lib.rs:90-95`). Each replica jail gets its own cgroup v2 limits (Phase 3). A snapshot
  whose key no longer matches the host is remade in the background. Until then a scale-out cold-boots, and the
  journal says so.
- **Container services.** A replica is an Incus instance made from the member service's pinned image and recorded
  template. On a copy-on-write storage pool it may instead be an Incus copy of a stopped seed's snapshot, the form
  runner machines already use (`crates/arca-incus/src/runner_vm.rs:161-165`). The seed is never the member itself,
  because a group member may hold no instance snapshot (§3).
- **Integration with `arca.group`.** The record's declared members are the replica set's floor. Replicas that
  `group_scale` adds are clones recorded under the group entry. `group_scale` never removes a declared member; that
  is a group change behind a passkey card.
- **Eligibility.** Only a group the card classifies `elasticMode: "horizontal"` is cloned. `group_create` refuses
  `horizontal` when a member's record declares a `data` volume (`crates/arca/src/service.rs:124-132`) or its template
  is a single-writer kind (a database primary, a workspace). Every other group is the owner's declaration on the card.
  A `verticalOnly` group accepts only `resize` (§8.2), and `group_scale` refuses a `step` on it.

#### 7.3.2 Triggers & asymmetric hysteresis

| Constant | Value | Rule |
|---|---|---|
| `scale_out_concurrency_ratio` | `0.70` | Scale out when paid in-flight ÷ admitted capacity reaches 0.70 |
| `scale_out_p95_ttft_ms_threshold` | `1500` | …or when `paid_p95_ttft_ms` exceeds 1500 ms |
| `scale_up_cushion_min_slots` | `16` | …or when free paid slots fall below the cushion: max(16, 10% of capacity) |
| `scale_up_cushion_cap_ratio` | `0.10` | The 10% in that cushion |
| `scale_in_concurrency_ratio` | `0.25` | Scale in only when paid in-flight ÷ capacity is at most 0.25… |
| `stateless_idle_soak_s` | `300` | …held for 300 s on a stateless pool… |
| `gpu_radix_idle_soak_s` | `1500` | …or for 1500 s on a GPU pool with a radix cache… |
| `scale_down_safe_headroom_min_slots` | `16` | …and only if, after removal, free slots are at least max(16, 15% of the remaining capacity) |
| `scale_down_safe_headroom_remaining_ratio` | `0.15` | The 15% in that headroom |
| `min_replica_uptime_s` | `900` | A replica younger than 900 s is never a victim |
| `scale_in_cooldown_s` | `180` | No scale-in within 180 s of the group's last step |
| `protected_anchor_replicas` | `1` | The anchor is never a victim; the pool never reaches 0 |

The cushion and headroom formulas are this RFC's reading of the four cushion constants.

**What the band proves, and what it does not.** For a **`±1` step of equal-capacity replicas fired by the
concurrency trigger alone**, the band between `0.70` and `0.25` cannot reverse itself. After a scale-out from `N` at
`0.70`, utilization is `0.70·N/(N+1) ≥ 0.35 > 0.25`. After a scale-in from `N+1` at `0.25`, it is
`0.25·(N+1)/N ≤ 0.50 < 0.70`. Both hold for every `N ≥ 1`. The inequality does not cover a surge step (`+2` from
`N = 1` leaves `0.70/3 ≈ 0.23`), a vertical resize, which changes capacity rather than replica count, or a scale-out
fired by TTFT or the cushion at low concurrency. For those, the soaks, the minimum uptime, the cooldown and the
precedence rule below stop the reversal.

**Precedence.** Scale-out wins. Scale-in is considered only when no scale-out trigger (concurrency at `0.70`,
`paid_p95_ttft_ms` above `1500`, or a cushion breach) has fired during the whole soak window. A persistent TTFT above
`1500` ms at low concurrency therefore blocks scale-in, and each further TTFT-driven scale-out is bounded by the
envelope, the budget and the revert backoff of §7.3.5.

**Where the cooldown and the freeze are enforced.** The supervisor applies `scale_in_cooldown_s` from the group's last
step, which it sees on every node. Each kernel enforces it in two ways: from its own last step, which its journal
records, and from every member's last step as its peer view reports it. A peer view is the `group_status` read of every member, refreshed
in the background and used only while younger than `peerViewMaxAgeSeconds` (proposed 10 s), so no step waits on a
peer. A member's `GroupFrozen` state is in the same view, and any kernel that sees it refuses steps for the group.
**When the view is stale or any member is unreadable, the group is degraded, and the kernel refuses every autonomous
step, scale-out and scale-in alike.** It keeps running admission, open drains, open watches and the revert of its own
last step, all of which are local. The kernel enforces the minimum uptime, the cooldown and the step bound itself, as a
second line behind the supervisor (§8).

#### 7.3.3 Victim selection

`victim_selection_order` is `["cost_usd_per_hr_desc", "prefix_cache_hit_ratio_asc", "paid_inflight_asc"]`, and
these three keys, in this order, are the only contract keys victim selection uses anywhere in this RFC. Among
replicas that are past `min_replica_uptime_s`, not the protected anchor, not a declared member and not already
draining, remove first the most expensive per hour, by the approved rate on the card (§8.2). Among equals, remove the
one whose cache serves the fewest hits. Then remove the one with the fewest paid streams to drain. While
`prefix_cache_hit_ratio` is missing (§5), a missing value ranks as the warmest and the tie-break continues as §5
states. KV occupancy is not a victim key. A victim is drained (Phase 1), never killed.

#### 7.3.4 Cache-preserving affinity

The router keys each session by `HMAC(tenant_secret, tenant_id ‖ session_id)` and places it on a consistent-hash ring
of the admitting replicas. The HMAC keeps tenant ids off the ring and stops a client from choosing a key that lands on
a chosen replica. Adding a replica takes about `1/(N+1)` of the keyspace, and only **new cold turns** follow it; warm
sessions stay where their prefix is cached. A draining replica leaves the ring for new turns only.

#### 7.3.5 Autonomy tiers & the passkey boundary

| Action | Tier 0: observe only | Tier 1: autonomous inside the envelope | Approval |
|---|---|---|---|
| Read signals, propose a change | Yes | Yes | None (viewer) |
| Scale by ±1 within the node's spendable allowance, budget share, cooldown | No: records a proposal | Yes, once slice E9 enables writes, from a token whose tool allowlist names `group_scale` | The standing envelope |
| Step above 1 in the supervisor's surge gear, still inside the node's allowance | No | Yes (from E9), up to the envelope's `surgeMaxStep` | The standing envelope |
| Change `min`, `max`, per-node allowances, `maxStep`, budget, rates, `elasticMode` or replica size | No | No | Passkey card (`group_create` with `previous`) |
| Change tenant caps | No | No | Passkey card (`tenant_caps_set`, proposed passkey-only) |
| Change single-writer stateful topology | No | No | Passkey card, plus a witness lease once promotion paths consume one |
| Remove the anchor, or scale to 0 | Never | Never | Not offered |

Tier 0 records proposals in the supervisor's trace store and changes nothing; the supervisor publishes them with
`Nats-Msg-Id` deduplication. Tier 1 acts only inside the pre-approved envelope, under its per-hour budget ceiling and
with the protected anchor untouched. Outside the surge gear it moves at most one replica per step. If the replica set
degrades within `rollbackWatchSeconds = 60` (the contract's `T+60s`), the kernel reverts the step and journals the
revert. The supervisor reads that outcome by `opId`, publishes the contract's rollback event and records a negative
outcome. Every change to the envelope's bounds goes through a passkey card that fails closed
(`changing_envelope_caps_or_stateful_single_writer = "passkey_webauthn_required_fail_closed"`).

**The step protocol.** Each step is one **operation** named by the supervisor's `opId` and kept in the node's local
journal, which is written and synced before the kernel acts on it.

1. **Admit and reserve.** Holding the write gate, the kernel runs every check of §8.2, then journals the `opId`, the
   capacity reservation (the replica's size at the band ceiling, counted in tenant usage and in the node's budget
   share from that moment) and a startup deadline (`startupDeadlineSeconds`, proposed 60 s from the journal entry).
   Only then does it launch anything.
2. **Readiness.** The clone must pass its health check and the admission guard before the startup deadline. Until it
   does, it is not published and carries no stream. A clone that misses the deadline, or whose restore fails, is
   removed directly and its reservation released. It counts as a revert for the backoff in point 7.
3. **Publish and watch.** On readiness the kernel journals the publication and opens the degradation watch, then lists
   the clone as admitting for the router. The 60 s watch starts at publication, so a slow start can never use up the
   watch, and the watch never starts for a clone that was not published. For a scale-in, the watch starts when the
   victim is set to draining.
4. **Revert.** A scale-out the watch reverts goes to draining at weight 0. The operation stays open, and the clone
   stays, until its open streams reach zero or `drain_timeout_s = 120` passes. Only then is it removed and the
   reservation released. A scale-in the watch reverts undrains the victim.
5. **Duplicates.** A call carrying an `opId` the journal knows returns that operation's current state and never
   starts a second step. A different `opId` while an operation is open on this node is refused.
6. **Restart recovery.** On boot, before it accepts any call, the kernel reconciles every open operation against what
   exists. A reservation with no clone is released. A clone that was never published is removed. A published clone
   whose watch was open gets a fresh full watch. A drain keeps its journaled start, so no stream is cut before 120 s.
   A jail or instance carrying a replica mark with no operation and no record is an orphan: it is listed as draining,
   at weight 0, and removed once drained, and the journal says so.
7. **Backoff after a revert.** A **successful** revert under persistent pressure does not invite the same step again
   at once. The kernel refuses another step in the same direction for `revertBackoffSeconds`, starting at 180 s and
   doubling with each consecutive revert up to 3600 s, and a confirmed step resets it. The third consecutive revert
   (`maxConsecutiveReverts = 3`) freezes the group. `GroupFrozen` is reserved for a revert that fails and for that
   repeated-revert case. Either way it holds until the owner's next card for the group. Meanwhile AIMD and admission
   carry the pressure.

```mermaid
sequenceDiagram
    autonumber
    participant RT as Router
    participant SUP as Capacity supervisor
    participant K as Arca node kernel
    participant J as Local journal
    participant FC as Jailer and Firecracker
    participant NR as New replica
    RT->>SUP: paid in-flight at 0.72 of capacity, p95 TTFT 1710 ms
    K->>SUP: replica PSI and working set, node_cross_checked
    SUP->>SUP: free tier already shed, hysteresis and gear say +1
    SUP->>K: group_scale step +1 with opId and traceId
    K->>K: envelope, allowance, caps, budget share, peer view, cooldown, backoff, no open op
    K->>J: opId, capacity reservation and startup deadline, synced
    K->>FC: reflink clone of frozen root, jail with cgroup limits
    FC->>NR: snapshot load with resume_vm
    K->>NR: identity request, then settings and secrets over vsock
    alt not ready by the startup deadline
        K->>FC: stop and remove the unpublished clone
        K->>J: op closed as abandoned, reservation released
        K-->>SUP: outcome abandoned, read by opId, backoff doubled
    else ready and admission guard clear
        K->>J: published, 60 s watch opened
        K->>RT: clone listed as admitting, joins ring for new cold turns
        alt degraded before T+60s
            K->>RT: clone at weight 0, draining
            K->>NR: stop and remove once streams end or 120 s pass
            K->>J: op closed as reverted, reservation released
            K-->>SUP: outcome reverted, read by opId, backoff doubled
            SUP->>SUP: rollback event, negative outcome
        else healthy at T+60s
            K->>J: op confirmed
            K-->>SUP: outcome confirmed, read by opId
        end
    end
```

### 7.4 Phase 3 — Vertical Live Elasticity for Stateful MicroVMs & CPU Gateways

Phase 3 serves the contract's stateful "R2" microVMs and its CPU gateways, where a vertical burst avoids dropping
sessions. A stateful microVM holds single-writer data, so it grows and shrinks in place instead of being cloned.

- **Boot settings are fixed.** In the Firecracker release Arca pins (v1.18.0, `docs/RUNNERS.md:359`),
  `/machine-config`, which carries `vcpu_count` and `mem_size_mib`, is a pre-boot-only resource. This RFC treats
  both values as the VM's ceiling for life. A stateful microVM therefore boots at its envelope's memory ceiling.
- **Live memory below the ceiling.** A virtio-balloon device, installed before boot with `deflate_on_oom` and
  `free_page_reporting`, is resized through `PATCH /balloon` (`amount_mib`)
  ([Firecracker ballooning](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md)).
  The contract's target is `~50–200 ms` per move. The pinned release also documents virtio-mem hotplug
  (`/hotplug/memory`), whose region is sized before boot. This RFC keeps the contract's balloon model as the baseline
  and evaluates virtio-mem in its own slice.
- **A balloon target is a request, not reclaimed memory.** `PATCH /balloon` sets a target. The guest's driver decides
  whether and how fast to inflate, and the balloon's reported `actual` size is only as accurate as that driver.
  Firecracker cannot check the driver and tells the host to be ready for the VMM to use all the memory it booted with.
  So the kernel keeps two figures apart:
  - **Requested:** the target it sent. It changes no reservation.
  - **Observed:** the drop in the VMM cgroup's working set on the host. Only an observed drop moves the replica's
    reservation down and frees capacity for another replica, and only by the amount observed.
  If the observed size has not reached the target within `balloonSettleSeconds` (proposed 30 s), the resize is
  reported as not reached. The previous reservation stays, and the target is set back near the size actually reached,
  as Firecracker's documentation advises after a stalled inflation.
- **The hard limit includes the VMM.** Each microVM's `memory.max` is its reservation plus a fixed VMM overhead
  allowance, with `memory.high` below it. A guest that takes memory back past its reservation, through
  `deflate_on_oom` or a driver that does not cooperate, first meets `memory.high`. That reclaim is visible to the
  host as PSI, and the kernel answers it by lowering the balloon target, which raises the reservation, when the node
  has room. Past `memory.max` the host's OOM killer ends that VM alone, the containment Firecracker's documentation
  recommends, so the overrun never reaches the replica the memory was credited to. `deflate_on_oom` is also partial:
  it covers page allocations by guest processes, not the guest kernel's own allocations such as caches, not requests
  larger than what the balloon holds, and not allocations the guest's memory manager refuses. It is a mitigation, not
  a guarantee.
- **Live CPU through the host cgroup.** The jailer already places each Firecracker process, vCPU threads included,
  in its own cgroup (`arca-fc/<name>`, §3). Writing `cpu.max` (`"<quota> <period>"`) there throttles or releases the
  VM immediately, with no reboot and no dropped stream; the contract's target is under 20 ms. `cpu.max` needs the
  `cpu` controller in `arca-fc`'s `cgroup.subtree_control`, beside the `memory` controller enabled today
  (`crates/arca-fc-helper/src/workspace.rs:335-341`). `memory.max` stays the hard VMM ceiling, and `memory.high` sits
  below it so host-side reclaim shows in PSI before the OOM killer acts. That PSI reflects the VMM, not the guest
  (§5).
- **Live container limits.** Incus applies `limits.cpu` and `limits.memory` to a running container without a
  restart ([Incus resource limits](https://linuxcontainers.org/incus/docs/main/reference/instance_options/#resource-limits)).
  Today `service_reconfigure` restarts a running service once for any change (§3). Phase 3 adds a path for a change
  that touches only CPU and memory limits: it writes them live and reads them back as now. Changes inside the
  approved band need no card (§8). `tenant_caps_set` still bounds the sum. A resize up reserves its delta against the
  tenant's caps and the node's budget share before the write. A resize down releases capacity only once the readback,
  or for a microVM the observed working set, shows the smaller size.
- **Hard invariant: no shrink under live KV.** For a replica that holds a GPU, or whose `kv_cache_usage_pct` is
  missing or above 0, the kernel refuses balloon inflation, any lower `memory.high` or `memory.max`, any lower
  `limits.memory`, and any VRAM change. Because KV occupancy is missing today (§5), this refuses every in-place shrink
  of a GPU replica. A GPU replica gets smaller only by draining it and removing it (Phase 2). This prevents eviction
  cliffs and OOM mid-generation.

## 8. Proposed Arca Kernel Surface

### 8.1 Current state vs proposed

| Capability | Current state at `1dbe27fd` | Proposed |
|---|---|---|
| Tenant ceiling | `tenant_caps_set` binds `previous` and `changes`, checks usage, capacity and address block, attempts to restore on failure and reports a failed restoration (`crates/arca/src/tenants.rs:1138-1273`, `crates/arca/src/tenants.rs:1618-1664`). Usage sums service records only (`crates/arca/src/tenants.rs:566-583`). Terminal approval is accepted. | Add `TenantCapsSet` to `passkey_only()` (`crates/arca-approval/src/statement.rs:167-170`). Usage also counts clones, Firecracker jails and open reservations. The node's allowance at the band ceiling must fit the caps when approved, and each step re-checks its delta under the write gate. A later cap cut clamps the effective maximum and is reported. |
| Per-service limits | `service_reconfigure` takes CPU and memory from the current template and restarts once (`crates/arca/src/service_reconfigure.rs:390-420`, `crates/arca/src/service_reconfigure.rs:911-941`) | A card-bound `limits` band. Live apply without a restart for CPU and memory only. Tier 1 moves inside the band. |
| Replica set | `arca.group`: `mode` `active` only, one service per distinct node, `apply` does nothing (`crates/arca/src/group/mod.rs:33-163`) | `mode: "elastic"` with an `envelope` in the record and in its digest. Clones recorded under the group entry. `group_scale`. |
| Clone primitive | Runner class snapshots, reflink `JailRestore`, `/snapshot/load` (`crates/arca-runners/src/firecracker/mod.rs:679-810`, `crates/arca-fc-helper/src/lib.rs:854-882`) | Service replica classes, with secrets after the restore over vsock |
| Host limits | Jailer cgroup v2 per jail; workspace `memory.max` 5 GiB; no `cpu.max` (`crates/arca-fc-helper/src/lib.rs:955-964`, `crates/arca-fc-helper/src/lib.rs:997-1006`) | Per-replica `cpu.max`, `memory.high` and `memory.max`; `cpu` controller enabled; balloon for stateful VMs |
| Pressure | Host-wide PSI; alert at 25 (`crates/arca-metrics/src/procfs.rs:134-141`, `crates/arca-alerts/src/eval.rs:152`) | Per-replica cgroup `memory.pressure` and working-set ratio as `node_cross_checked` signals |
| Health and drain | TCP-only probe, or an HTTP 2xx probe on the template's path; neither expresses a drain (`crates/arca/src/service_update.rs:80-116`, `crates/arca/src/service_update.rs:119-174`, `crates/arca/src/group/mod.rs:562-595`) | Kernel lifecycle record the router reads; `group_status` reports `draining` and `drained`; no `service-down` alert while draining |
| Rollback | `service_update` health window and rollback; deploy provisional window (`crates/arca/src/service_update.rs:1637-1699`, `crates/arca/src/tenants.rs:216-238`) | Each step journaled before its first effect; startup deadline; a 60 s watch from publication; revert with a full drain; restart recovery; revert backoff; `GroupFrozen` when a revert fails or after three consecutive reverts |
| Witness | Signed epoch leases and `arca witness` CLI; no promotion path consumes a lease yet (`crates/arca-witness/src/store.rs:241-267`, `crates/arca/src/cmd_witness.rs:13-14`) | Required only for single-writer topology changes, once promotion consumes leases |

### 8.2 Schema extensions

**`arca.group` record.** A new `Mode::Elastic` and an optional `envelope`. The record keeps
`deny_unknown_fields`, so a peer on an older build cannot read an elastic record, and its `group_status` reports the
group not formed rather than misreading it. The digest adds `envelope` **only when it is present**, so the digests of
existing `active` groups do not change.

```json
{
  "id": "grp_0123456789abcdef0123456789abcdef",
  "name": "llm-gateway",
  "mode": "elastic",
  "members": [
    { "node": "node-a-id", "service": "llm-gateway" },
    { "node": "node-b-id", "service": "llm-gateway" }
  ],
  "coordinator": "node-a-id",
  "rollout": { "order": ["node-b-id", "node-a-id"], "settleSeconds": 30 },
  "generation": 3,
  "envelope": {
    "autonomy": "envelope",
    "elasticMode": "horizontal",
    "allowanceEpoch": 2,
    "minReplicas": 2,
    "maxReplicas": 8,
    "perNode": { "min": 1, "max": 4 },
    "maxStep": 1,
    "surgeMaxStep": 2,
    "protectedAnchorReplicas": 1,
    "replica": { "cpu": "2", "memory": "1GiB", "maxConcurrentStreams": 256 },
    "band": { "cpu": ["1", "4"], "memory": ["1GiB", "2GiB"] },
    "admission": { "rssWatermarkRatio": 0.75, "memoryPsiSomeAvg10": 5.0 },
    "drainTimeoutSeconds": 120,
    "minReplicaUptimeSeconds": 900,
    "scaleInCooldownSeconds": 180,
    "rollbackWatchSeconds": 60,
    "startupDeadlineSeconds": 60,
    "revertBackoffSeconds": { "initial": 180, "max": 3600 },
    "maxConsecutiveReverts": 3,
    "budget": {
      "maxHourlyUsd": 4.0,
      "nodes": [
        { "node": "node-a-id", "replicaUsdPerHour": 0.5, "maxHourlyUsd": 2.0 },
        { "node": "node-b-id", "replicaUsdPerHour": 0.5, "maxHourlyUsd": 2.0 }
      ]
    }
  }
}
```

The coordinator's member service is the protected anchor. `autonomy` is `"observe"` (Tier 0) or `"envelope"`
(Tier 1). `elasticMode` is `"horizontal"` or `"verticalOnly"` (§7.3.1).

**Per-node allowances.** Group bounds are enforced as per-node allowances that the card fixes. The card is refused
unless `perNode.min ≥ 1`, since every member node already holds its declared member and `group_scale` never removes
it, `members × perNode.min ≥ minReplicas` and `members × perNode.max ≤ maxReplicas`. Each kernel enforces only its own
node's allowance. While every node holds the same record, steps taken at the same time on two nodes, or on both sides
of a partition, cannot cross a group bound. A partition already makes every kernel refuse autonomous steps (§7.3.2), so
the allowance is the second line, for a node that acts on a stale view.

**Changing allowances across generations.** Under Rule 83 each card writes one node's record, so in the middle of a
change nodes hold different records and the sum of their allowances can pass the bound. Take a group capped at eight
moving from `4 + 4` on nodes A and B to `2 + 2 + 2 + 2` on A, B, C and D: a stale B at 4 beside A, C and D at 2 each
would allow 10. The envelope therefore carries `allowanceEpoch`, a counter that every card of one change shares and
that only grows. A node keeps the allowance it has been **granted** apart from the one it may **spend**:

1. **Tighten at once.** A card that lowers the node's allowance takes effect when it is spent. Clones above the new
   maximum are drained under that card, as the owner's action rather than an autonomous step, and the node refuses
   every scale-out until they are gone.
2. **Widen only when fenced.** A card that raises the node's allowance, or adds the node as a member, leaves its
   spendable maximum at the old value (for a joining node, its declared member alone) until **activation**. To
   activate, the kernel reads every member the new record names and sees each one on the new `allowanceEpoch` or a
   later one, at or below its new maximum, with no tightening drain still open. An unreadable member, an older epoch
   or an open drain keeps the old maximum. Activation is journaled. It is not a scale step and cannot happen during a
   partition.
3. **Join inside the room left.** A card that adds members is refused unless the existing members' spendable maxima,
   read at card time, plus one per joining member stay within `maxReplicas`. Every existing member must be readable,
   or the card fails closed.

So `4 + 4 → 2 + 2 + 2 + 2` is two changes: tighten A and B to 2 each, then add C and D. If B never spent its
tightening card and still holds 4, the join card reads it: `2 + 4 + 1 + 1 = 8` fits, and neither C nor D activates
its allowance of 2 until B is on the new epoch and drained to 2. A partition that hides B from then on holds the
group at 8. Budget shares below are allowances too and are fenced the same way. A card whose `allowanceEpoch` is
lower than the node's current one is refused.

**Tenant caps.** Tenant caps are per node, so a card is checked against the caps on its own node. It is refused
unless the node's whole allowance at the band ceiling fits: `used` without the declared member, plus
`perNode.max × max(replica, band ceiling)` in CPU and memory, `perNode.max` instances and each replica's root disk,
through the existing `caps_exceeded` (`crates/arca/src/tenants.rs:566-667`). The declared member is left out of
`used` there because it is one of the `perNode.max` replicas and would otherwise be counted twice.

Today `used` sums service records only (§3), and clones are recorded under the group entry. The slice that creates
clones extends it:

- Each clone counts at its current size.
- A Firecracker jail counts as a virtual machine, with its vCPUs, its memory reservation plus VMM overhead and its root
  file's full logical size. Jails are not Incus instances, so Incus project limits never see them, and this sum is the
  only tenant bound on them. Incus `limits.*` still backs container clones as a second line.
- Every open operation's reservation counts until the operation closes.

Every `group_scale` step and every resize re-checks its delta against the **current** caps with `caps_exceeded` while
it holds the kernel write gate, and journals its reservation before it creates or resizes anything. A cap cut, or a
service created since the card, is therefore seen at the step.

**Budget.** The kernel reads no price list. The card carries the group's `budget.maxHourlyUsd` and, for each node, the
approved hourly rate of one replica at the band ceiling (`replicaUsdPerHour`, so a resize inside the band never needs
a new price) and that node's share (`maxHourlyUsd`). The card is refused unless the shares sum to at most the group's
ceiling and each node's `perNode.min × replicaUsdPerHour` fits its share. Each kernel refuses any step after which its
node's active and pending replicas, times its rate, would pass its share. A node's spendable maximum is thus the
lesser of its activated allowance and `floor(share ÷ rate)`, and the card shows it. Take a `$4`/h ceiling split `$2`/h
per node, with replicas at `$1.25`/h: each node holds one replica, because a second would cost `$2.50`/h on that node.
Replica counts alone would have let a fourth `$1.25`/h replica in under spare replica slots. The supervisor still
enforces the fleet-wide ceiling across nodes with its live prices. Because `GroupCreate` is already passkey-only,
every envelope change, rates and shares included, needs the passkey with no new approval path.

**`group_scale`** (new verb, writes). It runs without a card only when the envelope's `autonomy` is `"envelope"`
and the calling token's tool allowlist names `group_scale`, the precedent `tenant_create` sets inside its standing
policy. The supervisor's token is allowlisted to `group_scale`, `group_status` and `replica_signals` only. Each
kernel acts only on its own node's replicas; the supervisor calls the node it picked. Until slice E9, the verb runs in
dry-run: it performs every check, journals the operation it would carry out and changes nothing (§8.3).

```json
{
  "name": "llm-gateway",
  "tenant": "abcdefgh",
  "opId": "op_5d2e8b71c4a94f06",
  "step": -1,
  "victim": "llm-gateway-r3",
  "gear": "normal",
  "traceId": "tr_7f3c2a9e5b1d4c08"
}
```

Before acting, the kernel refuses when any of these fails:

- The `opId` is new. A known `opId` returns that operation's state instead (§7.3.5), and no other operation is open on
  this node.
- A `step` needs `elasticMode` `"horizontal"`. A `resize` stays inside `band`.
- `|step|` is at most `maxStep`, or at most `surgeMaxStep` when `gear` is `"surge"`.
- The node's replica count after the step stays within `[perNode.min..spendable maximum]`.
- The node's active and pending replicas, times its approved rate, stay within its budget share.
- The delta fits the tenant's current caps, with clones and reservations counted, checked under the write gate.
- For a scale-out, the host's own PSI and free memory can hold the new replica.
- The `victim` is a clone, past `minReplicaUptimeSeconds` and not draining.
- The peer view is fresh and shows every member readable, on the same `allowanceEpoch` and not frozen. For a
  scale-in, no member's last step falls within `scaleInCooldownSeconds` (§7.3.2).
- No revert backoff in the step's direction is running, and the group is not frozen.

`traceId` ties the step to the supervisor's audit trace. Deduplication is by `opId`: every retry of one intended step
reuses it, just as the supervisor's `Nats-Msg-Id` deduplicates on its own stream. The supervisor reads an operation's
state (`reserved`, `published`, `confirmed`, `reverted`, `abandoned`) by calling again with the same `opId`, or
through `group_status`.

**`replica_signals`** (new verb, read-only, Viewer scope). It returns each local replica's `node_cross_checked`
signals with source, replica and measurement time, and names each missing signal with its reason.

**`service_reconfigure`.** It gains an optional `limits` argument. For a member of an elastic group it refuses
`limits` outside the envelope's `band`. The band widens only through a `group_create` card, which is passkey-only, so
a terminal or session approval can never take an elastic member past what the owner approved with a passkey. Inside
the band, a change that touches only CPU and memory limits is applied live and read back, with no restart. Tier 1
applies the same change through `group_scale`, with a `resize` object (`cpu`, `memory`) in place of `step`.

**Ownership.** Today the group plugin declares no Incus effects and owns no Incus objects
(`docs/OWNERSHIP.md:1821-1829`). Elastic clones are Incus instances or Firecracker jails, so the slice that creates
them adds an ownership rule, a replica mark under the group entry and that rule's write tests.

### 8.3 Implementation slices

| Slice | Change | Verification gate |
|---|---|---|
| **E0** | This RFC | Citations resolve at `dev`; Mermaid parses; no Rust change |
| **E1** | Per-replica host signals: cgroup `memory.pressure` `some avg10`, working-set ratio, `cpu.stat` throttling; `replica_signals`, with `kv_cache_usage_pct` and `prefix_cache_hit_ratio` reported missing | Fixture tests through the existing `avg10` parser; a stale reading reports missing; no input path from a guest; no signal derived from VRAM bytes or TTFT |
| **E2** | `arca.group` `Mode::Elastic` and `envelope` in the record, card rows and digest: `elasticMode`, `allowanceEpoch`, per-node allowances, budget shares and rates | Existing `active` digests unchanged; envelope changes the digest; per-node bounds that do not sum inside `[minReplicas..maxReplicas]` refused; `perNode.min < 1` refused; `perNode.max × max(replica, band ceiling)` above the local tenant caps refused, with the declared member counted once; shares above the group ceiling, or a share below `perNode.min × rate`, refused; `horizontal` refused for a member with a data volume; a lower `allowanceEpoch` refused; **mixed generation:** `4 + 4 → 2 + 2 + 2 + 2` as one change refused, as tighten-then-join accepted, and a join card refused when an existing member is unreadable; older peer reads the group not formed |
| **E3** | `group_scale` for container replicas **in dry-run**: every check of §8.2, the `opId` journal, reservations in tenant usage, the peer view and activation, against a fake Incus in tests. The live verb journals the plan and changes nothing; Tier 1 writes stay off | Every refusal of §8.2 tested; duplicate `opId` returns the first outcome; **mixed-generation partition:** with B stale on the old epoch at 4 and then unreadable, C and D never activate, every node refuses steps, and the group's replica total stays at most 8; anchor and declared members never chosen; scale to 0 impossible; no Incus write in dry-run |
| **E4** | Firecracker service replica classes: snapshot before secrets, reflink restore, identity request then settings and secrets over vsock, per-jail `cpu.max`, `memory.high` and `memory.max` with VMM overhead; jails in tenant usage | Fake-helper tests in `crates/arca-runners/src/firecracker/fake.rs`; snapshot holds no secret; reflink reported; cgroup files written; **abrupt allocation:** a replica that allocates past the RSS watermark within one PSI sample period closes admission on the RSS ratio before `avg10` reaches `5.0`, and an overrun stops at its own `memory.max`; **stale sample:** an old PSI reading counts as missing and closes admission |
| **E5** | Drain-aware status: the lifecycle record the router reads, `draining` and `drained` in `group_status`, alert suppression, 120 s drain timeout, drain recovery on restart | A draining replica is never reported down, including one with a TCP-only health check; no stream is cut before 120 s, across a kernel restart; the timeout stops the replica once |
| **E6** | Passkey and autonomy hardening: `TenantCapsSet` passkey-only; kernel-side uptime, cooldown, step, peer-view and revert-backoff checks; `GroupFrozen` after a failed revert or three consecutive reverts; `service_reconfigure` refuses `limits` outside the band on an elastic member | A terminal approval of `tenant_caps_set` is refused; a frozen group refuses `group_scale` until a new card; backoff doubles per consecutive revert and resets on a confirmed step; a degraded peer view refuses both directions; `service_reconfigure` outside the band on a member is refused, inside it is accepted |
| **E7** | Vertical, card-approved only: live CPU and memory limits for containers; balloon and `cpu.max` for stateful microVMs; GPU no-shrink refusal. Tier 1 `resize` stays off until E9 | Read-back equals applied with no restart; balloon calls match the pinned v1.18.0 API, and **API readback alone does not pass**: a reservation moves down only by the host-observed working-set drop; **non-cooperating guest:** a guest whose driver does not inflate keeps its previous reservation and the resize is reported not reached; **abrupt allocation** in a ballooned guest meets `memory.high`, then its own `memory.max`, never a neighbour; **stale sample** counts as missing; shrink of a GPU replica refused |
| **E8** | Audit journal: one line per step with `opId`, `traceId`, before and after counts, gear and the kernel's own readings | Each line is at most 16 KiB; a test proves no request or response body is ever written |
| **E9** | **Enable Tier 1 writes** for the replica kinds whose slices have landed: container clones (E3), Firecracker clones (E4) and in-band `resize` (E7). It lands only after E5, E6 and E8 | Real create, drain and remove; a kernel killed after the reservation, after the launch, after publication and mid-drain recovers as §7.3.5 states; a reverted scale-out drains at weight 0 until streams end or 120 s pass; budget-share refusal at `$1.25`/h; the mixed-generation partition case of E3 repeated with real replicas; rollback on injected health failure |

Each slice passes the repository's CI gate and changes one contract at a time. No slice before E9 lets a token change a
replica: until then the safety gates of E5, E6 and E8 are prerequisites, not follow-ups.

## 9. Failure Modes, Security & Invariants

| Failure | Detection | Kernel behavior | Invariant kept |
|---|---|---|---|
| Flapping or oscillation | Steps against the band, soaks, cooldown and precedence | Refuses a scale-in inside `scale_in_cooldown_s` of its own or any member's last step, a victim younger than `min_replica_uptime_s`, any step while an operation is open, and a same-direction step during revert backoff | For a `±1` step on the concurrency trigger alone the `0.70` / `0.25` band cannot reverse a step; the soaks, uptime, cooldown and precedence cover the rest (§7.3.2) |
| Stale, spoofed or unmeasurable metrics | Source tag, timestamp, host cross-check | Self-reported sources dropped; a stale or failed cross-check counts as missing; KV occupancy and prefix hits stay missing rather than derived; missing data never causes a scale step, halves or holds the free tier, and closes admission when it is a watermark | Only `router` and `node_cross_checked` drive allocation |
| Partial drain timeout | Open streams still above 0 at 120 s | Stops the replica once at `drain_timeout_s`; the journal records the cut; affinity moves those sessions | No open stream is cut before 120 s |
| Supervisor outage | No calls; signals stop arriving | Fail-static: count, envelope and caps held; admission caps, drain timeouts and open watches keep running locally | Never scale to 0; the anchor stays |
| Peer partition or degraded group | A peer unreadable over `linkedHosts`, or a peer view older than `peerViewMaxAgeSeconds` | Refuses every autonomous step in both directions; no widened allowance activates; admission, open drains, open watches and reverts of its own last step continue locally | Spendable allowances sum inside `[minReplicas..maxReplicas]` across mixed generations, so neither group bound is crossed even by a node acting on a stale view |
| Step degrades the set | Health, PSI or router pressure within 60 s of publication | Reverts its own step: drains the clone at weight 0 and removes it once streams end or 120 s pass, or undrains the victim; doubles the revert backoff | At most one open operation per group on each node; no stream cut before 120 s |
| Clone never becomes ready | Startup deadline passes before health and the guard clear | Removes the unpublished clone and releases its reservation; counts as a revert for the backoff | A clone carries traffic only once ready |
| Kernel restarts mid-step | Open operations in the local journal at boot | Reconciles before accepting calls: releases bare reservations, removes unpublished clones, restarts open watches, resumes drains from their journaled start, drains orphans | Every external effect has a journaled operation; a duplicate `opId` never starts a second step |
| Repeated reverts under persistent pressure | Consecutive reverts in one direction | Backoff from 180 s doubling to 3600 s; the third consecutive revert freezes the group | No scale-out, revert, scale-out loop |
| Rollback fails | The revert step errors | Journals `rollback_failed`, alerts, freezes the group (`GroupFrozen`) until a new passkey card; peers that see the freeze refuse steps too | No second automatic action on a group in an unknown state |
| Budget exhausted | The node's active and pending replicas times its approved rate reach its share; the supervisor at `budget.maxHourlyUsd` fleet-wide | Refuses any step past the node's share even with spare replica slots; the supervisor stops calling past the group ceiling; best-effort AIMD falls to 0; paid admission answers retryable at the cap | Approved shares sum within the group ceiling, so dollars, not only counts, are bounded; saturation shows as refusals, never as OOM |
| Snapshot invalid after a host update | Snapshot key mismatch | Remakes the class in the background; cold-boots meanwhile and says so | A snapshot restores only on compatible software and hardware, and its files never leave the host's local storage |
| Tenant usage changed since the card | A cap cut, or another service or clone, seen at the step | Re-checks the delta with clones, jails and reservations counted, under the write gate; refuses what does not fit | Clones and jails never pass the tenant's caps, inside or outside Incus |
| Balloon target not reached | Host-observed working set above target at `balloonSettleSeconds` | Keeps the previous reservation; reports the resize not reached; sets the target back near the reached size | Capacity is credited elsewhere only after a host-observed drop; an overrun stops at that VM's own `memory.max` |
| Secrets in a snapshot | Snapshot taken before vsock delivery | Secrets and identity sent only after the restore | No snapshot file holds a tenant secret |
| Live KV shrink attempted | GPU held, or `kv_cache_usage_pct` missing or above 0 | Refuses balloon inflation, lower memory limits and VRAM changes | `never_shrink_gpu_vram_under_active_kv` |
| Passkey downgrade attempted | Envelope, caps, band or single-writer change without a passkey | Refused: envelope inside the passkey-only group digest; `tenant_caps_set` passkey-only (E6); `service_reconfigure` refuses `limits` outside an elastic member's band (E6); a `step` on a `verticalOnly` group refused | No token arms a grant for its own envelope |

Standing invariants:

1. **The kernel never initiates a scale step.** It performs `group_scale` calls that fit the envelope, reverts its
   own last step, ends drains that pass their timeout, drains clones above an allowance the owner's card lowered, and
   at restart removes clones it never published and drains orphans.
2. **Envelope bounds change only by passkey.** `minReplicas`, `maxReplicas`, per-node allowances, `allowanceEpoch`,
   step sizes, budget shares and rates, `elasticMode`, replica size and band live in the `arca.group` digest. That
   digest changes only through `group_create`, a passkey-only action.
3. **Allowances widen only when fenced.** A lowered allowance applies at once; a raised one becomes spendable only
   after every member is read on the new epoch and within its new allowance (§8.2).
4. **Every effect is journaled first.** An operation's `opId`, reservation and startup deadline are synced to the
   journal before anything is launched, and the operation stays open until its clone is confirmed or gone.
5. **The pool never empties.** `minReplicas ≥ protectedAnchorReplicas ≥ 1`. The anchor and the declared members are
   never `group_scale` victims.
6. **Best-effort never buys capacity.** `free_inflight_streams` appears in no scale-out rule.
7. **Every step is attributable.** Each step journals its `opId` and `traceId`, before and after counts, gear and the
   kernel's own readings, in at most 16 KiB and with zero bytes of inference payload.
