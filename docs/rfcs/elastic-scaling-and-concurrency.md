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
| `replica_rss_watermark_ratio` | `node_cross_checked` | Replica cgroup working set (`memory.current` less `memory.stat` `inactive_file`) over its `memory.max` | Admission guard at `0.75`; AIMD. Never proof of reclaimed memory (§7.4) |
| `cgroup_memory_psi_some_avg10` | `node_cross_checked` | Replica cgroup `memory.pressure`, `some` line, `avg10` | Admission guard at `5.0`; AIMD |
| `kv_cache_usage_pct` | `node_cross_checked` | **Missing today** (see below). Never derived from VRAM bytes | AIMD at `70` / `78` when present |
| `prefix_cache_hit_ratio` | `router` | **Missing today** (see below). Never derived from routing or TTFT | Victim order (`prefix_cache_hit_ratio_asc`) when present |
| `replica_drain_state` | `node_cross_checked` | The kernel's own lifecycle record, which the router reads; a `503` on the replica's HTTP health path corroborates it where the template declares one | Routing weight; victim exclusion |

**What the host cannot measure.** Two of the nine signals have no trusted source yet, and Arca reports them as
**missing** (`null` with a reason) instead of filling them in:

- **KV occupancy.** The host's GPU record holds a process's VRAM bytes and its owner
  (`crates/arca-metrics/src/gpu.rs:201-211`). An engine that reserves a fixed-size KV arena at start holds the same
  VRAM whether its cache is 5% or 95% full, so the host can confirm that the arena exists and belongs to the replica,
  but cannot check an occupancy figure. An engine's own figure is `engine_self_reported` and is dropped. On a replica
  the host verifies cannot hold a KV cache (no GPU attached, and a template the card does not mark as an inference
  engine) the signal is **not applicable** rather than missing. Only the no-shrink guard of §7.4 reads that
  difference; AIMD treats a value that is not applicable as missing.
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

- A fast allocation can reach `memory.max` before the average climbs to `5.0`, and between two samples of the RSS
  ratio, so both sampled signals miss it.
- A sample can be stale; a stale reading counts as missing, and the admission guard treats a missing watermark
  reading as at the watermark, so new streams are refused while open ones continue.
- A microVM's host cgroup holds the VMM, not the guest's tasks. Reclaim inside the guest is guest CPU time, not a host
  memory stall, so per-replica PSI for a Firecracker replica shows only host-side pressure on the VMM.

So `5.0` is one admission threshold among four layers: the hard per-replica stream cap, the RSS watermark at `0.75`
(the level signal, which catches growth that its next sample sees), `memory.high` below the hard limit (reclaim the
host can see) and a hard `memory.max` that confines an overrun to the one replica, including one that both sampled
signals miss. For a microVM replica the stream cap is the primary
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
`HTTP 503` on its HTTP health path. A drain ends when its open streams reach zero, or 120 s (`drain_timeout_s`)
after the journaled start its lifecycle record carries, when the router closes any stream still open. That cut ends
the drain; it never stops the replica. Arca stops a replica once its drain has ended, and a scale-in victim only once
its step's 60 s watch has also confirmed: until then the victim stays, drained or not, at weight 0 and with its
capacity still reserved (§7.3.5).

Today a draining member reads `healthy: false` in `group_status` when its template declares an HTTP path, and still
reads healthy when the check is TCP-only (§3). Neither expresses a drain, so Phase 1 adds the explicit lifecycle
record (§8), and a drain is never mistaken for an outage or hidden behind an open port.

The diagram below is the replica lifecycle; the step protocol around it is in §7.3.5. A clone's capacity is reserved
and its operation journaled **before** it is launched, it is published to the router only once ready, and its
operation stays open until the clone is gone or confirmed. A scale-in victim is removed only once **both** its drain
has ended **and** its step's watch has confirmed; a victim whose streams end before the watch does waits, drained and
reserved, in `DrainedWaitingWatch`, so a late revert finds it still there.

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
    Admitting --> Draining: chosen as victim and scale-in watch opened, or watch reverts the scale-out
    Saturated --> Draining: chosen as victim and scale-in watch opened, or watch reverts the scale-out
    Draining --> Admitting: watch reverts the scale-in, undrained
    Draining --> Drained: open streams reach zero, or the router cuts the rest at drain_timeout_s 120
    Drained --> DrainedWaitingWatch: scale-in victim whose watch is still open, weight 0, still reserved
    DrainedWaitingWatch --> Admitting: watch reverts the scale-in, undrained with no cold boot
    DrainedWaitingWatch --> Removed: watch confirms healthy
    Drained --> Removed: reverted scale-out clone, or scale-in victim whose watch already confirmed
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
  `horizontal` when a member's service record declares a `data` volume (the record's `data` field,
  `crates/arca/src/service.rs:462`, of type `Data`, `crates/arca/src/service.rs:124-132`) or its template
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
| `scale_in_cooldown_s` | `180` | No scale-in within 180 s of the group's last step, as each node sees it: a peer's step reaches it within `peerViewMaxAgeSeconds` |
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
records, and from every member's last step as its peer view reports it. A peer view is the `group_status` read of every
member, refreshed in the background and used only while younger than `peerViewMaxAgeSeconds` (proposed 10 s), so no step
waits on a peer. A member's `GroupFrozen` state is in the same view, and any kernel that sees it refuses steps for the
group. **When the view is stale or any member is unreadable, the group is degraded, and the kernel refuses every
autonomous step, scale-out and scale-in alike.** It keeps running admission, open drains, open watches and the revert of
its own last step, all of which are local. The kernel enforces the minimum uptime, the cooldown and the step bound
itself, as a second line behind the supervisor (§8).

The peer view bounds how late a peer's news arrives; it does not make it instant. A step or a freeze on one node
reaches another node's view within `peerViewMaxAgeSeconds`, so in that interval the other node can take a step the
newer view would have refused. That step still has to fit the node's own spendable allowance and budget share, which
hold without any view (§8.2), so no group bound is crossed. Enforcing cooldown and freeze across the group with no
such interval would need every decision serialized through one node, which this RFC does not propose.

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
| Scale out by more than 1 in the supervisor's surge gear, still inside the node's allowance | No | Yes (from E9), up to the envelope's `surgeMaxStep`, as one batch | The standing envelope |
| Change `min`, `max`, per-node allowances, `surgeMaxStep`, budget, rates, `elasticMode` or replica size | No | No | Passkey card (`group_create` with `previous`) |
| Raise the normal step above 1 | Never | Never | Not offered: `maxStep` is fixed at 1 |
| Change tenant caps | No | No | Passkey card (`tenant_caps_set`, proposed passkey-only) |
| Change single-writer stateful topology | No | No | Passkey card, plus a witness lease once promotion paths consume one |
| Remove the anchor, or scale to 0 | Never | Never | Not offered |

Tier 0 records proposals in the supervisor's trace store and changes nothing; the supervisor publishes them with
`Nats-Msg-Id` deduplication. Tier 1 acts only inside the pre-approved envelope, under its per-hour budget ceiling and
with the protected anchor untouched. The contract fixes `max_step` at `±1` in the normal gear, so the card refuses
any `maxStep` other than 1, and this RFC reads the surge gear as scale-out only. This table is the one definition of a
legal signed `step`; the admission check of §8.2 and the E6 gate apply it whatever a record holds:

| `gear` | Legal `step` | Refused |
|---|---|---|
| `normal` | `-1` or `+1` | `0`, and any `step` below `-1` or above `+1` |
| `surge` | `+1` to `surgeMaxStep` | every `step ≤ 0`, scale-in included, and any `step` above `surgeMaxStep` |

Scale-in is therefore legal only in the normal gear, at `step = -1`, with one victim. If the replica set degrades within
`rollbackWatchSeconds = 60` (the contract's `T+60s`), the kernel reverts the step and journals the revert. The
supervisor reads that outcome by `opId`, publishes the contract's rollback event and records a negative outcome. Every
change to the envelope's bounds goes through a passkey card that fails closed
(`changing_envelope_caps_or_stateful_single_writer = "passkey_webauthn_required_fail_closed"`).

**The step protocol.** Each step is one **operation** named by the supervisor's `opId` and kept in the node's local
journal, which is written and synced before the kernel acts on it.

1. **Admit and reserve.** Holding the write gate, the kernel runs every check of §8.2, then journals the `opId`, the
   capacity reservation (the replica's size at the band ceiling, counted in tenant usage and in the node's budget
   share from that moment) and a startup deadline (`startupDeadlineSeconds`, proposed 60 s from the journal entry).
   It releases the write gate only once that entry is synced, and only then does it launch anything.
2. **Readiness.** The clone must pass its health check and the admission guard before the startup deadline. Until it
   does, it is not published and carries no stream. A clone that misses the deadline, or whose restore fails, is
   removed directly and its reservation released. It counts as a revert for the backoff in point 7.
3. **Publish and watch.** On readiness the kernel journals the publication and opens the degradation watch, then lists
   the clone as admitting for the router. The 60 s watch starts at publication, so a slow start can never use up the
   watch, and the watch never starts for a clone that was not published. For a scale-in, the watch starts when the
   victim is set to draining, and the victim **outlives the watch**: it stays at weight 0, its capacity still
   counted in tenant usage and in the budget share, until **both** its drain has ended (open streams at zero, by
   themselves or through the router's cut at `drain_timeout_s = 120`) **and** the watch has confirmed the step. Only
   then is it removed. A victim whose last stream ends at second 1 therefore waits, drained, until second 60.
4. **Revert.** A scale-out the watch reverts goes to draining at weight 0. The operation stays open, and the clone
   stays, until its open streams reach zero or `drain_timeout_s = 120` passes. Only then is it removed and the
   reservation released. A scale-in the watch reverts undrains the victim, which is still running and still
   reserved whether or not its streams have ended, so the revert needs no cold boot and no new capacity.
5. **Duplicates.** A call carrying an `opId` the journal knows returns that operation's current state and never
   starts a second step. A different `opId` while an operation is open on this node is refused.
6. **Restart recovery.** On boot, before it accepts any call, the kernel reconciles every open operation against what
   exists. A reservation with no clone is released. A clone that was never published is removed. A published clone
   whose watch was open gets a fresh full watch. A scale-in victim whose watch was open also gets a fresh full watch
   and stays reserved at weight 0; it is removed only when its drain has ended and that watch has confirmed, both
   checked again after the restart. A drain keeps its journaled start, so no stream is cut before 120 s, and the
   router's cut ends the drain without removing a victim whose watch is open. A victim drained at T+0, on a kernel
   stopped at T+50 and restarted at T+110, gets a watch to T+170; its remaining streams are cut at T+120 and it waits
   in `DrainedWaitingWatch`; degradation at T+130 undrains it, and with none it is removed at T+170.
   A jail or instance carrying a replica mark with no operation and no record is an orphan: it is listed as draining,
   at weight 0, and removed once drained, and the journal says so.
7. **Backoff after a revert.** A **successful** revert under persistent pressure does not invite the same step again
   at once. The kernel refuses another step in the same direction for `revertBackoffSeconds`, starting at 180 s and
   doubling with each consecutive revert up to 3600 s, and a confirmed step resets it. The third consecutive revert
   (`maxConsecutiveReverts = 3`) freezes the group. `GroupFrozen` is reserved for a revert that fails and for that
   repeated-revert case. Either way it holds until the owner's next card for the group. Meanwhile AIMD and admission
   carry the pressure.

**Surge batches.** A surge step of `+k` (`1 < k ≤ surgeMaxStep`) is one operation with one `opId`, holding one
sub-reservation and one sub-state per replica. The checks of §8.2 run once for the whole `k`, and every
sub-reservation is in the entry synced before the write gate is released (point 1), so no other operation of the
tenant can take a later sibling's capacity before that sibling launches. Each replica becomes ready on its own and is
published when it does. One that misses the startup deadline or fails its restore is abandoned alone and its
sub-reservation released, while its ready siblings stay published. The watch opens at the batch's first publication and
closes 60 s after its last, so every published replica is watched for a full 60 s. On degradation in that window, every
published replica of the batch reverts by a weight-0 drain as in point 4, and every replica not yet published is
abandoned. The batch closes when each replica is confirmed or gone. A reverted batch counts as one revert for the
backoff, and after a restart each sub-state is reconciled as point 6 states. A batch in which no replica becomes ready
closes as `abandoned`. The diagrams below and in §7.2 show one replica; a batch runs the same path per replica under one
`opId`.

**Resizes.** A vertical `resize` is an operation too, with the same rules for admission, duplicates, backoff and
freeze. Its journal entry, write order, watch, revert and restart recovery are in §7.4, because a resize changes a
running member and leaves no clone to reconcile.

**Event-stream contract tests.** The kernel publishes nothing (§4), so the wire-level assertions belong to the
supervisor's own test suite, outside Arca: a revert the supervisor reads by `opId` is published once on the contract's
rollback subject family (`deploy.>`), and a Tier 0 proposal replayed with the same `Nats-Msg-Id` is stored once.
Arca's side is the read-back E3 and E9 test: every read of one `opId` returns the same journaled outcome.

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
  - **Verified:** a smaller hard limit the host enforces and the host's charge under it. A falling working-set
    estimate is **not** verification. The estimate is `memory.current` less `inactive_file`, and pages moving to the
    inactive file list lower it while the host's charge stays where it was: with `memory.current` steady at 2 GiB,
    256 MiB of file pages moving to `inactive_file` lowers the estimate by 256 MiB and frees nothing. A guest that
    does not cooperate could look as if it had reached its target that way. The old reservation therefore stays
    until **all three** hold: (1) the smaller `memory.max`, the new reservation plus the fixed VMM overhead, has
    been written and read back; (2) the host-observed `memory.current` is at or below that new hard limit; (3) the
    transition is synced to the local journal. Only then, and once the resize's watch has confirmed (the resize
    protocol below), can the freed amount be credited to any other replica. The kernel writes the smaller
    `memory.max` only once `memory.current` is already under it, because a hard limit written below the current
    charge makes the host reclaim and then OOM-kill the VMM
    ([cgroup v2 memory interface](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)).
  If the charge has not come under the new limit within `balloonSettleSeconds` (proposed 30 s), the resize is
  reported as not reached, the previous reservation and the previous `memory.max` stay, and the target is set back
  near the size actually reached, as Firecracker's documentation advises after a stalled inflation. That target stays
  inside the reservation the replica already holds; moving it never grows the reservation.
- **The hard limit includes the VMM.** Each microVM's `memory.max` is its reservation plus a fixed VMM overhead
  allowance, with `memory.high` below it. A guest that takes memory back past its reservation, through
  `deflate_on_oom` or a driver that does not cooperate, first meets `memory.high`. That reclaim is visible to the
  host as PSI. The kernel **never raises a reservation on its own** in answer: growth is a resize like any other,
  called by the supervisor inside the band or approved on the owner's card, and it passes the same reservation
  checks (§8.2). If a balloon target has to move back toward the guest's current charge to spare the guest an OOM,
  it moves only within the reservation already held. Past `memory.max` the host's OOM killer ends that VM alone, the
  containment Firecracker's documentation recommends, so the overrun never reaches the replica the memory was
  credited to. `deflate_on_oom` is also partial: it covers page allocations by guest processes, not the guest
  kernel's own allocations such as caches, not requests larger than what the balloon holds, and not allocations the
  guest's memory manager refuses. It is a mitigation, not a guarantee.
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
  tenant's caps and the node's budget share before the write. A resize down releases capacity only through the
  resize protocol below: the smaller hard limit applied and read back, the container's or VMM's `memory.current`
  under it, the transition journaled, and the watch confirmed. Under the default `limits.memory.enforce` of `hard`,
  Incus applies `limits.memory` as the container cgroup's hard limit, so the same rule holds: the lower value is
  written only once the charge is under it.
- **Hard invariant: no shrink under live KV.** The guard covers every **KV-capable** replica: one with a GPU attached,
  or whose template the owner's card marks as an inference engine. The host decides this from its own instance and
  template configuration, never from anything the guest or the engine reports, and a replica it cannot classify
  counts as KV-capable. For a KV-capable replica whose `kv_cache_usage_pct` is missing or above 0, the kernel refuses
  balloon inflation, any lower `memory.high` or `memory.max`, any lower `limits.memory`, and any VRAM change. Because
  KV occupancy is missing today (§5), this refuses every in-place shrink of a KV-capable replica: it gets smaller only
  by draining it and removing it (Phase 2). This prevents eviction cliffs and OOM mid-generation. A replica the host
  verifies is **not** KV-capable, such as a CPU-only stateful R2 microVM or a CPU gateway, has no KV occupancy to
  protect: the signal is not applicable rather than missing (§5), and it shrinks through the balloon or cgroup limits
  as above.

**The resize protocol.** A `resize` changes the limits of one running member, so it leaves no clone to find after a
crash and must journal everything a revert needs. It follows the operation rules of §7.3.5 with these steps:

1. **Journal first.** Holding the write gate, the kernel runs the checks of §8.2, then journals the `opId`, the target
   member, its `prior_limits`, its `desired_limits` and its `revert_reservation`, synced, before it writes any live
   setting. The limits cover every setting the resize touches: `cpu.max`, `memory.high`, `memory.max` and the balloon
   target for a microVM, `limits.cpu` and `limits.memory` for a container.
2. **Hold the larger size.** From that entry until the operation closes, the member holds the larger of its prior and
   desired sizes in tenant usage and in its node's budget share. A grow reserves the desired size before any write. A
   shrink keeps the prior size as its `revert_reservation`, so no other replica can claim the capacity a late revert
   needs.
3. **Write in a safe order, and read back.** Firecracker's `amount_mib` is the memory the balloon holds, taken from
   the guest: on a 4096 MiB VM, moving the guest from 3072 to 2048 MiB raises `amount_mib` from 1024 to 2048. A grow
   raises `memory.max` and `memory.high` (or `limits.memory`) first, then deflates the balloon by lowering
   `amount_mib`, then raises `cpu.max` or `limits.cpu`. A shrink inflates the balloon by raising `amount_mib` first,
   lowers `memory.high` and `memory.max` (or `limits.memory`) only once the host charge (`memory.current`) is at or
   below the new hard limit, and lowers `cpu.max` or `limits.cpu` last. A charge that is not under the new value within
   `balloonSettleSeconds` leaves the shrink not reached: it closes as `abandoned` with no hard or CPU limit lowered, its
   reservation unchanged and the balloon target set back as above, inside the reservation held. Every write is read
   back, and the kernel journals the operation as `applied` once every setting reads as desired.
4. **Watch and revert.** The 60 s watch starts at `applied`. On degradation the kernel first journals the operation
   as `reverting`, synced, with its `opId`, target member, `prior_limits` and `revert_reservation`, and only then
   issues the first reverse write. It restores `prior_limits` in point 3's order for the opposite direction: a
   reverted shrink grows back (`memory.max` and `memory.high` raised, balloon deflated, CPU raised), a reverted grow
   shrinks back (balloon inflated, memory limits lowered once the charge fits, CPU last). It stays within the
   reservation it already holds, reads every setting back and journals the revert, which counts for the backoff. A
   revert that cannot restore a setting freezes the group (`GroupFrozen`) with the larger size still reserved.
   **A KV-capable member is never shrunk back:** lowering memory a grow raised is a shrink the guard above refuses.
   When the revert of a KV-capable member's memory grow, or its rollback at restart (point 6), would lower a memory
   setting the grow already raised, the kernel keeps every such setting and its reservation, restores CPU if CPU
   grew, journals the operation `revert_blocked_kv` and freezes the group for the owner's review.
5. **Release.** When the watch confirms a shrink whose verified figures above are journaled, one journal entry
   confirms the operation and releases the freed delta; only then is it available to another replica. When it
   confirms a grow, the desired size becomes the member's reservation in the same way.
6. **Restart recovery.** On boot, before it accepts any call, the kernel reads every setting of each open resize back
   from the host (`cpu.max`, `memory.high` and `memory.max`, the balloon target through `GET /balloon`, Incus
   `limits.cpu` and `limits.memory`) and compares it with the journaled `prior_limits` and `desired_limits`. An
   operation not yet journaled as `applied` is rolled back to `prior_limits`, whichever of its writes landed, and
   closed as `abandoned`, unless point 4's rule keeps a KV-capable member's raised memory; that includes a crash right
   after the first live CPU or memory write. An `applied` operation whose watch was open gets a fresh full watch with
   its reservation unchanged: since `reverting` is synced first, no reverse write can have been issued. An operation
   journaled as `reverting` is never watched again: the kernel completes the restoration idempotently, in point 4's
   order and whichever reverse writes landed, with the larger size still reserved. A setting that cannot be read back,
   an `applied` setting that no longer reads as desired, or a prior memory limit the host charge no longer fits under,
   freezes the group with the larger size still reserved.

## 8. Proposed Arca Kernel Surface

### 8.1 Current state vs proposed

| Capability | Current state at `1dbe27fd` | Proposed |
|---|---|---|
| Tenant ceiling | `tenant_caps_set` binds `previous` and `changes`, checks usage, capacity and address block, attempts to restore on failure and reports a failed restoration (`crates/arca/src/tenants.rs:1138-1273`, `crates/arca/src/tenants.rs:1618-1664`). Usage sums service records only (`crates/arca/src/tenants.rs:566-583`). Terminal approval is accepted. | Add `TenantCapsSet` to `passkey_only()` (`crates/arca-approval/src/statement.rs:167-170`). Usage also counts clones, Firecracker jails and open reservations. A card fits when the tenant's unaffected usage plus the group's prospective usage on the node fits the caps, and each step re-checks its delta under the write gate. A later cap cut clamps the effective maximum and is reported. |
| Per-service limits | `service_reconfigure` takes CPU and memory from the current template and restarts once (`crates/arca/src/service_reconfigure.rs:390-420`, `crates/arca/src/service_reconfigure.rs:911-941`) | A card-bound `limits` band, checked on effective limits. Live apply without a restart for CPU and memory only, through the journaled resize protocol. Tier 1 moves inside the band. |
| Replica set | `arca.group`: `mode` `active` only, one service per distinct node, `apply` does nothing (`crates/arca/src/group/mod.rs:33-163`) | `mode: "elastic"` with an `envelope` in the record and in its digest. Clones recorded under the group entry. `group_scale`. |
| Clone primitive | Runner class snapshots, reflink `JailRestore`, `/snapshot/load` (`crates/arca-runners/src/firecracker/mod.rs:679-810`, `crates/arca-fc-helper/src/lib.rs:854-882`) | Service replica classes, with secrets after the restore over vsock |
| Host limits | Jailer cgroup v2 per jail; workspace `memory.max` 5 GiB; no `cpu.max` (`crates/arca-fc-helper/src/lib.rs:955-964`, `crates/arca-fc-helper/src/lib.rs:997-1006`) | Per-replica `cpu.max`, `memory.high` and `memory.max`; `cpu` controller enabled; balloon for stateful VMs |
| Pressure | Host-wide PSI; alert at 25 (`crates/arca-metrics/src/procfs.rs:134-141`, `crates/arca-alerts/src/eval.rs:152`) | Per-replica cgroup `memory.pressure` and working-set ratio as `node_cross_checked` signals |
| Health and drain | TCP-only probe, or an HTTP 2xx probe on the template's path; neither expresses a drain (`crates/arca/src/service_update.rs:80-116`, `crates/arca/src/service_update.rs:119-174`, `crates/arca/src/group/mod.rs:562-595`) | Kernel lifecycle record the router reads; `group_status` reports `draining` and `drained`; no `service-down` alert while draining |
| Rollback | `service_update` health window and rollback; deploy provisional window (`crates/arca/src/service_update.rs:1637-1699`, `crates/arca/src/tenants.rs:216-238`) | Each step journaled before its first effect; startup deadline; a 60 s watch from publication; revert with a full drain; a scale-in victim kept, reserved, until its watch confirms; a resize journaled with its prior limits and revert reservation; restart recovery; revert backoff; `GroupFrozen` when a revert fails or after three consecutive reverts |
| Witness | Signed epoch leases and `arca witness` CLI; no promotion path consumes a lease yet (`crates/arca-witness/src/store.rs:241-267`, `crates/arca/src/cmd_witness.rs:13-14`) | Required only for single-writer topology changes, once promotion consumes leases |

### 8.2 Schema extensions

**`arca.group` record.** A new `Mode::Elastic` and an optional `envelope`. The record keeps
`deny_unknown_fields`, so a peer on an older build cannot read an elastic record, and its `group_status` reports the
group not formed rather than misreading it. The digest adds `envelope` **only when it is present**, so the digests of
existing `active` groups do not change.

```json
{
  "id": "grp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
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
    "priorMembers": ["node-a-id", "node-b-id"],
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

An elastic group's `id` is `grp_` and 64 lowercase hex digits, derived from its first card below. Slice E2 widens
`group_id`, `^grp_[0-9a-f]{32}$` today (`crates/arca-api/src/verbs.rs:6650-6652`), wherever the `group_create`,
`group_remove` and `group_status` schemas use it (`crates/arca-api/src/verbs.rs:6670-6757`), and the new
`group_retire` takes the same: an elastic group's `id` matches `^grp_[0-9a-f]{64}$`, an `active` group's keeps
`^grp_[0-9a-f]{32}$`, and each mode refuses an `id` of the other length.

The coordinator's member service is the protected anchor. `autonomy` is `"observe"` (Tier 0) or `"envelope"`
(Tier 1). `elasticMode` is `"horizontal"` or `"verticalOnly"` (§7.3.1). `maxStep` records the contract's normal
step, and `group_create` refuses any value other than 1; `surgeMaxStep` bounds a surge batch and is the only step
size a card can change.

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
that only grows, and `priorMembers`, the node ids of the roster the change starts from. Both are in the digest, so
every card of one change binds the same old roster. Arca's canonical encoding writes every JSON number as an IEEE-754
double, where integers above `2^53` collide (`crates/arca-kernel/src/canon.rs:395-397`), so `group_create` and
`group_retire` refuse an `allowanceEpoch` that is not an exact JSON integer in `1..=9007199254740991` (`2^53 - 1`).
Every other integer of the envelope is likewise an exact integer bounded far inside that range, so two distinct
values never canonicalize to the same bytes. The group's first card omits `priorMembers`; every later card
carries it, equal to the nodes of `members` when the roster does not change. Every node, fresh, live or tombstoned,
refuses a card that carries `priorMembers` unless it names 2 to 16 distinct node ids, the bounds `members` meets
(`crates/arca/src/group/mod.rs:106-113`): an empty list, one node or a repeated id is no roster the group has held,
and an empty one would leave points 2 and 3 nothing to read. A node that holds a record of the group
refuses a card with a new digest whose `priorMembers` is missing or is not exactly the node ids of that record's
`members`; a `group_create` it accepts names it in both lists, and a `group_retire` names it in `priorMembers` and not
in `members`. A node that holds neither a record nor a tombstone of the group accepts only a `group_create`: the
group's first card, without `priorMembers`, or a join that names it in `members` and not in `priorMembers`. A node
that holds only the tombstone of an earlier departure knows the group has a history, so it refuses every card without
`priorMembers` and accepts only such a join, at an `allowanceEpoch` above its tombstone's. An elastic group's first
card does not choose its `id`: it is `grp_` and the SHA-256 (`crates/arca-kernel/src/canon.rs:46-48`), as 64
lowercase hex digits (`crates/arca-kernel/src/canon.rs:54-56`), of the canonical encoding of only the fields every
member holds alike: `name`, under which peers read the group (`crates/arca/src/group/mod.rs:538-542`), `mode`,
`members`, sorted by node (`crates/arca/src/group/mod.rs:105`) with each member's own node-local tenant and service,
`coordinator`, and the envelope with its `allowanceEpoch`. The call's outer `tenant` is the receiving node's local id
(`crates/arca/src/group/mod.rs:165-174`, `docs/OPERATING.md:2815-2821`), so it never enters the hash. Every node
refuses a first card whose `id` differs. Later cards keep it; a non-elastic group keeps its shipped nonce
(`crates/arca/src/group/mod.rs:311-313`). Two first cards that differ, in coordinator or in roster, overlapping or
disjoint, are therefore two groups, each bound to its own card's ceiling, and a node holds at most one group of a
name within its own tenant namespace (`crates/arca/src/group/mod.rs:183-188`, `crates/arca/src/group/mod.rs:303-306`).
A first card that a member
refuses for that reason never activates, and its nodes keep their declared members alone (point 5). Either joining node
is admitted by points 2 and 3, once every node of `priorMembers` has retired into the change, not by point 6, whose
activation check binds only a node that holds a live record. A node keeps the allowance it has been **granted** apart
from the one it may **spend**, and both apart from what it **holds**:

- **Held count.** Everything the node could still be running for the group: its declared member, its active clones,
  its draining clones (a scale-in victim waiting for its watch included) and the replicas of every open operation.
  A replica moving from pending to active is one replica, counted once. The **held rate** is the held count times the
  node's approved rate (below).
- **Ceiling.** `max(held count, spendable maximum)`: the most the node can reach without another card. Every room
  check below sums ceilings, never spendable maxima alone, because a node tightened to 2 that still drains two
  clones holds 4.
- **Floor.** What a staying node serves at least, for a given card, without another card. Confirmed counts the
  declared member and the clones whose watch has confirmed. A node that has spent this change's card, matched by
  `allowanceEpoch` and digest, or that commits it under its write gate, takes no scale-in until it activates the
  change (point 5), so its floor is its confirmed count. On any earlier card, even one it has yet to activate, its
  floor is `min(confirmed, perNode.min)`: once it activates, a scale-in stops at `perNode.min`, and a revert removes
  only an unconfirmed clone. Every floor check below sums floors, never confirmed counts alone, because a node still
  on its old card may take a scale-in that its stale peer view allows.
- **Retirement.** Each node **retires** into every envelope it spends: once, under that envelope, it has no open
  operation and no draining clone, and its held count and held rate are at or below the envelope's maximum and share
  for it (0 and `$0` for a node the envelope removes), it journals the retirement with the envelope's
  `allowanceEpoch` and digest and reports it in `group_status`. A node the card does not lower retires as soon as it
  has no open operation. From then on it cannot rise above that maximum without another card, so the retirement
  stays true. It vouches only for that envelope: one made under an earlier change never releases room for a later
  one.

1. **Tighten at once.** A card that lowers the node's allowance or share takes effect when it is spent. Clones above
   the new maximum are drained under that card, those whose watch has not confirmed first, as the owner's action
   rather than an autonomous step, and the node refuses every scale-out until they are gone and it has retired. A
   raised rate is checked before any node spends the card, against the most each repriced node can reach on its
   current card, its ceiling (Budget, below).
2. **Release only what is retired.** Room passes to another node only against counts and shares that are retired: by
   admitting a joining node's declared member, or by activating a raised allowance or share. A node of `priorMembers`
   spends its card as soon as every node of `priorMembers` has activated the change before it and, unless the node is
   that change's coordinator, it reads the coordinator holding this card (point 6), so that it can tighten and retire
   under it. A joining node, one not in `priorMembers`, refuses its card until every node of **`priorMembers`** reports
   its retirement into this change's envelope, matched by `allowanceEpoch` and digest, or, for a node that left, its
   tombstone (point 4); it never waits on another joining node. A node **activates** the change once it reads every node
   of `priorMembers` and of `members` the same way, every node of `members` serving at least the card's `perNode.min`
   and all of them together at least its `minReplicas`, counting declared members and clones whose watch has confirmed.
   It journals the activation whether or not the card raised anything. `group_status` reports the last change each node
   has activated, and a node that has activated this change counts as retired into it, since no later change can raise
   it before every node has activated this one (point 6). An unreadable node, an older epoch, or a missing or mismatched
   retirement releases nothing: the joining member is refused, or the raised allowance and share keep their old values.
   Activation is not a scale step and cannot happen during a partition.
3. **Join inside the room left.** A joining node refuses its card unless point 2 holds and the ceilings of the nodes
   of `priorMembers`, read when it evaluates the card, plus one per joining member stay within `maxReplicas`, and
   their rate ceilings, `max(held rate, spendable share)`, plus each joining node's `perNode.min × replicaUsdPerHour`
   stay within `budget.maxHourlyUsd`. The joining node runs these checks once point 2 finds every node of
   `priorMembers` retired into this change's envelope, never when an incumbent spends the card: the incumbents spend
   it first so that they can tighten and retire. Every node of `priorMembers` must be readable, or the card fails
   closed. A joining node's spendable maximum is its declared member alone until activation.
4. **Leave through retirement.** A node leaves through its own `group_retire` card, a proposed verb that is
   passkey-only like `group_create` and carries the successor envelope's `allowanceEpoch` and digest, so the leaving
   node's retirement and tombstone are bound to that change. Plain `group_remove` binds only the current record's
   `id` and digest (`crates/arca/src/group/mod.rs:295-298`) and is refused for an elastic group. The card drains and
   removes the node's clones and withdraws its declared member, each under point 5. Its entry stays, as `leaving`, until
   it has retired to 0; it then keeps a tombstone with that retirement for peers to read. Until the remaining members
   have read it, the departed node's count and share stay counted at its last ceiling and pass to no one. A departed
   node that cannot be read releases nothing: the remaining members keep their old allowances and the group runs at its
   old size, which is safe and only cannot grow.
5. **Keep the serving floor.** Until a node has activated the change it holds, it takes no scale-in, and the prior
   `minReplicas` binds its drains and withdrawals; a raised `minReplicas` or `perNode.min` binds only once it is served
   (point 2). Before activation a node spends no more than both envelopes allow: the lower of its two allowances and
   of its two shares at the card's rate, and takes a step only where the record it held and the card are both
   `horizontal` with `autonomy` `"envelope"`. A member's **reach** is the most it can serve before activation. A
   joining node, every member of the group's first card included, reaches 1, its declared member (point 3). A staying
   node, one in both `priorMembers` and `members`, reaches that lower spendable maximum where both envelopes allow a
   step, and otherwise `min(floor, spendable maximum under the card)`, the service it already protects. A card that
   starts a change is refused unless every member reaches the card's `perNode.min` and the reaches sum to at least
   its `minReplicas`, each staying node read live and an unreadable one refusing the card, so activation never waits
   on a scale-out the envelopes forbid. A card that adds members, the first included, therefore carries `perNode.min`
   1, and the owner raises it in a later change. A card that lowers the spendable maximum of a staying node is also
   refused unless the staying nodes' `min(floor, spendable maximum under the card)`, read live from each, sum to at
   least the prior `minReplicas`, so the drains of point 1 never take the staying nodes below it. A leaving node
   withdraws a serving replica, clone or declared member, only once it reads every staying node on this change's
   `allowanceEpoch` and digest, and those nodes alone serve at least the prior `minReplicas`, counting declared members
   and clones whose watch has confirmed. Until then it keeps serving, and an unreadable staying node lets it withdraw
   nothing. Neither a removal nor a tightening can lower `minReplicas`: the owner lowers it, or widens the room, in an
   earlier change.
6. **One change at a time.** A card with a new digest starts a new change: it must carry a higher `allowanceEpoch`
   and bind the roster as above, and a node refuses it until every node of `priorMembers` reports that it has
   **activated** the change this node holds, matched by its `allowanceEpoch` and digest, and prices a node whose rate
   the card raises only from a response that already reports that activation (Budget, below). An unreadable node of
   `priorMembers` refuses the card, and a member that change removed left its tombstone before it activated. The
   **coordinator** named by the record this node holds spends the card first, under its single write gate; it then
   holds the new change, so it refuses every other new digest until that change activates, and commits one successor
   per change. Every other node of `priorMembers`, staying or leaving, refuses the card until it reads that
   coordinator holding the card's `allowanceEpoch` and digest, in its record, its `leaving` entry or its tombstone,
   and an unreadable coordinator refuses it. Of two successors signed against one change, only the one the
   coordinator commits can commit anywhere. A coordinator that leaves commits its `group_retire` first and withdraws
   nothing until the staying nodes hold the card (point 5). The other nodes then spend it in any order, each reading
   the coordinator holding it and every node of `priorMembers` reporting the change before as the last it activated,
   which a node that has spent the new card keeps reporting until the new one activates, a leaving node in its
   tombstone too. A member of the group's first card likewise refuses it until it reads the card's coordinator
   holding it. A card with the node's current digest, the same record signed again, starts nothing, waits on no peer
   and is accepted, as the shipped card keeps `generation` when the digest is unchanged
   (`crates/arca/src/group/mod.rs:462-464`); it is how the owner clears a freeze (§7.3.5) while a change is open. A
   card whose `members` both drop a node of `priorMembers` and add one outside it is refused: a change only adds nodes
   or only removes them, and a replacement is two changes. A change that cannot activate, such as one waiting on a
   node that stays unreadable or on a scale-out the host cannot yet place, holds every later card while the group keeps
   its prior minimum and runs inside the allowances it can spend. This RFC adds no way to forget a node that may still
   hold replicas.

So `4 + 4 → 2 + 2 + 2 + 2` never passes through 10, whether the owner signs it as one change or as tighten-then-join:
C and D are admitted only after A and B have both retired to 2 under the envelope that adds them. A coordinates in
every example below. **Join mid-drain:** take A tightened to 2 while two of its clones still drain, and B readable at
4 because it has not spent its card yet. Spendable maxima read `2 + 4 + 1 + 1 = 8`, but the replicas held would be
`4 + 4 + 1 + 1 = 10`. Neither A nor B has retired, so the join card is refused. Once both have, it reads
`2 + 2 + 1 + 1 = 6`, and C and D activate their allowances of 2 only when all four nodes report retirement into the
envelope: `2 + 2 + 2 + 2 = 8`. A partition that hides B before it retires keeps C and D out, and A and B alone stay
within their ceilings of 4 each. **Removal with an unreadable holder:** for `2 + 2 + 2 + 2 → 4 + 4`, A and B rise to
4 only after reading C's and D's tombstones at 0. While C cannot be read, A and B stay at 2, and C's replica and
budget shares pass to no one. **Joins read the old roster only:** for `{A, B} → {A, B, C, D}`, C reads A and B and
joins before D does. **Replacement:** a single card for `{A, B, E} → {A, B, C}` is refused. Removing E first,
`members` holds no node that has yet to join, so A and B see every member, scale out to `minReplicas` if they must,
and E then withdraws and leaves its tombstone; adding C first, C reads A, B and E and joins, and E leaves in the next
change. Nothing waits in a cycle. If E stays unreadable after the card removing it, that change never activates, so
A and B refuse the card adding C, and C, whose `priorMembers` would hold A and B alone, is never admitted beside E's
replicas. **Tightening for a join:** with `minReplicas` and `maxReplicas` 4 and A and B each serving 2 at `2..2`, a
card moving to A, B, C and D at 1 each reads `min(floor, spendable maximum under the card)` as `1 + 1 = 2` and is
refused before either drains; the owner first raises `maxReplicas` or lowers `minReplicas` in a change of its own.
With `minReplicas` 2 and A and B at `1..2`, the same move reads `1 + 1 = 2` and passes: A and B drain to 1 each,
`4 → 3 → 2`, and C and D join. Their room check runs once A and B have retired at 1 and reads `1 + 1 + 1 + 1 = 4`;
run when A spends the card, it would read `2 + 2 + 1 + 1 = 6` and refuse the move. **Leaving above the floor:** from
four nodes at `1..2` with `minReplicas` 4 to A and B at `2..4`, the card passes because A and B may already spend 2
each, and C and D keep serving until A and B each serve two confirmed replicas. **Slow activation:** with A and B at
`2..3` under `minReplicas` 4, A serving 2 and B 3, both retired into the current change and only A activated, A
refuses a card that lowers it to 1 while C and D join until B activates; B, still on the earlier card, then counts
at `min(3, 2) = 2`, so `1 + 2 = 3` refuses it again, because B may now scale in to 2. B cannot spend it first while
A coordinates; were B the coordinator, B would commit first, keeping its 3, and A would then pass at `1 + 3 = 4`.
**Two successors:** from A and B each serving 2 at `2..2` under `minReplicas` 3, with `$2`/h shares at `$1`/h, two
cards add C at `1..2` under `maxReplicas` 6: X at epoch N+1 gives A, B and C shares of `$1`, `$2` and `$1`, and Y at
N+2 gives `$2`, `$1` and `$1`. Each alone keeps `1 + 2` or `2 + 1` serving, but spending X on A and Y on B would
drain both to 1. B refuses both until A holds one; once A commits X, A and B refuse Y, and B spends X. **Returning
node:** after C and D leave `{A, B, C, D}` and A and B grow to 2 each under `maxReplicas` 4, a higher-epoch card for
the same group that names only C and D and omits `priorMembers` would put `2 + 2 + 1 + 1 = 6` under a ceiling of 4.
C and D refuse it because they hold tombstones, and return only through a join at a higher epoch, which A and B
spend and retire into first. **Reach:** from A, B and E serving 1 each under `minReplicas` 3, a card removing E at
`2..2` passes when both envelopes are `horizontal` with `autonomy` `"envelope"`, since A and B reach 2 each, and is
refused before any node commits when either is `verticalOnly` or `"observe"`, since they then reach only the 1 they
serve. From A and B serving 1 each at `1..2`, a card adding C under `minReplicas` 6 at `2..2` is refused, as C
reaches only its declared member (`2 + 2 + 1 = 5`). The owner instead adds C at `1..2` under `minReplicas` 3, which
activates with three serving, then raises the minimum to 6 at `2..2` in place: each node reaches 2 and scales out
under the new epoch while the minimum of 3 binds, and the change activates once all three serve two confirmed
replicas. Likewise the group's first card on A and B passes at `1..2` with `minReplicas` 2 and is refused at `2..2`
with `minReplicas` 4.
Budget shares are allowances too and follow the same rules. A card whose `allowanceEpoch` is lower than the node's
current one is refused.

**Tenant caps.** Tenant caps are per node, so a card is checked against the caps on its own node, as one
prospective total through the existing `caps_exceeded` (`crates/arca/src/tenants.rs:566-667`):

`unaffected usage + prospective group usage ≤ caps`

- **Unaffected usage** is the tenant's current `used` less everything this group holds on the node: its declared
  member, every clone (active, draining or pending) and every open reservation of the group. Each is taken out once,
  so nothing the group already holds is counted again. `used` already takes an instance to leave out
  (`crates/arca/src/tenants.rs:566-583`); here it leaves out the group's whole set.
- **Prospective group usage** is what the node may hold under the card. In CPU and memory, each replica the node
  holds counts at `max(its reservation, slot) + VMM overhead`, and each of the `max(0, perNode.max − held count)`
  further slots at `slot + VMM overhead`. The slot is the card's `max(replica, band ceiling)`; a held replica's
  reservation is what it holds now, for an open resize the larger of its prior and desired sizes; the VMM overhead is
  the fixed per-jail allowance for a Firecracker replica and 0 for a container. A held replica is never priced at a
  smaller successor slot: a band cut frees nothing until a resize has verified it. The sum adds
  `max(held count, perNode.max)` instances and as many root disks at the replica's root size, and the declared
  member's own `data` volume exactly as its record declares it (the record's `data` field,
  `crates/arca/src/service.rs:462`, of type `Data`, `crates/arca/src/service.rs:124-132`), so a `verticalOnly` member
  with a data volume keeps its storage charge.

Take one declared member and three clones at 2 GiB on a tenant capped at 8 GiB, with `perNode.max` 4 and a 2 GiB band
ceiling, as containers. Unaffected usage is `8 − 8 = 0` GiB and prospective usage is `4 × 2 = 8` GiB, so a card that
changes only the rates fits at the cap; subtracting the declared member alone would have read `6 + 8 = 14` GiB and
refused an envelope that already fits. As Firecracker replicas the same sum carries each jail's VMM overhead in both
the usage it takes out and the usage it adds, so the card fits exactly when the caps already hold the four jails.
A band cut is priced against what is held: a member in an open shrink watch (2 GiB now, `revert_reservation` 4 GiB)
and a clone at 4 GiB under an 8 GiB cap, with a card that cuts the band ceiling to 2 GiB and raises `perNode.max` to
4, read `4 + 4 + 2 × 2 = 12` GiB, so the card is refused until both have shrunk and their watches have confirmed.

Today `used` sums service records only (§3), and clones are recorded under the group entry. The slice that creates
clones extends it:

- Each clone counts at its current size.
- A Firecracker jail counts as a virtual machine, with its vCPUs, its memory reservation plus VMM overhead and its root
  file's full logical size. Jails are not Incus instances, so Incus project limits never see them, and this sum is the
  only tenant bound on them. Incus `limits.*` still backs container clones as a second line.
- Every open operation's reservation counts until the operation closes. When a pending clone becomes active, its
  reservation becomes the clone's own usage in the same journal entry, so it is never counted twice.

Every `group_scale` step and every resize re-checks its delta against the **current** caps with `caps_exceeded` while
it holds the kernel write gate, and journals its reservation, for a surge batch every sub-reservation, before it
releases the gate and before it creates or resizes anything. A cap cut, or a
service created since the card, is therefore seen at the step.

**Budget.** The kernel reads no price list. The card carries the group's `budget.maxHourlyUsd` and, for each node, the
approved hourly rate of one replica at the band ceiling (`replicaUsdPerHour`, so a resize inside the band never needs a
new price) and that node's share (`maxHourlyUsd`). The card is refused unless the shares sum to at most the group's
ceiling and each node's `perNode.min × replicaUsdPerHour` fits its share. Each kernel refuses any step after which its
node's held rate, its active, draining and pending replicas times its rate, would pass its share. A node's spendable
maximum is thus the lesser of its activated allowance and `floor(share ÷ rate)`, and the card shows it. Take a `$4`/h
ceiling split `$2`/h per node, with replicas at `$1.25`/h: each node holds one replica, because a second would cost
`$2.50`/h on that node. Replica counts alone would have let a fourth `$1.25`/h replica in under spare replica slots. The
supervisor still enforces the fleet-wide ceiling across nodes with its live prices.

A card never prices what a node holds, or may still reach on its current card, past an approved share. A card that
raises the `replicaUsdPerHour` of a node of `priorMembers` is refused on every node of `priorMembers`, the coordinator
before the first spend included, unless for each node whose rate rises the new rate times its **ceiling**,
`max(held count, spendable maximum)` read live from that node, fits both its new share and the share it may spend now,
since a raised share waits for activation; an unreadable repriced node refuses the card. The ceiling comes from the
same `group_status` response that already reports, as that node's last activated change, the change before this card
by `allowanceEpoch` and digest, or from a later one, never from an earlier read joined to a later activation report.
The held count alone is not enough: within the peer-view interval of §7.3.2 the node may still take a legal `+1` on its
current card, and once that clone confirms it can neither spend the card nor scale in while its fresh view shows a peer
on the new epoch, so the change could never activate. Nor is a ceiling read before that activation, when the node still
spends the lower of its two allowances (point 5): activation can raise it before the card commits. A lowered share or
allowance needs no such check: at an unchanged rate the node already fits its old share, and what it gives up passes to
no one until it retires (point 1 above). Take shares of `$4`/h and `$1`/h under a `$5`/h ceiling, with A holding four
replicas and B one at `$1`/h: raising only A's rate to `$2`/h keeps the shares at `$5` and both minimums fit, but A's
ceiling of at least 4 would cost `$8`/h against its `$4`/h share and the group `$9`/h, so the card is refused; the owner
first lowers the allowance and lets A retire. Likewise, with A and B each serving 1 at `1..2` under `$2`/h shares and a
`$4`/h ceiling, a card raising B's rate from `$1`/h to `$2`/h is refused before A commits, since B's ceiling is 2 and
`2 × $2 = $4`. Once a card lowering `perNode.max` to 1 has activated, B's ceiling is 1, the raise reads `1 × $2 = $2`
and passes, and B has no old-card `+1` left to take. Had the change before instead raised `perNode.max` from 1 to 2,
with B retired into it but not yet activated, B would read a ceiling of 1 until it activates; A prices B only from a
response showing that activation, reads 2 and refuses. Because `GroupCreate` is already passkey-only, every envelope
change, rates and shares included, needs the passkey with no new approval path.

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
- A `step` needs `elasticMode` `"horizontal"`, and before the node activates the change it holds, the record it held
  before that change must be `horizontal` with `autonomy` `"envelope"` too (point 5 above). A `resize` stays inside
  `band`, names its target member, and a `resize` that lowers memory on a KV-capable replica meets the guard of §7.4.
- The `step` is legal for its `gear` by the table of §7.3.5, whatever the record holds: `-1` or `+1` in `"normal"`,
  and `+1` to `surgeMaxStep` in `"surge"`, which refuses every `step ≤ 0`. A surge `step` above 1 runs as one batch
  (§7.3.5).
- For a scale-in, after the step the node keeps at least `perNode.min` replicas serving; for a scale-out, its held
  count, draining replicas and open operations included, stays at or below its spendable maximum.
- The node's held rate after the step (active, draining and pending replicas, times its approved rate) stays within
  its budget share.
- The delta fits the tenant's current caps, with clones and reservations counted, checked under the write gate.
- For a scale-out, the host's own PSI and free memory can hold the new replica.
- The `victim` is a clone, past `minReplicaUptimeSeconds` and not draining, and a scale-in names exactly one.
- The peer view is fresh and shows every member readable, on the same `allowanceEpoch` and not frozen. For a
  scale-in, no member's last step falls within `scaleInCooldownSeconds` (§7.3.2), every member serves at least
  `perNode.min`, so the group still serves `minReplicas` after the step, and the node has activated the change it
  holds (point 5 above).
- No revert backoff in the step's direction is running, and the group is not frozen.

`traceId` ties the step to the supervisor's audit trace. Deduplication is by `opId`: every retry of one intended step
reuses it, just as the supervisor's `Nats-Msg-Id` deduplicates on its own stream. The supervisor reads an operation's
state (`reserved`, `published` or for a resize `applied` and `reverting`, `confirmed`, `reverted`,
`revert_blocked_kv`, `abandoned`, and per replica for a surge batch) by calling again with the same `opId`, or through
`group_status`.

**`replica_signals`** (new verb, read-only, Viewer scope). It returns each local replica's `node_cross_checked`
signals with source, replica and measurement time, and names each missing signal with its reason.

**`service_reconfigure`.** It gains an optional `limits` argument. For a member of an elastic group it refuses any
call whose **effective** limits fall outside the envelope's `band`: the `limits` argument when given, and otherwise
the limits it renders from the member's current template, so a call that omits `limits` cannot carry a template
already outside the band. The band widens only through a `group_create` card, which is passkey-only, so a terminal or
session approval can never take an elastic member past what the owner approved with a passkey. Inside the band, a
change that touches only CPU and memory limits is applied live through the resize protocol of §7.4, with no restart.
Tier 1 applies the same change through `group_scale`, with a `resize` object (`member`, `cpu`, `memory`) in place of
`step` and its own `opId`.

**Ownership.** Today the group plugin declares no Incus effects and owns no Incus objects
(`docs/OWNERSHIP.md:1821-1829`). Elastic clones are Incus instances or Firecracker jails, so the slice that creates
them adds an ownership rule, a replica mark under the group entry and that rule's write tests.

### 8.3 Implementation slices

| Slice | Change | Verification gate |
|---|---|---|
| **E0** | This RFC | Citations resolve at `dev`; Mermaid parses; no Rust change |
| **E1** | Per-replica host signals: cgroup `memory.pressure` `some avg10`, working-set ratio, `cpu.stat` throttling; `replica_signals`, with `kv_cache_usage_pct` and `prefix_cache_hit_ratio` reported missing, and `kv_cache_usage_pct` not applicable on a replica the host verifies is not KV-capable | Fixture tests through the existing `avg10` parser; a stale reading reports missing; no input path from a guest; no signal derived from VRAM bytes or TTFT; not applicable decided from host configuration only |
| **E2** | `arca.group` `Mode::Elastic` and `envelope` in the record, card rows and digest: `elasticMode`, `allowanceEpoch`, per-node allowances, budget shares and rates, `priorMembers`; retirement records and tombstones; the passkey-only `group_retire` card; `group_id` widened to `^grp_[0-9a-f]{64}$` for elastic groups in `group_create`, `group_retire` and `group_status`, `active` groups keeping `^grp_[0-9a-f]{32}$` | Existing `active` digests unchanged; envelope and `priorMembers` change the digest; `group_remove` refused on an elastic group; per-node bounds that do not sum inside `[minReplicas..maxReplicas]` refused; `perNode.min < 1` refused; `maxStep` other than 1 refused; `unaffected usage + prospective group usage` above the local tenant caps refused, VMM overhead counted per jail; **rate-only card at the cap:** one member and three clones at 2 GiB under an 8 GiB cap accepted, never read as `6 + 8 = 14` GiB; **band cut with a count increase:** with a member in an open shrink watch (`revert_reservation` 4 GiB) and a clone at 4 GiB under an 8 GiB cap, a card for a 2 GiB band ceiling at `perNode.max` 4 is refused (`4 + 4 + 2 × 2 = 12` GiB); **rate-only spend:** shares `$4` and `$1` under `$5`, four and one replicas held at `$1`/h, a card raising A's rate to `$2`/h refused, its ceiling of 4 costing `$8`/h, beside the accepted tenant-memory card above; **repricing by ceiling:** with A and B each serving 1 at `1..2` under `$2`/h shares and a `$4`/h ceiling, a card raising B's rate from `$1`/h to `$2`/h refused on A before it commits (`2 × $2 = $4`), and accepted once a card lowering `perNode.max` to 1 has activated (`1 × $2 = $2`); **pricing sample:** with B retired into a change N raising `perNode.max` from 1 to 2 but not activated, that raise refused on A, which prices B only from a response reporting N activated (`2 × $2 = $4`), never from an earlier read of 1; **data-bearing member:** a `verticalOnly` member's data volume counted once in the prospective disk, and refused when it and the allowance pass the disk cap; shares above the group ceiling, or a share below `perNode.min × rate`, refused; `horizontal` refused for a member with a data volume; a lower `allowanceEpoch` refused; **join mid-drain:** a join card refused while A, tightened to 2, still holds 4, and accepted once every existing member has retired into its envelope; **removal with an unreadable holder:** a raised allowance or share stays at its old value while a departed node cannot be read; a join card refused when an existing member is unreadable; a retirement under another envelope's digest releases nothing; **old roster:** for `{A, B} → {A, B, C, D}` C joins before D; **one change at a time:** a single card for `{A, B, E} → {A, B, C}` refused; after a card removing E while E is unreadable, A and B refuse the next card adding C, and C is never admitted beside E's replicas; a card with a new digest refused until every node of `priorMembers` reports it has activated the change the node holds, an unreadable one refusing it, and accepted on B after A has spent it, since A still reports the change before as the last it activated; the current record signed again accepted mid-change and clearing a freeze; **one successor per change:** with A coordinating, A and B each serving 2 at `2..2` under `minReplicas` 3 and two cards adding C at `1..2`, X at N+1 with A and B shares of `$1` and `$2` and Y at N+2 with `$2` and `$1`: B refuses both while A holds neither; once A commits X, A and B refuse Y and B accepts X, and once A commits Y instead, both refuse X; a member refuses a first card until its coordinator holds it; a leaving coordinator commits its `group_retire` first, and the staying nodes accept the card only after reading its `leaving` entry; **roster binding:** on `{A, B, E}` a card adding C with `priorMembers` `{A, B}` refused on A and B, and C never admitted; a card with a new digest and no `priorMembers` refused on a node that holds a record; a first card for `{A, B}` carrying `priorMembers` `{A, B}` refused on both; a `priorMembers` of `[]`, of one node or with a repeated id refused on every node, fresh, live or tombstoned; **first-card id:** on empty A and B, a first card naming B coordinator under the `id` derived from one naming A refused on both, and a first card for C and D under the `id` derived from A and B's refused on C and D, so no `id` ever names four members under a ceiling of two; a first card whose `id` matches its derivation accepted, and its retry keeps that `id`; **tenant-local first card:** with A's local tenant `abcdefgh` and B's `ijklmnop`, each named in `members`, A's card under `tenant` `abcdefgh` and B's under `ijklmnop` derive the same 64-hex `id` and the group forms; **id format:** a 32-hex `id` refused on an elastic card and a 64-hex one on an `active` card, and `group_status` reports the elastic group's 64-hex `id`; **epoch bound:** an `allowanceEpoch` of 0, of 9007199254740992 (`2^53`) or not an integer refused by `group_create` and `group_retire`; a `group_retire` refused on a node named in `members` or absent from `priorMembers`; a `group_create` refused on a node it drops; a join refused on a node that holds a live record or is named in `priorMembers`, and accepted on one holding only an earlier tombstone at an `allowanceEpoch` above it; **returning node:** with C and D tombstoned after leaving `{A, B, C, D}` and A and B at 2 each under `maxReplicas` 4, a higher-epoch card for the same group naming only C and D refused on both, tested separately with `priorMembers` omitted, `[]` and `{A}`, and a join naming all four with `priorMembers` `{A, B}` accepted on C and D once A and B have retired into it; **scoped floor:** a staying node still on an earlier card, activated or not, counts at `min(confirmed, perNode.min)`, and at its confirmed count only once it has spent this change's card; **leaving floor:** a card removing a member refused when the staying nodes' reaches sum below `minReplicas`, or when it lowers `minReplicas`; **reach:** from A, B and E serving 1 each under `minReplicas` 3, a card removing E at `2..2` refused before any node commits when either envelope is `verticalOnly`, and again when either has `autonomy` `"observe"` (`1 + 1 = 2`), and accepted when both are `horizontal` with `"envelope"`; from A and B serving 1 each at `1..2`, a card adding C under `minReplicas` 6 at `2..2` refused before any node commits (`2 + 2 + 1 = 5`); a card adding members with `perNode.min` above 1 refused; the group's first card on A and B accepted at `1..2` with `minReplicas` 2 and refused at `2..2` with `minReplicas` 4; **tightening for a join:** with `minReplicas` and `maxReplicas` 4, A and B serving 2 each at `2..2` and a card moving to A, B, C and D at 1 each, refused (`1 + 1 = 2`); A serving 1 and B serving 3 at a `perNode.min` of 2, with B lowered to 2 while C joins under `minReplicas` 4, refused (`1 + 2 = 3`); with `minReplicas` 2 and A and B at `1..2`, the first move accepted (`1 + 1 = 2`), and C and D admitted only after A and B retire at 1, their room check reading `1 + 1 + 1 + 1 = 4` and never run on A's or B's card; an unreadable staying node refuses a card that lowers one; older peer reads the group not formed |
| **E3** | `group_scale` for container replicas **in dry-run**, with the **room checks** of §8.2: the `opId` journal and duplicates, `elasticMode`, held counts and ceilings, activation and retirement, tenant caps with clones and reservations, budget shares, host room, and the peer view with its degraded refusal; against a fake Incus in tests. The live verb journals the plan and changes nothing; Tier 1 writes stay off | Every room refusal tested; duplicate `opId` returns the first outcome; a degraded peer view refuses both directions; **join mid-drain** and **removal with an unreadable holder** repeated through activation; **mixed-generation partition:** with B stale on the old epoch at 4 and then unreadable, C and D are never admitted, every node refuses steps, and the group's replica total stays at most 8; **serving floor on leave:** four nodes at `1..2` with `minReplicas` 4 moving to A and B at `2..4`, with the supervisor idle and again with A's replacement interrupted before its watch confirms, C and D keep serving and the group never serves fewer than 4; **old roster** of E2 repeated through admission; **replacement:** `{A, B, E} → {A, B, C}` run as remove-then-add and as add-then-remove, with A and B serving below `minReplicas` at the start, completes with no deadlock, and with E unreadable after its removal C is never admitted and the replica total never passes `maxReplicas`; **serving floor:** in the accepted tightening of E2 (`4 → 3 → 2`, then C and D join) and every case above, the confirmed serving count is at least `minReplicas`, the prior one until activation, after every drain, withdrawal and scale-in, including a scale-in that a stale peer view allows on a node still on its old card; a scale-in refused while any member serves below `perNode.min`, and a `+1` from 1 to 2 accepted under a card that raises `perNode.min` from 1 to 3, before it activates; **slow activation:** A and B at `2..3` under `minReplicas` 4, A serving 2 and B 3, both retired into the current change, A activated and B not, with B's peer view of A still fresh: with A coordinating, A refuses a card lowering it to 1 while C and D join until B activates, then refuses it again (`1 + 2 = 3`), and B cannot spend it first; with B coordinating, B commits first and A follows at `1 + 3 = 4`; across every order of A's spend and drain and B's activation and scale-in at least 4 confirmed replicas serve; **two successors:** X and Y of E2 through every order of A's and B's validation, commit and drain, with X or Y reaching A first and B validating before A's write is visible: one card commits on both, the other is refused on every node, and at least 3 confirmed replicas serve; again with A leaving through `group_retire`, which withdraws nothing until the staying nodes hold its card; **stale-view `+1`:** the repricing card of E2 with B taking a `+1` its stale peer view allows on its old card: refused before any node commits while B's ceiling is 2, so no rollout strands, and after the `perNode.max` cut that `+1` is refused and the raise activates; **pricing sample:** the pricing-sample card of E2 through every order of A's reads, B's activation of N, A's commit and B's old-card `+1`: A prices B only from a response reporting N activated, reads a ceiling of 2 and refuses before any node commits, so no order strands the rollout; **returning node** of E2 repeated through admission, the replica total never above `maxReplicas`; **removal by scale-out:** from A, B and E serving 1 each under `minReplicas` 3, both envelopes `horizontal` with `"envelope"`, a card removing E at `2..2`: E withdraws nothing until A and B serve 3, and the change activates only once each serves 2; **raised minimum:** after C joins at `1..2` under `minReplicas` 3, a card raising it to 6 at `2..2` in place: while A, B and C scale out from 1 to 2 under the new epoch, no drain, withdrawal or scale-in takes the group below 3, and with one scale-out held back the change does not activate until all three serve two confirmed replicas; a step before activation refused when the record held before the change is `verticalOnly` or `"observe"`; anchor and declared members never chosen; scale to 0 impossible; no Incus write in dry-run |
| **E4** | Firecracker service replica classes: snapshot before secrets, reflink restore, identity request then settings and secrets over vsock, per-jail `cpu.max`, `memory.high` and `memory.max` with VMM overhead; jails in tenant usage | Fake-helper tests in `crates/arca-runners/src/firecracker/fake.rs`; snapshot holds no secret; reflink reported; cgroup files written; **abrupt allocation:** a replica that grows past the RSS watermark and stays below `memory.max` closes admission at the next RSS sample, before `avg10` reaches `5.0`; one that jumps from below the watermark to `memory.max` between two samples, which both sampled signals miss, is asserted on **containment**: the overrun stops at its own `memory.max` and no neighbour is touched; **stale sample:** an old PSI reading counts as missing and closes admission |
| **E5** | Drain-aware status: the lifecycle record the router reads, `draining` and `drained` in `group_status`, a drained scale-in victim shown waiting for its watch, alert suppression, 120 s drain timeout, drain recovery on restart | A draining replica is never reported down, including one with a TCP-only health check; no stream is cut before 120 s, across a kernel restart; at 120 s the router cuts the remaining streams once, which ends the drain and never stops a scale-in victim whose watch is open; **interrupted watch:** a victim drained at T+0 on a kernel stopped at T+50 and restarted at T+110 is cut at T+120, shown waiting for its watch, and not stopped before T+170 |
| **E6** | Passkey and autonomy hardening, with the **pacing and approval checks** of §8.2: `TenantCapsSet` passkey-only; the step table of §7.3.5 (`±1` in the normal gear, `+1` to `surgeMaxStep` in the surge gear); minimum uptime, cooldown and revert backoff; `GroupFrozen` after a failed revert or three consecutive reverts, and its propagation through the peer view; `service_reconfigure` refuses effective limits outside the band on an elastic member | A terminal approval of `tenant_caps_set` is refused; **step table:** a normal step of `0` or `±2` refused even against a record that carried `maxStep: 2`, and with `gear` `surge` a `step` of `-1`, `0` or `surgeMaxStep + 1` refused while `+1` and `surgeMaxStep` pass; a frozen group refuses `group_scale` until a new card; backoff doubles per consecutive revert and resets on a confirmed step; `service_reconfigure` outside the band on a member is refused, inside it is accepted; **legacy call:** `service_reconfigure` with `limits` omitted on a member whose current template renders limits outside the band is refused |
| **E7** | Vertical, card-approved only, through the resize protocol of §7.4 (journal first, larger size held, safe write order, readback, watch, revert, restart recovery): live CPU and memory limits for containers; balloon and `cpu.max` for stateful microVMs; the KV-capable no-shrink guard. Tier 1 `resize` stays off until E9 | Read-back equals applied with no restart; balloon calls match the pinned v1.18.0 API, and **API readback alone does not pass**; **balloon direction:** on a 4096 MiB VM a shrink from 3072 to 2048 MiB raises `amount_mib` from 1024 to 2048 before any limit is lowered, a grow back lowers it from 2048 to 1024 only after `memory.max` and `memory.high` are raised, and `memory.high`, `memory.max`, `cpu.max` and `GET /balloon` read back as desired in both directions; **working-set illusion:** a falling working-set estimate with `memory.current` unchanged releases no reservation; capacity is released only after the smaller `memory.max` is written and read back, `memory.current` is under it, the transition is journaled and the watch confirms; **non-cooperating guest:** a guest whose driver does not inflate keeps its previous reservation and `memory.max`, the resize is reported not reached, and the target moves back only within the held reservation; host PSI never raises a reservation; **crash after a live write:** a kernel killed right after the `cpu.max` or `memory.max` write, or between the `memory.max` write and the accounting entry, recovers to `prior_limits` or to its journaled state, with no capacity credited before it is journaled; **late degradation:** degradation at T+30 s after a memory shrink restores the prior limit within the held `revert_reservation`, which no other replica could claim meanwhile; **crash during a revert:** a kernel killed before `reverting` is synced finds every setting as desired and opens a fresh watch, and one killed after it, before or after the first reverse write lands, completes the restoration on restart with the larger size reserved and no new watch; **KV grow revert:** degradation after a memory grow of a KV-capable member keeps the larger memory and its reservation, restores CPU, and ends `revert_blocked_kv` with the group frozen; **abrupt allocation** in a ballooned guest meets `memory.high`, then its own `memory.max`, never a neighbour; **stale sample** counts as missing; **KV guard:** a CPU-only microVM the host verifies as not KV-capable shrinks through its balloon and cgroup limits, and a GPU or KV-capable replica with `kv_cache_usage_pct` missing refuses the shrink |
| **E8** | Audit journal: one line per step with `opId`, `traceId`, before and after counts, gear and the kernel's own readings | Each line is at most 16 KiB; a test proves no request or response body is ever written |
| **E9** | **Enable Tier 1 writes** for the replica kinds whose slices have landed: container clones (E3), Firecracker clones (E4) and in-band `resize` (E7). It lands only after E5, E6 and E8 | Real create, drain and remove; a kernel killed after the reservation, after the launch, after publication and mid-drain recovers as §7.3.5 states; a reverted scale-out drains at weight 0 until streams end or 120 s pass; **scale-in watch:** a victim whose streams reach zero at second 1, with degradation injected at second 20, is still present and reserved and returns to admitting with no cold boot, and with no degradation it is removed only after the watch confirms; **interrupted watch:** the T+0 drain, T+50 kill and T+110 restart of E5 with degradation at T+130 returns the victim to admitting with no cold boot, and without it removes the victim at T+170; **surge batch:** with one replica missing its deadline, the ready ones are published, and on injected degradation every published one drains at weight 0 and the rest are abandoned; a tenant operation admitted after the batch cannot take a later sibling's journaled capacity before that sibling launches; budget-share refusal at `$1.25`/h; **join mid-drain**, **removal with an unreadable holder** and the mixed-generation partition case of E3 repeated with real replicas; **Tier 1 resize:** the crash after a live write, the crash during a revert and the late degradation at T+30 s of E7 repeated through `group_scale`; rollback on injected health failure |

E3 owns the room checks and E6 the pacing and approval checks; together they are every refusal of §8.2, and each is
tested in the slice that owns it. Neither enables a write.

Each slice passes the repository's CI gate and changes one contract at a time. No slice before E9 lets a token change a
replica: until then the safety gates of E5, E6 and E8 are prerequisites, not follow-ups.

## 9. Failure Modes, Security & Invariants

| Failure | Detection | Kernel behavior | Invariant kept |
|---|---|---|---|
| Flapping or oscillation | Steps against the band, soaks, cooldown and precedence | Refuses a scale-in inside `scale_in_cooldown_s` of its own last step, or of any member's last step once its peer view shows it (within `peerViewMaxAgeSeconds`), a victim younger than `min_replica_uptime_s`, any step while an operation is open, and a same-direction step during revert backoff | For a `±1` step on the concurrency trigger alone the `0.70` / `0.25` band cannot reverse a step; the soaks, uptime, cooldown and precedence cover the rest (§7.3.2) |
| Stale, spoofed or unmeasurable metrics | Source tag, timestamp, host cross-check | Self-reported sources dropped; a stale or failed cross-check counts as missing; KV occupancy and prefix hits stay missing rather than derived; missing data never causes a scale step, halves or holds the free tier, and closes admission when it is a watermark | Only `router` and `node_cross_checked` drive allocation |
| Partial drain timeout | Open streams still above 0 at 120 s | The router closes the remaining streams once at `drain_timeout_s`, which ends the drain; the journal records the cut; the kernel then removes the replica, a scale-in victim only once its watch, a recovered one included, confirms; affinity moves those sessions | No open stream is cut before 120 s; the cut never removes a victim whose watch is open |
| Supervisor outage | No calls; signals stop arriving | Fail-static: count, envelope and caps held; admission caps, drain timeouts and open watches keep running locally | Never scale to 0; the anchor stays |
| Peer partition or degraded group | A peer unreadable over `linkedHosts`, or a peer view older than `peerViewMaxAgeSeconds` | Refuses every autonomous step in both directions once its view shows the partition, at most `peerViewMaxAgeSeconds` after it began; admits no joining member and activates no raised allowance or share; admission, open drains, open watches and reverts of its own last step continue locally | Ceilings sum inside `[minReplicas..maxReplicas]` across mixed generations, so a step taken before the view turns stale still fits the node's own allowance and neither group bound is crossed |
| Membership change while a node still drains, holds an open operation or cannot be read | Ceilings and retirement records read across `priorMembers` and `members` | Counts every node at its ceiling; admits a joining member, or activates a raised allowance or share, only after every node of `priorMembers` (and, for activation, of `members`) reports retirement into the change's envelope, and activates only once every member serves the card's `perNode.min` and the members together its `minReplicas`; an unreadable holder releases nothing; a leaving node keeps serving until the staying nodes serve `minReplicas`; refuses a card whose `priorMembers` is not the roster it holds or, where present, not 2 to 16 distinct nodes, a card without `priorMembers` on a node that holds a tombstone, and a first card whose `id` is not the digest of its own fields; takes one change at a time, a new one only after every node of `priorMembers` has activated the last, committed first by the coordinator of the record held and by every other node only once it reads the coordinator holding it, each only adding or only removing nodes; refuses a card unless every member can reach the card's minimums before activation, and one that lowers a staying node unless the staying floors still reach the prior `minReplicas` | No replica or dollar share is spent twice across old and new rosters; one `id` names one first card; one successor commits per change; neither a departure, a tightening nor a raised minimum takes the group below the `minReplicas` in force, the prior one until activation |
| Step degrades the set | Health, PSI or router pressure within 60 s of publication, or of a scale-in victim's drain | Reverts its own step: drains the clone at weight 0 and removes it once streams end or 120 s pass, or undrains the victim, which is still present and reserved until its watch confirms; doubles the revert backoff | At most one open operation per group on each node; no stream cut before 120 s; a scale-in victim outlives its watch |
| Resize interrupted or degrades | An open resize in the journal at boot, or degradation within 60 s of `applied` | Reads every setting back; rolls an unapplied resize back to `prior_limits`; on degradation syncs `reverting`, then restores `prior_limits` within the held `revert_reservation`; completes a `reverting` resize at boot with no new watch; keeps a KV-capable member's raised memory and freezes as `revert_blocked_kv`; freezes the group on a setting it cannot restore | A revert never needs capacity another replica took; nothing is credited before the watch confirms |
| Clone never becomes ready | Startup deadline passes before health and the guard clear | Removes the unpublished clone and releases its reservation; counts as a revert for the backoff | A clone carries traffic only once ready |
| Kernel restarts mid-step | Open operations in the local journal at boot | Reconciles before accepting calls: releases bare reservations, removes unpublished clones, restarts open watches with scale-in victims still reserved, resumes drains from their journaled start, recovers open resizes from their read-back settings, drains orphans | Every external effect has a journaled operation; a duplicate `opId` never starts a second step |
| Repeated reverts under persistent pressure | Consecutive reverts in one direction | Backoff from 180 s doubling to 3600 s; the third consecutive revert freezes the group | No scale-out, revert, scale-out loop |
| Rollback fails | The revert step errors | Journals `rollback_failed`, alerts, freezes the group (`GroupFrozen`) until a new passkey card; peers refuse steps too once their view shows the freeze, within `peerViewMaxAgeSeconds` | No second automatic action on a group in an unknown state |
| Budget exhausted | The node's held rate (active, draining and pending replicas times its approved rate) reaches its share; the supervisor at `budget.maxHourlyUsd` fleet-wide | Refuses any step past the node's share even with spare replica slots, and any card whose raised rate prices a repriced node's ceiling, read once that node reports the change before activated, past its share; the supervisor stops calling past the group ceiling; best-effort AIMD falls to 0; paid admission answers retryable at the cap | Approved shares sum within the group ceiling, so dollars, not only counts, are bounded; saturation shows as refusals, never as OOM |
| Snapshot invalid after a host update | Snapshot key mismatch | Remakes the class in the background; cold-boots meanwhile and says so | A snapshot restores only on compatible software and hardware, and its files never leave the host's local storage |
| Tenant usage changed since the card | A cap cut, or another service or clone, seen at the step | Re-checks the delta with clones, jails and reservations counted, under the write gate; refuses what does not fit | Clones and jails never pass the tenant's caps, inside or outside Incus |
| Balloon target not reached | Host charge (`memory.current`) not under the new hard limit at `balloonSettleSeconds` | Keeps the previous reservation and `memory.max`; reports the resize not reached; moves the target back near the reached size, only within the held reservation | Capacity is credited elsewhere only after a smaller `memory.max` is applied and read back, the host charge fits under it, the transition is journaled and the watch confirms; a falling working-set estimate never counts; an overrun stops at that VM's own `memory.max` |
| Secrets in a snapshot | Snapshot taken before vsock delivery | Secrets and identity sent only after the restore | No snapshot file holds a tenant secret |
| Live KV shrink attempted | A KV-capable replica (GPU attached, a template the card marks as an inference engine, or one the host cannot classify) with `kv_cache_usage_pct` missing or above 0 | Refuses balloon inflation, lower memory limits and VRAM changes; a replica the host verifies is not KV-capable shrinks as §7.4 states | `never_shrink_gpu_vram_under_active_kv` |
| Passkey downgrade attempted | Envelope, caps, band or single-writer change without a passkey | Refused: envelope inside the passkey-only group digest; `tenant_caps_set` passkey-only (E6); `service_reconfigure` refuses effective limits outside an elastic member's band, an omitted `limits` argument included (E6); `maxStep` other than 1 refused; a `step` on a `verticalOnly` group refused | No token arms a grant for its own envelope |

Standing invariants:

1. **The kernel never initiates a scale step.** It performs `group_scale` calls that fit the envelope, reverts its
   own last step or resize, ends drains that pass their timeout, drains clones above an allowance the owner's card
   lowered, and at restart removes clones it never published, rolls back resizes it never applied and drains
   orphans. It never raises a reservation on its own.
2. **Envelope bounds change only by passkey.** `minReplicas`, `maxReplicas`, per-node allowances, `allowanceEpoch`,
   `priorMembers`, `surgeMaxStep`, budget shares and rates, `elasticMode`, replica size and band live in the
   `arca.group` digest. The normal step is fixed at 1 and no card changes it. That digest changes only through
   `group_create` or `group_retire`, both passkey-only.
3. **Room passes only once retired.** A lowered allowance applies at once. A joining member is admitted, and a raised
   allowance or share becomes spendable, only after every node of `priorMembers`, and for activation of `members`
   too, reports retirement into the change's envelope; an unreadable holder releases nothing. A card binds the roster
   the node holds, a new change starts only once every node of `priorMembers` has activated the last, and each change
   only adds or only removes nodes. The last change's coordinator commits the new one first, and every other node
   follows only the card it reads the coordinator holding, so one successor commits per change; a first card's `id`
   is the digest of its shared fields, so one `id` names one first card; a present `priorMembers` names 2 to 16 distinct
   nodes, and a node that holds a tombstone returns only through a join. A raised rate is priced against each repriced
   node's ceiling, read from a response that reports the change before activated. A card is admitted only if every
   member can reach its `perNode.min`, and the members its `minReplicas`, before activation, and a change activates only
   once they serve both. A leaving node withdraws nothing while the staying nodes serve fewer than the prior
   `minReplicas` without it, and a card lowers a staying node only if the staying floors still reach it (§8.2).
4. **Every effect is journaled first.** An operation's `opId`, reservation and startup deadline, and for a resize its
   target, `prior_limits`, `desired_limits` and `revert_reservation`, are synced to the journal before anything is
   launched or written, and a resize's `reverting` before its first reverse write. The operation stays open until its
   clone is confirmed or gone, its scale-in victim is gone after a confirmed watch, or its resize is confirmed,
   reverted or frozen as `revert_blocked_kv`.
5. **Freed capacity is verified before it is credited.** A shrink releases capacity only after the smaller hard limit
   is applied and read back, the host charge fits under it, the transition is journaled and the watch confirms.
6. **The pool never empties.** `minReplicas ≥ protectedAnchorReplicas ≥ 1`. The anchor and the declared members are
   never `group_scale` victims.
7. **Best-effort never buys capacity.** `free_inflight_streams` appears in no scale-out rule.
8. **Every step is attributable.** Each step journals its `opId` and `traceId`, before and after counts, gear and the
   kernel's own readings, in at most 16 KiB and with zero bytes of inference payload.
