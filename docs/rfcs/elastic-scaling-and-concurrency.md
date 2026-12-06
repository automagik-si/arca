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
  vertically (Phase 3) or made highly available as `docs/design/ha-active-active-fabric.md` describes.
- **No prices and no billing in the kernel.** The supervisor computes cost; the kernel enforces counts and sizes.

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
  beyond the tenant's address block (`crates/arca/src/tenants.rs:1138-1234`). A failed apply restores the previous
  caps (`crates/arca/src/tenants.rs:1618-1664`, `docs/OWNERSHIP.md:1289-1309`).
- **Service limits.** `service_reconfigure` renders a container's CPU and memory limits from its CURRENT template
  and puts the difference on the owner's card (`crates/arca/src/service_reconfigure.rs:1-18`,
  `crates/arca/src/service_reconfigure.rs:390-420`). An increase is checked against the tenant's caps with the other
  services' usage (`crates/arca/src/tenants.rs:707-737`). The approved call holds the write gate for the whole change
  and restarts a running service once. If the restart fails it puts the old record back. It then reads
  `limits.cpu` and `limits.memory` back from Incus (`crates/arca/src/service_reconfigure.rs:772-778`,
  `crates/arca/src/service_reconfigure.rs:911-941`, `crates/arca/src/service_reconfigure.rs:600-646`). A service's
  `Limits` also carries disk and network I/O limits and a VM-only `memoryHotplug` flag
  (`crates/arca/src/service.rs:66-87`).
- **Redundancy groups.** `arca.group` is a desired-state plugin whose `apply` does nothing: "Linked kernels supply
  observations only" (`crates/arca/src/group/mod.rs:1`, `crates/arca/src/group/mod.rs:33-53`). Its record holds
  `id`, `name`, `mode` (only `active`), `members` (node, service, optional tenant), `coordinator`, `rollout`
  (`order`, `settleSeconds`, default 30) and `generation` (`crates/arca/src/group/mod.rs:55-97`,
  `crates/arca/src/group/mod.rs:121-134`). It names 2 to `GROUP_MAX_MEMBERS` (16) distinct nodes, one service per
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
  elsewhere. It hard-links the snapshot files (`crates/arca-fc-helper/src/lib.rs:303-311`,
  `crates/arca-fc-helper/src/lib.rs:854-882`, `crates/arca-fc-helper/src/lib.rs:1783-1816`,
  `docs/RUNNERS.md:390-395`). The snapshot key binds the Firecracker binary, the kernel and root files, the class
  size, the host kernel and the host CPU, so a snapshot restores only where it was made (`docs/RUNNERS.md:370-376`,
  `crates/arca-runners/src/firecracker/mod.rs:77-93`). After a restore the guest is reseeded and given its own
  identity before anything runs (`docs/RUNNERS.md:396-400`).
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
  instance from the host (`crates/arca-metrics/src/gpu.rs:1-6`, `crates/arca-metrics/src/gpu.rs:201-211`).
- **Health and rollback.** A template declares `health` as a port and an optional HTTP path
  (`crates/arca/src/service.rs:1901-1909`). The probe sends `GET <path>` and counts only a 2xx status as healthy,
  never following a redirect (`crates/arca/src/service_update.rs:119-174`). `service_update` waits up to
  `timeoutSeconds` (default 120, at most 900) for health and rolls back to the old image on failure, answering
  `rolled_back` or `rollback_failed` (`crates/arca/src/service_update.rs:1-30`,
  `crates/arca/src/service_update.rs:47-57`, `crates/arca/src/service_update.rs:1637-1699`). Tenant deploys already
  have a journaled provisional window that a caller confirms or rolls back (`crates/arca/src/tenants.rs:216-238`).
- **Approval boundary.** Arca is its own WebAuthn verifier (ES256 and RS256). It requires user presence and user
  verification and a sign count that only grows, and it spends each nonce durably before the action runs
  (`crates/arca-approval/src/lib.rs:14-18`, `docs/OPERATING.md:43-45`). An approved proposal arms one grant bound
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
reads each replica's PSI and working set. It flips a replica's drain state, so its `GET /healthz` answers `HTTP 503`.
For 60 s after each step it watches the replica set and reverts the step on degradation. The kernel **never starts**
a scale step of its own. It only reverts its own last step, and it ends drains that pass their timeout.

**External telemetry and capacity supervisor: the control plane.** It consumes `router` and `node_cross_checked`
signals, applies hysteresis, gear policy and cost-first victim selection, and calls the kernel. It keeps a compact
audit trace per decision: at most 16 KiB, with zero bytes of inference payload. It holds no grant and cannot change
an envelope. With no supervisor, the replica count stays where it is (§9).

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
| `kv_cache_usage_pct` | `node_cross_checked` | Engine figure accepted only if consistent with the host-attributed VRAM of the replica's processes | AIMD at `70` / `78`; victim order |
| `prefix_cache_hit_ratio` | `router` | Share of turns the affinity router delivered to the replica already holding the session's prefix, checked against the TTFT it measured | Victim order |
| `replica_drain_state` | `node_cross_checked` | The kernel's own drain record, matched against the `503` the router sees | Routing weight; victim exclusion |

`forbidden_sources` is `["guest_self_reported", "engine_self_reported"]`. Tenant and workload code is untrusted:
inflated figures would buy paid scale-out at other tenants' expense, and deflated figures would dodge shedding.
Arca already treats outside text in a verb's result as untrusted (`crates/arca-api/src/verbs.rs:68-69`).
Firecracker's balloon documentation states that the host cannot verify the guest's balloon driver, so balloon
statistics are guest-reported and are never a trigger. Each signal carries its source, replica and measurement time.
A signal older than the supervisor's staleness bound counts as missing, and a missing signal never causes a step.

**Why cgroup memory PSI fires first.** A cgroup's `memory.pressure` `some avg10` is the share of the last 10 seconds
in which at least one of its tasks was stalled on memory: direct reclaim, refaulting evicted pages, swap-in, or
throttling above `memory.high` ([Linux PSI](https://docs.kernel.org/accounting/psi.html)). It rises at the **first**
stall, while swap still has room and long before the OOM killer acts. An RSS ratio shows a level; PSI shows that the
kernel is already taking time from the workload to find memory. A single-threaded event loop shows that as stalled
heartbeats and timed-out streams across every client. The contract's measured recovery found PSI firing before
those stalls (`why_psi`), so `memory_psi_trigger_some_avg10 = 5.0` gates admission: 5% of wall time stalled. Arca's
host-wide alert at 25 (§3) is a node alarm, not an admission signal. Per-replica PSI reads the cgroup's
`memory.pressure`, which has the same line format as `/proc/pressure/memory`, so the existing `avg10` parser is
reused ([cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)).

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
  if paid_queue_wait_ms > 0 or paid_p95_ttft_ms rose or kv_cache_usage_pct > 78
     or rss_ratio >= 0.75 or memory_psi_some_avg10 >= 5.0:
       free_allowance = floor(free_allowance * 0.5)          # reaches 0
  else if paid_slack > 0 and kv_cache_usage_pct < 70
     and rss_ratio < 0.75 and memory_psi_some_avg10 == 0:
       free_allowance = free_allowance + step                # additive
  else:
       hold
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
starved. Arca supplies the two watermark signals from the host. It sets the drain state, and the replica's
`GET /healthz` then answers `HTTP 503`. Arca stops the replica only when its open streams reach zero or
`drain_timeout_s = 120` has passed.

Arca's health probe counts only 2xx as healthy (§3), so today a draining member would read `healthy: false` in
`group_status`. Phase 1 adds an explicit drain state (§8), so a drain is never mistaken for an outage.

```mermaid
stateDiagram-v2
    [*] --> Restoring: group_scale step +1 inside envelope
    Restoring --> Warming: snapshot loaded and identity set
    Warming --> Admitting: healthz 200 and admission guard clear
    Admitting --> Saturated: at stream cap or RSS 0.75 or PSI 5.0
    Saturated --> Admitting: below cap and guard clear
    Admitting --> Draining: chosen as victim and healthz 503
    Saturated --> Draining: chosen as victim and healthz 503
    Draining --> Admitting: T+60s rollback undrains it
    Draining --> Drained: open streams reach zero
    Draining --> Drained: drain_timeout_s 120 passes
    Drained --> [*]: instance stopped and removed
    Restoring --> RolledBack: restore fails
    Warming --> RolledBack: not admitting by T+60s
    RolledBack --> [*]: clone removed and journaled
```

### 7.3 Phase 2 — Horizontal Snapshot-Backed Replica Auto-Scale / Descale

#### 7.3.1 Replica sources

- **Firecracker services.** Each replica class keeps one `Full` snapshot, taken after the workload is up and
  **before** any tenant secret reaches the guest. This is the runner path of §3 applied to services: boot once,
  pause, `/snapshot/create`, then per replica a `JailRestore`-style jail with an XFS `reflink=1` copy of the frozen
  root and `/snapshot/load` with `resume_vm`. Identity, settings and secrets are sent over vsock after the restore,
  as `WorkspaceStart` carries them today (`crates/arca-fc-agent/src/lib.rs:90-95`). Each replica jail gets its own
  cgroup v2 limits (Phase 3). A snapshot whose key no longer matches the host is remade in the background. Until
  then a scale-out cold-boots, and the journal says so.
- **Container services.** A replica is an Incus instance made from the member service's pinned image and recorded
  template. On a copy-on-write storage pool it may instead be an Incus copy of a stopped seed's snapshot, the form
  runner machines already use (`crates/arca-incus/src/runner_vm.rs:161-165`). The seed is never the member itself,
  because a group member may hold no instance snapshot (§3).
- **Integration with `arca.group`.** The record's declared members are the replica set's floor. Replicas that
  `group_scale` adds are clones recorded under the group entry. `group_scale` never removes a declared member; that
  is a group change behind a passkey card.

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

The cushion and headroom formulas are this RFC's reading of the four cushion constants. The band between `0.70` and
`0.25` cannot reverse itself. After a scale-out from `N` at `0.70`, utilization is `0.70·N/(N+1) ≥ 0.35 > 0.25`.
After a scale-in from `N+1` at `0.25`, it is `0.25·(N+1)/N ≤ 0.50 < 0.70`. Both hold for every `N ≥ 1`. The soaks,
the minimum uptime and the cooldown then stop slower oscillation. The kernel enforces the minimum uptime, the
cooldown and the step bound itself, as a second line behind the supervisor (§8).

#### 7.3.3 Victim selection

`victim_selection_order` is `["cost_usd_per_hr_desc", "prefix_cache_hit_ratio_asc", "paid_inflight_asc"]`. Among
replicas that are past `min_replica_uptime_s`, not the protected anchor, not a declared member and not already
draining, remove first the most expensive per hour. Among equals, remove the one whose cache serves the fewest hits.
Then remove the one with the fewest paid streams to drain. A victim is drained (Phase 1), never killed.

#### 7.3.4 Cache-preserving affinity

The router keys each session by `HMAC(tenant_secret, tenant_id ‖ session_id)` and places it on a consistent-hash ring
of the admitting replicas. The HMAC keeps tenant ids off the ring and stops a client from choosing a key that lands on
a chosen replica. Adding a replica takes about `1/(N+1)` of the keyspace, and only **new cold turns** follow it; warm
sessions stay where their prefix is cached. A draining replica leaves the ring for new turns only.

#### 7.3.5 Autonomy tiers & the passkey boundary

| Action | Tier 0: observe only | Tier 1: autonomous inside the envelope | Approval |
|---|---|---|---|
| Read signals, propose a change | Yes | Yes | None (viewer) |
| Scale by ±1 within `[minReplicas..maxReplicas]`, budget, cooldown | No: records a proposal | Yes, from a token whose tool allowlist names `group_scale` | The standing envelope |
| Step above 1 in the supervisor's surge gear, still at most `maxReplicas` | No | Yes, up to the envelope's `surgeMaxStep` | The standing envelope |
| Change `min`, `max`, `maxStep`, budget or replica size | No | No | Passkey card (`group_create` with `previous`) |
| Change tenant caps | No | No | Passkey card (`tenant_caps_set`, proposed passkey-only) |
| Change single-writer stateful topology | No | No | Passkey card, plus a witness lease once promotion paths consume one |
| Remove the anchor, or scale to 0 | Never | Never | Not offered |

Tier 0 records proposals in the supervisor's trace store and changes nothing. Tier 1 acts only inside the
pre-approved envelope, under its per-hour budget ceiling and with the protected anchor untouched. Outside the surge
gear it moves at most one replica per step. If the replica set degrades within `rollbackWatchSeconds = 60` (the
contract's `T+60s`), the kernel reverts the step and emits a rollback event. The supervisor records that event as a
negative outcome. Every change to the envelope's bounds goes through a passkey card that fails closed
(`changing_envelope_caps_or_stateful_single_writer = "passkey_webauthn_required_fail_closed"`).

```mermaid
sequenceDiagram
    autonumber
    participant RT as Router
    participant SUP as Capacity supervisor
    participant K as Arca node kernel
    participant FC as Jailer and Firecracker
    participant NR as New replica
    RT->>SUP: paid in-flight at 0.72 of capacity, p95 TTFT 1710 ms
    K->>SUP: replica PSI and working set, node_cross_checked
    SUP->>SUP: free tier already shed, hysteresis and gear say +1
    SUP->>K: group_scale step +1 with traceId
    K->>K: inside envelope and node bounds, cooldown, no open watch
    K->>FC: reflink clone of frozen root, jail with cgroup limits
    FC->>NR: snapshot load with resume_vm
    K->>NR: identity, settings and secrets over vsock
    NR-->>RT: healthz 200, joins ring for new cold turns
    K->>K: journal step and open the 60 s watch
    alt degraded before T+60s
        K->>NR: drain then remove
        K->>SUP: rollback event, negative outcome
    else healthy at T+60s
        K->>SUP: step confirmed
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
  Inflating returns memory to the host. `free_page_reporting` lets the guest hand back pages it frees, and
  `deflate_on_oom` gives balloon pages back before the guest's OOM killer would act. The contract's target is
  `~50–200 ms` per move. The pinned release also documents virtio-mem hotplug (`/hotplug/memory`), whose region is
  sized before boot. This RFC keeps the contract's balloon model as the baseline and evaluates virtio-mem in its own
  slice.
- **Live CPU through the host cgroup.** The jailer already places each Firecracker process, vCPU threads included,
  in its own cgroup (`arca-fc/<name>`, §3). Writing `cpu.max` (`"<quota> <period>"`) there throttles or releases the
  VM immediately, with no reboot and no dropped stream; the contract's target is under 20 ms. `cpu.max` needs the
  `cpu` controller in `arca-fc`'s `cgroup.subtree_control`, beside the `memory` controller enabled today
  (`crates/arca-fc-helper/src/workspace.rs:335-341`). `memory.max` stays the hard VMM ceiling, and `memory.high` sits
  below it so pressure shows in PSI before the OOM killer acts.
- **Live container limits.** Incus applies `limits.cpu` and `limits.memory` to a running container without a
  restart ([Incus resource limits](https://linuxcontainers.org/incus/docs/main/reference/instance_options/#resource-limits)).
  Today `service_reconfigure` restarts a running service once for any change (§3). Phase 3 adds a path for a change
  that touches only CPU and memory limits: it writes them live and reads them back as now. Changes inside the
  approved band need no card (§8). `tenant_caps_set` still bounds the sum.
- **Hard invariant: no shrink under live KV.** For a replica that holds a GPU, or whose `kv_cache_usage_pct` is
  above 0, the kernel refuses balloon inflation, any lower `memory.high` or `memory.max`, any lower `limits.memory`,
  and any VRAM change. A GPU replica gets smaller only by draining it and removing it (Phase 2). This prevents
  eviction cliffs and OOM mid-generation.

## 8. Proposed Arca Kernel Surface

### 8.1 Current state vs proposed

| Capability | Current state at `1dbe27fd` | Proposed |
|---|---|---|
| Tenant ceiling | `tenant_caps_set` binds `previous` and `changes`, checks usage, capacity and address block, restores on failure (`crates/arca/src/tenants.rs:1138-1273`, `crates/arca/src/tenants.rs:1618-1664`). Terminal approval is accepted. | Add `TenantCapsSet` to `passkey_only()` (`crates/arca-approval/src/statement.rs:167-170`). An envelope's ceiling must fit the caps when approved. A later cap cut clamps the effective maximum and is reported. |
| Per-service limits | `service_reconfigure` takes CPU and memory from the current template and restarts once (`crates/arca/src/service_reconfigure.rs:390-420`, `crates/arca/src/service_reconfigure.rs:911-941`) | A card-bound `limits` band. Live apply without a restart for CPU and memory only. Tier 1 moves inside the band. |
| Replica set | `arca.group`: `mode` `active` only, one service per distinct node, `apply` does nothing (`crates/arca/src/group/mod.rs:33-163`) | `mode: "elastic"` with an `envelope` in the record and in its digest. Clones recorded under the group entry. `group_scale`. |
| Clone primitive | Runner class snapshots, reflink `JailRestore`, `/snapshot/load` (`crates/arca-runners/src/firecracker/mod.rs:679-810`, `crates/arca-fc-helper/src/lib.rs:854-882`) | Service replica classes, with secrets after the restore over vsock |
| Host limits | Jailer cgroup v2 per jail; workspace `memory.max` 5 GiB; no `cpu.max` (`crates/arca-fc-helper/src/lib.rs:955-964`, `crates/arca-fc-helper/src/lib.rs:997-1006`) | Per-replica `cpu.max`, `memory.high` and `memory.max`; `cpu` controller enabled; balloon for stateful VMs |
| Pressure | Host-wide PSI; alert at 25 (`crates/arca-metrics/src/procfs.rs:134-141`, `crates/arca-alerts/src/eval.rs:152`) | Per-replica cgroup `memory.pressure` and working-set ratio as `node_cross_checked` signals |
| Health and drain | 2xx-only probe; draining would read unhealthy (`crates/arca/src/service_update.rs:119-174`, `crates/arca/src/group/mod.rs:562-595`) | Kernel drain record; `group_status` reports `draining` and `drained`; no `service-down` alert while draining |
| Rollback | `service_update` health window and rollback; deploy provisional window (`crates/arca/src/service_update.rs:1637-1699`, `crates/arca/src/tenants.rs:216-238`) | A 60 s watch on every scale step; automatic revert; `GroupFrozen` when a revert fails |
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
    "budgetUsdPerHour": 4.0
  }
}
```

The coordinator's member service is the protected anchor. `autonomy` is `"observe"` (Tier 0) or `"envelope"`
(Tier 1). Group bounds are enforced as per-node bounds that the card fixes: the card is refused unless
`members × perNode.min ≥ minReplicas` and `members × perNode.max ≤ maxReplicas`. Each kernel then enforces its own
node's bounds alone, so steps taken at the same time on two nodes, or on both sides of a partition, can never cross
a group bound, and no step waits on a peer.

The kernel never reads prices: `budgetUsdPerHour` is the supervisor's figure, shown on the card and kept in the digest
so the owner approves it. The kernel enforces the counts and sizes it implies. When a group is created or changed,
the kernel refuses an envelope whose `maxReplicas × replica` does not fit the tenant's caps, using the existing `used`
and `caps_exceeded` accounting (`crates/arca/src/tenants.rs:567-667`). Because `GroupCreate` is already
passkey-only, every envelope change needs the passkey with no new approval path.

**`group_scale`** (new verb, writes). It runs without a card only when the envelope's `autonomy` is `"envelope"`
and the calling token's tool allowlist names `group_scale`, the precedent `tenant_create` sets inside its standing
policy. The supervisor's token is allowlisted to `group_scale`, `group_status` and `replica_signals` only. Each
kernel acts only on its own node's replicas; the supervisor calls the node it picked.

```json
{
  "name": "llm-gateway",
  "tenant": "abcdefgh",
  "step": -1,
  "victim": "llm-gateway-r3",
  "gear": "normal",
  "traceId": "tr_7f3c2a9e5b1d4c08"
}
```

Before acting, the kernel refuses when any of these fails:

- `|step|` is at most `maxStep`, or at most `surgeMaxStep` when `gear` is `"surge"`.
- The node's replica count after the step stays within `[perNode.min..perNode.max]`.
- For a scale-out, the host's own PSI and free memory can hold the new replica.
- The `victim` is a clone, past `minReplicaUptimeSeconds`, not draining, and the cooldown has passed.
- No earlier step's watch is still open on this node.
- The `traceId` has not been seen. This deduplicates retries the way `Nats-Msg-Id` deduplicates on the
  supervisor's side.

**`replica_signals`** (new verb, read-only, Viewer scope). It returns each local replica's `node_cross_checked`
signals with source, replica and measurement time.

**`service_reconfigure`.** It gains an optional `limits` argument inside the envelope's `band`, bound by the card when
it is outside the band. A change that touches only CPU and memory limits is applied live and read back, with no
restart. Inside the band, Tier 1 applies the same change through `group_scale`, with a `resize` object (`cpu`,
`memory`) in place of `step`.

**Ownership.** Today the group plugin declares no Incus effects and owns no Incus objects
(`docs/OWNERSHIP.md:1821-1829`). Elastic clones are Incus instances or Firecracker jails, so the slice that creates
them adds an ownership rule, a replica mark under the group entry and that rule's write tests.

### 8.3 Implementation slices

| Slice | Change | Verification gate |
|---|---|---|
| **E0** | This RFC | Citations resolve at `dev`; Mermaid parses; no Rust change |
| **E1** | Per-replica host signals: cgroup `memory.pressure` `some avg10`, working-set ratio, `cpu.stat` throttling; `replica_signals` | Fixture tests through the existing `avg10` parser; a stale reading reports missing; no input path from a guest |
| **E2** | `arca.group` `Mode::Elastic` and `envelope` in the record, card rows and digest | Existing `active` digests unchanged; envelope changes the digest; per-node bounds that do not sum inside `[minReplicas..maxReplicas]` refused; envelope above tenant caps refused; older peer reads the group not formed |
| **E3** | `group_scale` for container replicas: create from pinned image or seed copy, drain, remove, 60 s watch, journal; ownership rule | Every refusal of §8.2 tested; anchor and declared members never removed; scale to 0 impossible; rollback on injected health failure |
| **E4** | Firecracker service replica classes: snapshot before secrets, reflink restore, vsock identity, per-jail `cpu.max`, `memory.high` and `memory.max` | Fake-helper tests in `crates/arca-runners/src/firecracker/fake.rs`; snapshot holds no secret; reflink reported; cgroup files written |
| **E5** | Drain-aware status: `draining` and `drained` in `group_status`; alert suppression; 120 s drain timeout | A draining replica is never reported down; no stream is cut before 120 s; the timeout stops the replica once |
| **E6** | Passkey and autonomy hardening: `TenantCapsSet` passkey-only; kernel-side uptime, cooldown and step checks; `GroupFrozen` after a failed revert | A terminal approval of `tenant_caps_set` is refused; a frozen group refuses `group_scale` until a new card |
| **E7** | Vertical: live CPU and memory limits for containers; balloon and `cpu.max` for stateful microVMs; GPU no-shrink refusal | Read-back equals applied with no restart; balloon calls match the pinned v1.18.0 API; shrink of a GPU replica refused |
| **E8** | Audit journal: one line per step with `traceId`, before and after counts, gear and the kernel's own readings | Each line is at most 16 KiB; a test proves no request or response body is ever written |

Each slice passes the repository's CI gate and changes one contract at a time.

## 9. Failure Modes, Security & Invariants

| Failure | Detection | Kernel behavior | Invariant kept |
|---|---|---|---|
| Flapping or oscillation | Steps against the band, soaks and cooldown | Refuses a scale-in inside `scale_in_cooldown_s`, a victim younger than `min_replica_uptime_s`, and any step while a watch is open | The `0.70` / `0.25` band cannot reverse a step (§7.3.2) |
| Stale or spoofed metrics | Source tag, timestamp, host cross-check | Self-reported sources dropped; a stale or failed cross-check counts as missing; missing data never moves resources | Only `router` and `node_cross_checked` drive allocation |
| Partial drain timeout | Open streams still above 0 at 120 s | Stops the replica once at `drain_timeout_s`; the journal records the cut; affinity moves those sessions | No open stream is cut before 120 s |
| Supervisor outage | No calls; signals stop arriving | Fail-static: count, envelope and caps held; admission caps, drain timeouts and open watches keep running locally | Never scale to 0; the anchor stays |
| Peer partition | A peer unreadable over `linkedHosts` | Each kernel keeps enforcing its own per-node bounds; no step needs a peer | Per-node bounds sum inside `[minReplicas..maxReplicas]`, so neither group bound is crossed |
| Step degrades the set | Health, PSI or router pressure within 60 s | Reverts its own step: removes the clone, or undrains or restores the victim | At most one unconfirmed step per group on each node |
| Rollback fails | The revert step errors | Journals `rollback_failed`, alerts, freezes the group (`GroupFrozen`) until a new passkey card | No second automatic action on a group in an unknown state |
| Budget exhausted | Supervisor at `budgetUsdPerHour` | Refuses anything beyond `maxReplicas`; best-effort AIMD falls to 0; paid admission answers retryable at the cap | Saturation shows as refusals, never as OOM |
| Snapshot invalid after a host update | Snapshot key mismatch | Remakes the class in the background; cold-boots meanwhile and says so | A snapshot restores only on the host it was made on |
| Secrets in a snapshot | Snapshot taken before vsock delivery | Secrets and identity sent only after the restore | No snapshot file holds a tenant secret |
| Live KV shrink attempted | GPU held or `kv_cache_usage_pct > 0` | Refuses balloon inflation, lower memory limits and VRAM changes | `never_shrink_gpu_vram_under_active_kv` |
| Passkey downgrade attempted | Envelope, caps or single-writer change without a passkey | Refused: envelope inside the passkey-only group digest; `tenant_caps_set` passkey-only (E6) | No token arms a grant for its own envelope |

Standing invariants:

1. **The kernel never initiates a scale step.** It performs `group_scale` calls that fit the envelope, reverts its
   own last step, and ends drains that pass their timeout.
2. **Envelope bounds change only by passkey.** `minReplicas`, `maxReplicas`, per-node bounds, step sizes, budget,
   replica size and band live in the `arca.group` digest. That digest changes only through `group_create`, a
   passkey-only action.
3. **The pool never empties.** `minReplicas ≥ protectedAnchorReplicas ≥ 1`. The anchor and the declared members are
   never `group_scale` victims.
4. **Best-effort never buys capacity.** `free_inflight_streams` appears in no scale-out rule.
5. **Every step is attributable.** Each step journals its `traceId`, before and after counts, gear and the kernel's
   own readings, in at most 16 KiB and with zero bytes of inference payload.
