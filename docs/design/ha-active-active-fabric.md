# Active-Active High-Availability Fabric: Zero-Waste Whole-Tenant Replication & Sub-Second Firecracker Failover

**Status: approved architecture, ready for phased implementation.** Current behavior is cited against Arca `dev`
at `a04a563b`. The throughput, latency, and recovery figures are design targets for phased validation.

This design defines how Arca turns 2-node and 3+-node baremetal clusters into an **active-active,
zero-idle-compute, whole-tenant high-availability fabric** — achieving **2× to N× real aggregate throughput**
(no wasted standby hardware), **~300–500 ms unplanned crash recovery with zero HTTP 502s**, **~30–80 ms planned
Firecracker live migration**, and **split-brain-proof quorum** using any low-power, battery-backed device
anywhere as an **Eco-Witness**.

## 1. Design Principles & Non-Negotiable Constraints

1. **Zero idle compute.** Active-passive hot-standby mirroring (QEMU COLO / lockstep VM RAM mirroring) burns
   100% of a peer node's CPU and RAM for 0% extra throughput and slows down the primary by 30–60%. Arca
   explicitly rejects lockstep VM mirroring. Every baremetal node runs live production primaries and
   active-active replicas simultaneously.
2. **Respect Linux, Firecracker, and block-storage physics.** A POSIX filesystem (ext4/XFS) on a single block
   device (Ceph RBD or DRBD 9) cannot be mounted read-write on two microVMs simultaneously. Instead, Arca splits
   each tenant into its **native protocol planes**, scaling each plane at the layer where active-active
   throughput is native.
3. **Physical speed-of-light data plane; Rust for low-level orchestration; never reinvent kernel engines.** Keep
   Linux kernel DRBD 9, LVM-Thin, WireGuard, KVM/Firecracker, Ceph RBD, PostgreSQL 18, NATS JetStream, and Caddy
   doing what they were battle-hardened for. Write lean, zero-JVM Rust crates in Arca (`arca-storage`,
   `arca-witness`, `arca-fc-migrate`, `arca-lease`) to wire them together with sub-millisecond overhead and
   `<15 MB` RAM footprint per host.
4. **Data Plane vs. Judge Plane separation (the "BitTorrent moment" of HA quorum).** Traditional virtualization
   (Corosync, Ceph MON) couples sub-5 ms data-path heartbeats to quorum voting — causing WAN or Wi-Fi jitter to
   stall or take down an entire datacenter. Arca decouples them completely: the data plane runs at line-rate
   `10GbE+` inside the DC (`<0.2 ms`), while an **Eco-Witness (`arca witness`)** running on any spare
   battery-backed laptop, single-board computer, or phone votes **only on partition/failover** with zero latency
   impact on steady-state writes.
5. **One Arca control plane across heterogeneous storage backends.** Existing multi-disk Ceph clusters and new
   lean dual-NVMe baremetal clusters share the exact same tenant contract, lease protocol, ingress fabric, and
   Firecracker lifecycle via a pluggable Rust `StorageBackend` trait.

## 2. What Stands Today in Arca

- **Firecracker workspaces.** A workspace cold-boots its configured kernel and read-only rootfs with a separate
  data disk (`crates/arca-microvm/src/lib.rs:1-2`, `crates/arca-microvm/src/boot.rs:9-21`,
  `crates/arca-fc-helper/src/workspace.rs:505-515`). The helper maps the workspace's Ceph RBD image in pool
  `incus` and namespace `arca-workspaces` using `rbd map` (`crates/arca-fc-helper/src/workspace.rs:11-12`,
  `crates/arca-fc-helper/src/workspace.rs:166-176`, `crates/arca-fc-helper/src/workspace.rs:493-504`).
  It installs the device in the Firecracker jail as `DATA_DISK` (`"data"`) using
  `mknodat` with `FileType::BlockDevice` and `meta.rdev()` (`crates/arca-fc-helper/src/workspace.rs:7`,
  `crates/arca-fc-helper/src/workspace.rs:213-226`).
- **Guest agent.** `arca-fc-agent` listens on vsock (`crates/arca-fc-agent/src/main.rs:1-21`). Workspace startup
  sends `Hello`, `Identity`, and `WorkspaceStart` and checks `WorkspaceReady`
  (`crates/arca-microvm/src/start.rs:15-34`, `crates/arca-microvm/src/start.rs:78-107`).
  `WorkspaceStart` carries settings and secrets (`crates/arca-fc-agent/src/lib.rs:90-95`). A separate
  vsock query reads the running guest's release record (`crates/arca-microvm/src/lib.rs:40-69`).
- **Runner snapshot restore.** `JailRestore` prepares a runner jail from a saved snapshot
  (`crates/arca-fc-helper/src/lib.rs:303-311`, `crates/arca-fc-helper/src/lib.rs:1783-1805`). The Firecracker
  runner then loads and resumes that snapshot (`crates/arca-runners/src/firecracker/mod.rs:787-807`).
- **Unified edge.** A node's `arca-edge` service has Caddy and embedded Tailscale. For tunnel ingress,
  `ingress_setup` links a separate `cloudflared` service to the edge's internal HTTP listener
  (`templates/arca-edge.json:2-9`, `templates/arca-edge.json:17-21`, `docs/ARCHITECTURE.md:31-42`).
  `ingress_sync` refreshes backend addresses and reconciles the Caddyfile
  (`docs/ARCHITECTURE.md:44-48`). Reconciliation reloads Caddy on a running edge
  (`crates/arca/src/service_routes.rs:764-766`, `crates/arca/src/service_routes.rs:798-806`).
- **Databases and messaging.** `postgres-autopg` runs PostgreSQL 18 from `ghcr.io/automagik-si/autopg` and
  provides `DATABASE_URL` (`templates/postgres-autopg.json:2-14`). Its entrypoint provisions an `app` role
  and an `app` database per service (`templates/postgres-autopg.sh:40-51`). `nats-primary` and `nats-replica`
  pin the same NATS 2.14.10 image digest and run JetStream (`templates/nats-primary.json:2-8`,
  `templates/nats-replica.json:2-8`, `templates/nats.json:2-7`). The primary uses `privatePort` to expose its leaf
  port `7422` on the host address selected by `kernel.serviceListenAddresses` (`templates/nats-primary.json:3`,
  `templates/nats-primary.json:15`). The replica dials that port as a leaf remote and mirrors streams
  (`templates/nats-replica.json:3`, `templates/nats-replica.json:11-16`).
- **Node mesh.** `arca-link` pairs nodes over Iroh QUIC, with direct paths and relay fallback
  (`crates/arca-link/src/lib.rs:1-7`, `crates/arca-link/src/path.rs:1-16`,
  `crates/arca-link/src/server.rs:31-36`, `crates/arca-link/src/server.rs:65-89`). The mesh sync exchanges
  membership snapshots over bidirectional streams and tolerates offline peers
  (`crates/arca-link/src/mesh.rs:18-29`, `crates/arca-link/src/mesh.rs:33-63`). Socket forwarding multiplexes
  streams on a peer connection (`crates/arca-link/src/server.rs:410-424`).

## 3. Architecture Overview: Five Active-Active Planes

```mermaid
flowchart TB
    CF["Cloudflare Edge (Multi-Connector Tunnel)"]
    CF --> E1["Node 1: arca-edge (Caddy)"]
    CF --> E2["Node 2: arca-edge (Caddy)"]
    CF --> E3["Node 3: arca-edge (Caddy)"]

    subgraph DC["Datacenter East-West Dual-10GbE Kernel WireGuard Fabric (MTU 8920)"]
      direction LR
      subgraph N1["Baremetal Node 1"]
        S1["Stateless Apps / Gateways"]
        FC1["Cell A Firecracker VMs + Golden Snapshot"]
        PG1["PG 18 Primary (Cell A) + Read Replica (Cell B)"]
        NATS1["NATS JetStream + Garage S3"]
        ST1["StorageBackend: DRBD 9 + LVM-Thin (nvme0/1) or Ceph RBD"]
      end
      subgraph N2["Baremetal Node 2"]
        S2["Stateless Apps / Gateways"]
        FC2["Cell B Firecracker VMs + Golden Snapshot"]
        PG2["PG 18 Primary (Cell B) + Read Replica (Cell A)"]
        NATS2["NATS JetStream + Garage S3"]
        ST2["StorageBackend: DRBD 9 + LVM-Thin (nvme0/1) or Ceph RBD"]
      end
      subgraph N3["Baremetal Node 3 (Optional 3-Node Cluster)"]
        S3["Stateless Apps / Gateways"]
        FC3["Cell C Firecracker VMs + Golden Snapshot"]
        PG3["PG 18 Primary (Cell C) + Read Replica (Cell A/B)"]
        NATS3["NATS JetStream + Garage S3"]
        ST3["DRBD 9 Data + Diskless Quorum Tiebreaker"]
      end
      ST1 <-->|"VLAN-A 10GbE WG: DRBD Sync / RBD Mirror / UFFD Live Migrate"| ST2
      ST2 <-->|"VLAN-A 10GbE WG"| ST3
      NATS1 <-->|"VLAN-B 10GbE WG: PG WAL / NATS RAFT / Caddy Peer / arca-link"| NATS2
      NATS2 <-->|"VLAN-B 10GbE WG"| NATS3
    end

    W["Eco-Witness (arca witness)<br/>Any battery-backed laptop / SBC / phone<br/>(#60;8 MB RAM, 0 tenant data, partition tiebreak only)"]
    N1 -.->|"arca-link Iroh QUIC<br/>(Signed Epoch Lease — failover only)"| W
    N2 -.->|"arca-link Iroh QUIC<br/>(Signed Epoch Lease — failover only)"| W
```

### Plane 0: Fleet-Level Cell Placement & The Eco-Witness (`arca witness`)

#### Active-Active Cell Sharding

- On a **2-node cluster**, tenants shard 50/50 into **Cell A** (primary Node 1, failover Node 2) and **Cell B**
  (primary Node 2, failover Node 1). Steady-state host utilization targets `≤55–60%` so either survivor absorbs
  100% of traffic on single-host failure.
- On a **3-node cluster**, tenants shard 33/33/33 into **Cells A / B / C**. Steady-state host utilization rises
  to `≤65%` (66% usable cluster capacity instead of 50%), and the 3rd baremetal serves natively as the quorum
  witness and diskless DRBD tiebreaker.

#### Eco-Witness Protocol (`crates/arca-witness`)

To eliminate 2-node split-brain without requiring a 3rd datacenter server — and without letting WAN latency ever
touch datacenter performance — Arca introduces **`arca witness`** as a first-class subcommand.

- **Hardware footprint:** Runs on any spare laptop (free UPS via battery), Raspberry Pi, low-power ARM board,
  Android/Linux phone, or tiny VPS. Consumes `<8 MB` RSS, `<0.01%` CPU, and stores only ~4 KB of signed lease
  metadata per cluster (zero tenant files, zero secrets, zero database rows).
- **Transport & Auth:** Connects over **`arca-link` (Iroh QUIC)** with Ed25519 mutual authentication and NAT
  traversal (no public inbound port required on the witness device).
- **Signed monotonic fencing lease.** The witness returns a lease of this form.

  ```json
  {
    "clusterId": "cluster-uuid",
    "resourceId": "tenant_xxx/ws_yyy",
    "epoch": 42,
    "holderNodeId": "node-b-ed25519-pub",
    "fenceTargetNodeId": "node-a-ed25519-pub",
    "issuedAtMs": 1796560000000,
    "ttlMs": 10000,
    "witnessSig": "ed25519-base64"
  }
  ```
- **Invariant 1 — Zero steady-state WAN tax:** When Node 1 and Node 2 can reach each other over VLAN-B
  (`<0.2 ms`), **2-of-3 quorum is satisfied entirely inside the datacenter** (`Node 1 + Node 2`). Writes and
  heartbeats NEVER wait on the Eco-Witness. If the Eco-Witness loses Wi-Fi or sleeps briefly, the datacenter
  continues at 100% throughput with zero stalls.
- **Invariant 2 — Non-leadable judge:** The Eco-Witness can **never** hold a tenant lease, never become a Raft
  data leader, and never trigger a cluster election. It is strictly a Compare-And-Swap (CAS) epoch judge that
  responds to signed failover claims.
- **Invariant 3 — Fence-first, promote-second:** When Node 1 stops heartbeating (after `missed_heartbeats`
  threshold, e.g. `1.5–3.0 s` over BOTH VLAN-A and VLAN-B), Node 2 requests `epoch + 1` from the Eco-Witness.
  The Eco-Witness atomically persists `epoch + 1` via `fsync` and signs the lease ONLY if `epoch` has not
  already been granted to Node 1. Node 2 MUST present the signed lease epoch to execute local fencing
  (`ceph osd blocklist` / `drbdadm primary --force` only with quorum / `pg_ctl promote`) before attaching storage or
  serving traffic. If an isolated Node 1 later reconnects with stale `epoch`, every peer and storage backend
  rejects it immediately.
- **Generalization to 3+ DC nodes:** On a 3-baremetal cluster, each node runs the witness endpoint for volumes
  whose 2 data replicas live on the other 2 nodes — **identical protocol, zero special-case code**.

### Plane 1: East-West Dual-10GbE Kernel WireGuard Fabric

Intra-datacenter east-west traffic MUST bypass userspace overlays (userspace WireGuard / DERP relays cap around
~2–4 Gbps and consume high CPU). Arca configures **Linux in-kernel WireGuard** directly on two separate `10GbE`
physical/VLAN links (`MTU 8920` over `MTU 9000` jumbo-frame VLANs):

| Interface | Physical Path | MTU | Workload | Throughput & CPU (Xeon AVX-512) |
|---|---|---|---|---|
| `wg-arca-stor` | **VLAN-A (10GbE)** | `8920` (on L2 `9000`) | DRBD 9 sync replication, `rbd-mirror`, Firecracker UFFD live-migration stream | Line-rate `~9.4–10 Gbps` (~2–3% CPU); multipath failover onto VLAN-B if link drops |
| `wg-arca-mesh` | **VLAN-B (10GbE)** | `8920` (on L2 `9000`) | PostgreSQL 18 streaming WAL, NATS JetStream cluster routes, Caddy peer proxy, `arca-link` direct LAN hints, Garage S3 sync | Line-rate `~9.4–10 Gbps`, `<0.2 ms` RTT |

- **Zero-trust inside the datacenter:** All storage blocks, VM RAM pages, WAL frames, and internal HTTP traffic
  remain encrypted with ChaCha20-Poly1305 even if datacenter switches are multi-tenant.
- **Control plane isolation:** `arca-link` (Iroh QUIC) automatically prefers `wg-arca-mesh` direct LAN hints for
  intra-DC peers and falls back to Iroh relay/Tailscale only for cross-DC nodes and the remote Eco-Witness.

### Plane 2: Unified Pluggable Storage (`crates/arca-storage`)

Arca introduces a lean Rust `StorageBackend` trait shared by `arca-fc-helper` and `arca-microvm`:

```rust
pub trait StorageBackend: Send + Sync {
    fn create_volume(&self, id: &VolumeId, spec: &VolumeSpec) -> Result<VolumeHandle>;
    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf>; // returns /dev/...
    fn demote_secondary(&self, id: &VolumeId) -> Result<()>;
    fn fence_peer(&self, id: &VolumeId, dead_node: &NodeId, lease: &SignedLease) -> Result<()>;
    fn snapshot_create(&self, id: &VolumeId, snap: &str) -> Result<()>;
    fn sync_status(&self, id: &VolumeId) -> Result<ReplicationHealth>;
}
```

#### Driver A: `DrbdLvmBackend` (Primary Engine for Lean NVMe Baremetal Clusters, e.g. 3 × Dual-NVMe)

- **Why not Ceph on 2-NVMe baremetals:** Ceph's userspace RADOS + BlueStore/RocksDB stack adds ~1.2–2.5 ms per
  4K sync write (10× above NVMe+10GbE wire physics), burns 10–15 GB RAM and 15–35% CPU per node, and `size=3`
  wastes 67% of raw NVMe capacity.
- **Disk layout:** **No local RAID-1.** Create **1 independent LVM-Thin pool per NVMe** (`vg_nvme0/thin0`,
  `vg_nvme1/thin1`).
- **Replication topology (3-node cluster):** Every volume is configured in Linux **DRBD 9** (Protocol C
  synchronous over `wg-arca-stor`, multipath fallback onto `wg-arca-mesh`) with **2 data replicas on distinct
  hosts + 1 diskless quorum tiebreaker on the 3rd host**:
  - **Usable capacity:** **50%** of raw NVMe (e.g., **6 TB usable** from 12 TB raw) while maintaining full
    2-of-3 quorum.
  - **Latency & IOPS:** **~180–300 µs** 4K synchronous writes (`RPO = 0 bytes`); **~25 µs / 600k–1M+ IOPS**
    local reads (100% raw local NVMe, zero network hops).
  - **Failover speed:** Peer already holds `/dev/drbd<N>` in synced `Secondary` state → `drbdadm primary` takes
    **`<5 ms`**.
  - **Overhead:** **`<15 MB` RAM** for `arca-storage` (talking directly to DRBD 9 Generic Netlink + LVM thin
    commands — **zero JVM / zero LINSTOR controller**) and **`~100 MB` RAM / `<1%` CPU** in kernel DRBD 9.
  - **Single NVMe or full-host loss:** Survives any single NVMe failure (zero downtime, online background
    resync) or any full baremetal crash (`RPO = 0`).

#### Driver B: `CephRbdBackend` (Existing Multi-Disk Ceph Baremetal Clusters)

- Reuses existing independent Ceph RBD pools (`incus/arca-workspaces`) with **zero risk to co-located VMs**.
- Configures **`rbd-mirror` (snapshot-mode, 5–15 s incremental deltas)** bound to `wg-arca-stor` (`10GbE` MTU
  8920).
  - **Write latency:** `0 ms` cross-host write tax (pure local Ceph write); **2× aggregate write & read IOPS**.
  - **Graceful live-move:** Quiesced final incremental delta → **`RPO = 0 bytes`**, ~1–2 s cutover.
  - **Hard crash failover:** Eco-Witness signs `epoch + 1` → `rbd mirror image promote --force` + `rbd map` →
    **`RPO = 5–15 s`** for workspace `/data` files (while Postgres WAL and NATS JetStream maintain
    **`RPO = 0`**).

#### Shared Objects & Artifacts: `Garage` (Rust S3)

- For multi-node active-active blobs, build caches, backups, and shared tenant artifacts, Arca ships an optional
  **`garage` template** (pure Rust, CRDT-based S3-compatible object store built specifically for 3-node
  baremetal clusters, `~50 MB` RAM, `R=2` replication over `wg-arca-mesh`).

### Plane 3: Databases, SQLite & Messaging (2×–3× Active-Active Throughput)

#### 1. PostgreSQL 18 (`postgres-autopg` Primary + Hot Read-Replica)

- Extends `templates/postgres-autopg.json` and `templates/postgres-autopg.sh` with native **PostgreSQL 18
  physical streaming WAL replication** over `wg-arca-mesh`:
  - Replication role (`replicator`, `REPLICATION LOGIN`, SCRAM-SHA-256, `pg_hba.conf` restricted strictly to
    `wg-arca-mesh` peer subnet).
  - `synchronous_commit = remote_write` on LAN (`<0.3 ms` RTT → **`RPO = 0`**); configurable fallback to async
    if peer is offline past `sync_standby_timeout` so a single-node outage never wedges writes after lease
    fencing.
- **Zero-waste read scaling (default):**
  - `arca-postgres` automatically exposes **both** `DATABASE_URL` (primary read/write via PgBouncer on `:5432`)
    and **`DATABASE_READ_URL`** (hot standby read-only via PgBouncer on `:5433`, locally routed to the node's
    own replica!).
  - Strict read-your-own-writes safety by default — zero SQL-parsing surprises.
  - **Optional per-service auto-RW splitter:** Services with read-heavy legacy ORMs can opt into
    **`pgdog: true`** (pure Rust PgDog drop-in pooler on `:5432` routing `SELECT` statements automatically to read
    replicas while pinning transactions/writes to primary).
- **Failover:** Witness signs `epoch + 1` → survivor fences old primary → runs `pg_ctl promote` (**~1 s**) →
  `arca-postgres` updates consumer endpoints / PgBouncer target → zero lost committed transactions.

#### 2. SQLite Services (Control Plane & Workspace DBs)

- Continuous WAL frame shipping over `wg-arca-mesh` / NATS JetStream (Litestream/LiteFS-style) to a hot
  read-only SQLite replica on peer nodes:
  - Read endpoints (`/open.json`, `/status/`, analytics, read APIs) serve locally on all nodes (**2×–3×
    throughput**).
  - Write requests proxy over `wg-arca-mesh` (`arca-link`) to the current lease holder; on lease flip, the peer
    promotes its synced SQLite copy in `<200 ms`.

#### 3. NATS JetStream (`nats-cluster` 3-Node RAFT)

- Upgrades `nats-primary`/`nats-replica` cold leaf mirroring to a **native JetStream RAFT cluster** over
  `wg-arca-mesh` (`R=2` streams on 2-node + non-storage witness, or native `R=2/3` on 3-node baremetals).
- Provides true **active-active pub/sub, WorkQueues, KV, and fast intra-DC placement coordination** (~200 ms
  leader election) while eliminating external etcd/Consul dependencies.

### Plane 4: Edge Ingress & Firecracker Sub-Second Failover / Sub-100ms Live Migration

#### Edge Ingress (`arca-edge` + Dual/Tri-Connector Cloudflare Tunnel)

- Deploy `arca-edge` (Caddy) + `cloudflared` on **every baremetal node bound to the SAME Cloudflare Tunnel**:
  - Cloudflare's Anycast edge natively balances connections across all live connectors (**2×–3× ingress
    throughput**) and fails over dead connectors in `<2 s`.
  - Caddy configures **local backend first** (`0 ms`) + **peer node backends over `wg-arca-mesh`** with
    `lb_try_duration 3s` and `lb_try_interval 100ms`.
  - **Result:** Stateless apps get **0 ms failover and 2×–3× single-tenant throughput**; stateful Firecracker
    workspaces hide their entire `~300–500 ms` crash takeover inside Caddy's retry window (**zero client-visible
    HTTP 502s**).

#### Firecracker Unplanned Crash Failover (`~300–500 ms` on DRBD 9, `0 MB` Idle Standby RAM)

1. **Shared Golden Pre-Booted Template Snapshot:** Every host keeps **one** pre-booted Firecracker snapshot of
   `(vmlinux, workspace.ext4)` paused right after `arca-fc-agent` opens its vsock listener. This adapts the
   runner’s `JailRestore` and snapshot load path for workspaces (`crates/arca-fc-helper/src/lib.rs:303-311`,
   `crates/arca-runners/src/firecracker/mod.rs:787-807`). Incremental idle RAM per tenant = **0 MB**.
2. **Takeover sequence on Node 1 crash:**
   - `t = 0 ms`: Heartbeat loss across both `wg-arca-stor` and `wg-arca-mesh` triggers failover.
   - `t + 50–150 ms`: Survivor acquires signed `epoch + 1` lease from `arca-witness` (Eco-Witness on 2-node, or
     Node 3 on 3-node) and fences Node 1.
   - `t + 155 ms`: `StorageBackend::attach_primary` promotes `/dev/drbd<N>` (`<5 ms` on DRBD 9; `~1–2 s` on Ceph
     `rbd-mirror`).
   - `t + 235 ms`: `arca-fc-helper` restores Golden Template Snapshot (`~80 ms`) with `/dev/drbd<N>` mapped as
     `DATA_DISK`.
   - `t + 400 ms`: `arca-fc-agent` injects tenant identity/secrets/network over vsock, mounts `/data`, and
     signals readiness.
   - `t + 420 ms`: `arca-edge` drains buffered HTTP requests into the live microVM (**zero 502s, RPO = 0**).

#### Firecracker Planned Live Migration (`crates/arca-fc-migrate` — `~30–80 ms` Pause)

This sequence supports zero-downtime kernel upgrades, baremetal maintenance, and automatic load rebalancing.

1. **Pre-copy:** Enable Firecracker Dirty Page Tracking (`track_dirty_pages: true`) and stream an initial
   `lz4`-compressed memory snapshot over `wg-arca-stor` (`10GbE`, `~1 GB/s` compressed wire rate).
2. **Quiesced switchover (`~30–80 ms` pause):** Pause VM on source → `fsfreeze` `/data` → capture tiny final
   `Diff` snapshot (`~10–25 MB`) + VM state file → `StorageBackend::demote_secondary` (`~10 ms`).
3. **Post-copy UFFD resume on target:** Target calls `StorageBackend::attach_primary` (`<5 ms`) → launches
   Firecracker `load_snapshot` backed by **`arca-fc-migrate`'s Rust `userfaultfd` (UFFD) pager** → VM resumes
   **immediately**! Any cold page accessed before background streaming finishes is faulted over `wg-arca-stor`
   in `~100 µs`.
4. **Result:** Live TCP sockets, WebSockets, SSH sessions, and agent loops survive baremetal migration
   uninterrupted.

#### Single-Tenant Active-Active Tier (2×–3× Throughput for ONE Heavy Tenant)

Tenants that require horizontal scaling beyond a single host run **stateless Firecracker microVMs on all nodes
simultaneously** (identical RO `workspace.ext4` + ephemeral scratch disk), backed by `postgres-autopg` (Primary
+ Read Replicas), NATS JetStream, and `Garage` S3 — delivering **full N× single-tenant throughput and 0 ms
failover**.

## 4. Phased Implementation Plan (PR-by-PR DAG)

| Phase | PR / Crate | Component | Deliverable & Verification Gate |
|---|---|---|---|
| **P0** | **Design RFC and rollout checks** | `arca` and control plane | Publish this RFC and document the rollout checks, including a non-mutating `2×10GbE` VLAN/MTU probe. |
| **P1A** | **`crates/arca-witness` + `arca witness` CLI** | `arca` | Signed monotonic epoch lease judge over `arca-link` (Iroh QUIC, Ed25519, `fsync` state, non-leadable invariant, chaos partition tests proving zero split-brain under 200 ms / 30% packet-loss WAN). |
| **P1B** | **East-West Dual-10GbE WireGuard Network Profile** | `arca` | Declarative `wg-arca-stor` / `wg-arca-mesh` (MTU 8920) node fabric config + `arca-link` direct LAN hint preference + dual-VLAN health probe. |
| **P1C** | **Dual/Multi-Connector `arca-edge` + Caddy Retry Buffer** | `arca` | Multi-node shared Cloudflare Tunnel connector support + `lb_try_duration 3s` + `wg-arca-mesh` peer upstream generation in `ingress_sync`. |
| **P1D** | **`postgres-autopg` PG 18 Hot Read-Replica (`DATABASE_READ_URL`)** | `arca` | Streaming WAL replica template/wiring, `DATABASE_READ_URL` + PgBouncer `:5433`, optional `pgdog` flag, fenced `pg_ctl promote` integration test. |
| **P1E** | **`nats-cluster` 3-Node JetStream RAFT + Cell Placement** | `arca` and control plane | Replace cold leaf mirroring with active-active JetStream cluster + Cell A/B/C tenant placement in the fleet scheduler + SQLite hot read-replica WAL streaming. |
| **P2A** | **`crates/arca-storage` (`StorageBackend` Trait + `CephRbdBackend` + `DrbdLvmBackend`)** | `arca` | Unified block device trait; `CephRbdBackend` (`rbd-mirror` + blocklist fencing); `DrbdLvmBackend` (native DRBD 9 Generic Netlink + per-NVMe LVM-Thin + diskless tiebreaker, zero JVM). |
| **P2B** | **Firecracker Golden Template Snapshot Restore** | `arca` | Shared pre-booted workspace snapshot (`arca-fc-helper` + `arca-microvm`) + fenced `<500 ms` crash takeover E2E test with zero HTTP 502s through Caddy. |
| **P3A** | **`crates/arca-fc-migrate` (Rust UFFD + `lz4` Live Migration)** | `arca` | Pre-copy diff snapshot + `userfaultfd` lazy post-copy over `wg-arca-stor` achieving `<80 ms` pause time with live WebSocket/TCP continuity test. |
| **P3B** | **`garage` Rust S3 Template + Single-Tenant Multi-Node Tier** | `arca` and control plane | 3-node active-active `Garage` S3 template + stateless multi-node Firecracker workspace mode for 2×–3× single-tenant compute scaling. |

## 5. Failure Mode & Security Invariants

1. **Split-brain impossible:** Storage promotion (`attach_primary`) and Postgres promotion (`pg_ctl promote`)
   **refuse to execute** without a cryptographically valid `SignedLease` whose `epoch` strictly exceeds the last
   locally observed epoch and whose `fenceTargetNodeId` has been fenced.
2. **Eco-Witness compromise bounded:** Because the Eco-Witness holds zero tenant data, zero secrets, and zero
   database credentials — and cannot hold a workload lease — compromising or losing the witness device cannot
   read tenant data or steal workloads. Losing the witness while both DC nodes are up causes zero outage (DC
   nodes keep 2-of-3 quorum).
3. **Zero secret leakage across WireGuard/snapshots:** VM RAM migration streams and storage replication travel
   exclusively over mutually authenticated kernel WireGuard (`wg-arca-stor`) with per-cluster rotated keys;
   Golden Template Snapshots are taken **strictly before** any tenant identity or secret is injected over vsock
   (`arca-fc-agent`).
4. **No single-disk cascade on dual-NVMe hosts:** Separate LVM-Thin pools per NVMe guarantee a dead SSD degrades
   only the volumes placed on that single drive while the live DRBD 9 peer serves traffic uninterrupted.
