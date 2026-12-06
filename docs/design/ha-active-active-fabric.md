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
touch datacenter performance — Arca will introduce **`arca witness`** as a first-class subcommand.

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
  already been granted to Node 1. Node 2 MUST present the signed lease and fence Node 1 before promoting
  storage or PostgreSQL, attaching the volume, or serving traffic. Ceph will fence the old client with
  `ceph osd blocklist`.
  - On a **3-node DRBD 9 cluster** with a diskless tiebreaker (Plane 2, Driver A), promotion will require both
    native DRBD quorum and the signed Eco-Witness lease.
    [DRBD 9 diskless tiebreaker](https://linbit.com/drbd-user-guide/drbd-guide-9_0-en/#s-configuring-quorum-tiebreaker)
  - On a **2-node DRBD 9 cluster**, the survivor cannot form a native majority after ungraceful peer loss.
    Arca will configure `quorum off` and `fencing resource-and-stonith`. The signed Eco-Witness lease will
    authorize fencing, and the `fence-peer` handler will report success only after the survivor holds the
    valid lease and confirms that the peer has been fenced.
    [DRBD 9 two-node fencing](https://linbit.com/drbd-user-guide/drbd-guide-9_0-en/#s-drbd-reactor-promoter-fencing-2-node)

  If an isolated Node 1 later reconnects with stale `epoch`, every peer and storage backend rejects it
  immediately.
- **Generalization to 3+ DC nodes:** On a 3-baremetal cluster, each node runs the witness endpoint for volumes
  whose 2 data replicas live on the other 2 nodes — **identical protocol, zero special-case code**.

### Plane 1: East-West Dual-10GbE Kernel WireGuard Fabric

Intra-datacenter east-west traffic MUST bypass userspace overlays (userspace WireGuard / DERP relays cap around
~2–4 Gbps and consume high CPU). Arca will configure **Linux in-kernel WireGuard** directly on two separate `10GbE`
physical/VLAN links (`MTU 8920` over `MTU 9000` jumbo-frame VLANs):

| Interface | Physical Path | MTU | Workload | Throughput & CPU (Xeon AVX-512) |
|---|---|---|---|---|
| `wg-arca-stor` | **VLAN-A (10GbE)** | `8920` (on L2 `9000`) | DRBD 9 sync replication, `rbd-mirror`, Firecracker UFFD live-migration stream | Line-rate `~9.4–10 Gbps` (~2–3% CPU); multipath failover onto VLAN-B if link drops |
| `wg-arca-mesh` | **VLAN-B (10GbE)** | `8920` (on L2 `9000`) | PostgreSQL 18 streaming WAL, NATS JetStream cluster routes, Caddy peer proxy, `arca-link` direct LAN hints, Garage S3 sync | Line-rate `~9.4–10 Gbps`, `<0.2 ms` RTT |

- **Zero-trust inside the datacenter:** All storage blocks, VM RAM pages, WAL frames, and internal HTTP traffic
  remain encrypted with ChaCha20-Poly1305 even if datacenter switches are multi-tenant.
- **Control plane isolation:** `arca-link` (Iroh QUIC) will prefer `wg-arca-mesh` direct LAN hints for
  intra-DC peers and will fall back to Iroh relay/Tailscale for cross-DC nodes and the remote Eco-Witness.

### Plane 2: Unified Pluggable Storage (`crates/arca-storage`)

Arca will introduce a lean Rust `StorageBackend` trait shared by `arca-fc-helper` and `arca-microvm`:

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
  - **Failover speed:** In this 3-node topology, promotion of a synced `Secondary` will require both native
    DRBD quorum and the signed Eco-Witness lease. `drbdadm primary` will target promotion in **`<5 ms`**.
  - **Overhead:** **`<15 MB` RAM** for `arca-storage` (talking directly to DRBD 9 Generic Netlink + LVM thin
    commands — **zero JVM / zero LINSTOR controller**) and **`~100 MB` RAM / `<1%` CPU** in kernel DRBD 9.
  - **Single NVMe or full-host loss:** Survives any single NVMe failure (zero downtime, online background
    resync) or any full baremetal crash (`RPO = 0`).

#### Driver B: `CephRbdBackend` (Existing Multi-Disk Ceph Baremetal Clusters)

- The backend will reuse existing independent Ceph RBD pools (`incus/arca-workspaces`) with **zero risk to
  co-located VMs**.
- Arca will configure **`rbd-mirror` (snapshot-mode, 5–15 s incremental deltas)** bound to `wg-arca-stor` (`10GbE` MTU
  8920).
  - **Write latency:** `0 ms` cross-host write tax (pure local Ceph write); **2× aggregate write & read IOPS**.
  - **Graceful live-move:** Quiesced final incremental delta → **`RPO = 0 bytes`**, ~1–2 s cutover.
  - **Hard crash failover:** Eco-Witness signs `epoch + 1` → `rbd mirror image promote --force` + `rbd map` →
    **`RPO = 5–15 s`** for workspace `/data` files. PostgreSQL WAL and NATS JetStream will target **`RPO = 0`**
    on single-host loss, with PostgreSQL durability scoped in Plane 3.

#### Shared Objects & Artifacts: `Garage` (Rust S3)

- For multi-node active-active blobs, build caches, backups, and shared tenant artifacts, Arca will ship an optional
  **`garage` template** (pure Rust, CRDT-based S3-compatible object store built specifically for 3-node
  baremetal clusters, `~50 MB` RAM, `R=2` replication over `wg-arca-mesh`).

### Plane 3: Databases, SQLite & Messaging (2×–3× Active-Active Throughput)

#### 1. PostgreSQL 18 (`postgres-autopg` Primary + Hot Read-Replica)

- Arca will extend `templates/postgres-autopg.json` and `templates/postgres-autopg.sh` with native **PostgreSQL 18
  physical streaming WAL replication** over `wg-arca-mesh`:
  - Replication role (`replicator`, `REPLICATION LOGIN`, SCRAM-SHA-256, `pg_hba.conf` restricted strictly to
    `wg-arca-mesh` peer subnet).
  - With a healthy synchronous pair, `synchronous_commit = remote_write` on LAN (`<0.3 ms` RTT) gives
    **`RPO = 0` across any single-host crash** for acknowledged commits. The primary flushes WAL locally and
    the standby acknowledges after writing WAL into its OS buffer. Surviving simultaneous power loss on both
    hosts with `RPO = 0` requires `on` or `remote_apply` so the standby flushes WAL to durable storage.
    [PostgreSQL commit durability](https://www.postgresql.org/docs/18/runtime-config-wal.html#GUC-SYNCHRONOUS-COMMIT)
  - Arca's configurable PostgreSQL failover timeout will bound how long it waits for an offline peer before
    requesting a witness lease. After acquiring the lease and fencing the peer, Arca will remove that peer from
    `synchronous_standby_names` on the surviving primary, clear the setting if no standby remains, and reload
    PostgreSQL to release waiting commits. When a healthy standby catches up, Arca will restore synchronous
    replication. [PostgreSQL synchronous replication](https://www.postgresql.org/docs/18/warm-standby.html#SYNCHRONOUS-REPLICATION)
- **Zero-waste read scaling (default):**
  - `arca-postgres` will expose **both** `DATABASE_URL` (primary read/write via PgBouncer on `:5432`)
    and **`DATABASE_READ_URL`** (hot standby read-only via PgBouncer on `:5433`, locally routed to the node's
    own replica!).
  - Strict read-your-own-writes safety by default — zero SQL-parsing surprises.
  - **Optional per-service auto-RW splitter:** Services with read-heavy legacy ORMs can opt into
    **`pgdog: true`** (pure Rust PgDog drop-in pooler on `:5432` routing `SELECT` statements automatically to read
    replicas while pinning transactions/writes to primary).
- **Primary failover:** The witness will sign `epoch + 1` and the survivor will fence the old primary, run
  `pg_ctl promote` (**~1 s**), and update consumer endpoints and PgBouncer through `arca-postgres`.

#### 2. SQLite Services (Control Plane & Workspace DBs)

Arca will ship continuous WAL frame streaming in P1E over `wg-arca-mesh` / NATS JetStream
(Litestream/LiteFS-style) to a hot read-only SQLite replica on peer nodes.

- Read endpoints (`/open.json`, `/status/`, analytics, read APIs) will serve locally on all nodes (**2×–3×
  throughput**).
- Write requests will proxy over `wg-arca-mesh` (`arca-link`) to the current lease holder. On lease flip, the
  peer will promote its synced SQLite copy in `<200 ms`.

#### 3. NATS JetStream (`nats-cluster` 3-Node RAFT)

- Arca will upgrade `nats-primary`/`nats-replica` cold leaf mirroring to a **native JetStream RAFT cluster** over
  `wg-arca-mesh` (`R=2` streams on 2-node + non-storage witness, or native `R=2/3` on 3-node baremetals).
- The cluster will provide **active-active pub/sub, WorkQueues, KV, and fast intra-DC placement coordination** (~200 ms
  leader election) while eliminating external etcd/Consul dependencies.

### Plane 4: Edge Ingress & Firecracker Sub-Second Failover / Sub-100ms Live Migration

#### Edge Ingress (`arca-edge` + Dual/Tri-Connector Cloudflare Tunnel)

- Arca will deploy `arca-edge` (Caddy) and `cloudflared` on **every baremetal node bound to the same Cloudflare Tunnel**.
  - Cloudflare's Anycast edge routes traffic to the nearest healthy tunnel connector and switches to an
    available connector on failure. P1C will validate `<2 s` connector failover and **2×–3× aggregate ingress
    throughput**. [Cloudflare Tunnel replicas](https://developers.cloudflare.com/tunnel/configuration/#replicas-and-high-availability)
  - Caddy will prefer the **local backend** and retry against **peer node backends over `wg-arca-mesh`** with
    `lb_try_duration 3s` and `lb_try_interval 100ms`.
  - For stateful Firecracker workspaces, the retry window will cover the targeted `~300–500 ms` crash takeover
    with **zero client-visible HTTP 502s**.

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

Tenants that require horizontal scaling beyond a single host will run **stateless Firecracker microVMs on all nodes
simultaneously** (identical RO `workspace.ext4` + ephemeral scratch disk), backed by `postgres-autopg` (Primary
+ Read Replicas), NATS JetStream, and `Garage` S3 — delivering **full N× single-tenant throughput and 0 ms
failover**.

#### Cross-Cluster Heterogeneous Instance Portability (Fiber OR WAN, Ceph ↔ DRBD)

Arca will move tenants between Ceph and DRBD clusters with a storage-agnostic **`cluster_move`** pipeline over
**`arca-link`**. Iroh QUIC will use a direct LAN WireGuard path when the clusters share fiber and a WAN path
when they are in separate sites.

1. **Stage 1 — Live Pre-Seed.** While the tenant keeps running, take an online copy-on-write snapshot (`rbd snap`
   on Ceph or an LVM-Thin snapshot on DRBD) and stream `zstd`-compressed extents into a volume allocated through
   the destination's `StorageBackend` (`CephRbdBackend` or `DrbdLvmBackend`).
2. **Stage 2 — Iterative Dirty-Block Catch-Up.** Ship changed extents from successive snapshots using
   `rbd export-diff` or reading the LVM-Thin extents identified by `thin_delta`. On a live LVM-Thin pool,
   reserve a metadata snapshot with `reserve_metadata_snap`, read it with `thin_delta --metadata-snap`, and
   release it with `release_metadata_snap`. Run PostgreSQL WAL streaming or logical replication in parallel.
   Repeat until the block delta is a few MiB and PostgreSQL is caught up for cutover.
3. **Stage 3 — Sub-Second Zero-502 Cutover.** The destination will join the tenant's Cloudflare Tunnel connector
   group, forwarding to the source until the handoff. Source `arca-edge` will hold eligible HTTP requests while
   Caddy retries upstream selection (`lb_try_duration 5s`). Quiesce source writes, `fsfreeze` the source guest's
   data filesystem, then ship and durably apply the final block delta and PostgreSQL changes. Fence the source
   before promoting the destination volume and PostgreSQL, then restore the Golden Firecracker Snapshot and
   release waiting traffic once the destination is ready. P3A will validate a sub-second pause, zero HTTP 502s,
   and **`RPO = 0`** for the planned move. [Caddy retry behavior](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#load-balancing)

## 4. Phased Implementation Plan (PR-by-PR DAG)

| Phase | PR / Crate | Component | Deliverable & Verification Gate |
|---|---|---|---|
| **P0** | **Design RFC and rollout checks** | `arca` and control plane | Publish this RFC and document the rollout checks, including a non-mutating `2×10GbE` VLAN/MTU probe. |
| **P1A** | **`crates/arca-witness` + `arca witness` CLI** | `arca` | Signed monotonic epoch lease judge over `arca-link` (Iroh QUIC, Ed25519, `fsync` state, non-leadable invariant, chaos partition tests proving zero split-brain under 200 ms / 30% packet-loss WAN). |
| **P1B** | **East-West Dual-10GbE WireGuard Network Profile** | `arca` | Declarative `wg-arca-stor` / `wg-arca-mesh` (MTU 8920) node fabric config + `arca-link` direct LAN hint preference + dual-VLAN health probe. |
| **P1C** | **Dual/Multi-Connector `arca-edge` + Caddy Retry Buffer** | `arca` | Multi-node shared Cloudflare Tunnel connector support + `lb_try_duration 3s` + `wg-arca-mesh` peer upstream generation in `ingress_sync`. Validate `<2 s` connector failover and `2×–3×` aggregate ingress throughput. |
| **P1D** | **`postgres-autopg` PG 18 Hot Read-Replica (`DATABASE_READ_URL`)** | `arca` | Streaming WAL replica template/wiring, `DATABASE_READ_URL` + PgBouncer `:5433`, optional `pgdog` flag. Test fenced `pg_ctl promote`, write resumption after standby loss, and `RPO = 0` for a single-host crash with `remote_write`. Document the `on`/`remote_apply` requirement for `RPO = 0` on simultaneous dual-host power loss. |
| **P1E** | **`nats-cluster` 3-Node JetStream RAFT + Cell Placement** | `arca` and control plane | Replace cold leaf mirroring with active-active JetStream cluster + `cluster_id`-aware Cell A/B/C tenant placement in the fleet scheduler + SQLite hot read-replica WAL streaming. |
| **P2A** | **`crates/arca-storage` (`StorageBackend` Trait + `CephRbdBackend` + `DrbdLvmBackend`)** | `arca` | Unified block device trait; `CephRbdBackend` (`rbd-mirror` + blocklist fencing); `DrbdLvmBackend` (native DRBD 9 Generic Netlink + per-NVMe LVM-Thin + diskless tiebreaker, zero JVM). |
| **P2B** | **Firecracker Golden Template Snapshot Restore** | `arca` | Shared pre-booted workspace snapshot (`arca-fc-helper` + `arca-microvm`) + fenced `<500 ms` crash takeover E2E test with zero HTTP 502s through Caddy. |
| **P3A** | **`crates/arca-fc-migrate` (Intra-Cluster Live Migration and Cross-Cluster Move)** | `arca` | Pre-copy diff snapshot + `userfaultfd` lazy post-copy over `wg-arca-stor` achieving `<80 ms` pause time with live WebSocket/TCP continuity test. Add the storage-agnostic `cluster_move` block-delta streamer over `arca-link` and validate Ceph ↔ DRBD cutover over shared fiber and WAN. |
| **P3B** | **`garage` Rust S3 Template + Single-Tenant Multi-Node Tier** | `arca` and control plane | 3-node active-active `Garage` S3 template + stateless multi-node Firecracker workspace mode for 2×–3× single-tenant compute scaling. |

## 5. Failure Mode & Security Invariants

1. **Split-brain impossible:** Storage promotion (`attach_primary`) and Postgres promotion (`pg_ctl promote`)
   **refuse to execute** without a cryptographically valid `SignedLease` whose `epoch` strictly exceeds the last
   locally observed epoch and whose `fenceTargetNodeId` has been fenced.
2. **Eco-Witness compromise bounded:** Because the Eco-Witness holds zero tenant data, zero secrets, and zero
   database credentials — and cannot hold a workload lease — compromising or losing the witness device cannot
   read tenant data or steal workloads. Losing the witness while both DC nodes are up causes zero outage (DC
   nodes keep 2-of-3 quorum).
3. **Encrypted migration and secret-free template snapshots.** Intra-cluster VM RAM migration and storage
   replication will travel over mutually authenticated kernel WireGuard (`wg-arca-stor`) with per-cluster
   rotated keys. Cross-cluster block deltas will travel over authenticated `arca-link` (Iroh QUIC), using direct
   LAN WireGuard on shared fiber. Arca will take Golden Template Snapshots **before** `arca-fc-agent` receives
   tenant identity or secrets over vsock.
4. **No single-disk cascade on dual-NVMe hosts:** Separate LVM-Thin pools per NVMe guarantee a dead SSD degrades
   only the volumes placed on that single drive while the live DRBD 9 peer serves traffic uninterrupted.
