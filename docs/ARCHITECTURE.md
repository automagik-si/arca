# Architecture

## Layout

| Crate | What it holds |
|-------|---------------|
| `arca` | the node binary: `serve` (MCP server, approval page, and UI routes), `status`, `init`, `setup-code`, `call`, `watch`, `metrics`, `token`, `oauth`, `link`, `adopt`, `service import`, `import`, `vm-import`, `provider`, `absorb`, `gpu-fabric`, `fabric`, `witness`, `host-network`, `probe`, `templates`, `store`, `shim`, `git` (the Lander), `update` (the kernel update), `version` |
| `arca-kernel` | canonical JSON, digests, node identity, signed desired state, the ownership model |
| `arca-approval` | signed owner approvals, spent once |
| `arca-incus` | the Incus client over the unix socket, a fake Incus, a GET-only recording shim, and the writer (feature `write`) |
| `arca-providers` | the Incus provider plugins are served through |
| `arca-reconcile` | the single reconciler: applies desired state, reverts removed entries, deletes only under an approved plan |
| `arca-mvm-engine`, `arca-microvm`, `arca-fc-api`, `arca-fc-helper`, `arca-fc-agent` | Firecracker microVM runtime engine, workspace/app microVM lifecycle, shared Firecracker Unix API/path checks, privileged static root helper, and in-guest vsock agent |
| `arca-fc-migrate`, `arca-uffd`, `arca-storage`, `arca-witness`, `arca-ws-keeper` | microVM migration transport, userfaultfd memory paging, shared storage/volume leases, external witness, and workspace keeper crate |
| `arca-router`, `arca-cx`, `arca-hostnet` | workload HTTP router/activator, journaled Fractal-CX Firecracker session pools, and host forwarding/firewall root daemon |
| `arca-runners` | GitHub Actions runner pools: the scale set protocol, the controller that starts one fresh VM per job, the launchers and a fake GitHub ([`RUNNERS.md`](RUNNERS.md)) |
| `arca-gpu-fabric` | rented GPU fleet scheduler, watchdog, and metering gateway |
| `arca-provider`, `arca-provider-aws`, `arca-provider-gcp` | cloud provider abstraction, read interfaces, and approval-controlled AWS/GCP lifecycle crates (`arca provider`/`absorb` CLI commands run against offline `--mock` fixtures) |
| `arca-plugin-host`, `arca-import`, `arca-import-normalize`, `arca-import-plugins`, `arca-vmimport` | digest-pinned import plugin host, VM/Linux import planning/application ([`IMPORT-PLUGINS.md`](IMPORT-PLUGINS.md)), and `instance_import` / Ceph RBD disk copy |
| `arca-watch` | the watch-only plugin |
| `arca-netproject` | the shared service project and its bridge, and the tenant projects |
| `arca-postgres` | database instances, their ingress ACL and consumer links |
| `arca-metrics` | the host sampler |
| `arca-alerts` | the alert rules, the evaluator on the sampler's tick, and the Prometheus text export |
| `arca-store` | the node's own SQLite store: metric points and the alert event log |
| `arca-link` | the node link: one endpoint, one-time pairing and byte streams to local sockets |
| `arca-api`, `arca-mcp` | the verb table, the OpenRPC document, and the MCP server |
| `arca-wit` | the WIT world `arca:plugin@0.1.0` |
| `arca-janitor` | a polite, job-based cleanup runner (`arca-janitor`): space reports, growth, clean plans applied by id with every protection checked again, and rule-based insights on where the trash comes from; it depends on no other Arca crate yet ([`README`](../crates/arca-janitor/README.md)) |
| `arca-git` | keeps a repository's main branch on your own machine: merges a change, tests the merged result in a sealed box, and moves the branch with a signed receipt; it is `arca git`, and depends on no other Arca crate ([`GIT.md`](GIT.md)) |

Those are the 41 crates under `crates/`. Beside them: `packages/arca-ui` (the shared browser UI and its build),
`packages/arca-dsh` (the DSH tool adapter), `packages/arca-ci-analysis` (CI failure analysis), `images/` (Firecracker
and app image recipes), `templates/` (the shipped service templates), `schema/` (the OpenRPC document,
`arca.openrpc.json`, and the released `0.1.0` one it is checked against), `ontology/`, `wit/`, `deploy/systemd/`,
`tools/`, and `scripts/`.

The API version, `0.1.0`, is the version of the verb contract in `schema/`. It moves on its own, not with each release.

## Unified ingress

The node's edge service owns the desired record for its Caddy routes, embedded Tailscale, and Cloudflare tunnel.
`ingress_setup` uses the same service write lock and configuration checks as the lower-level service and edge
verbs. It creates or reuses the edge and links a cloudflared service only to the internal HTTP listener.
`action_propose` can prepare setup for owner approval. Credentials travel through `service_secret_set`. The
desired state keeps secret references and proposals carry only configuration fields.

`ingress_status` projects the desired record and selected Incus state into a viewer snapshot. Its route groups
are `public`, `tailnet`, `lan`, and legacy `private`. It reports standalone Tailscale and direct cloudflared
application links as migration warnings. The standalone `templates/tailscale.json` connector, often called
`edge-ts`, is deprecated in favor of embedded Tailscale on `arca-edge`.

`ingress_sync` refreshes backend addresses before the reconciler applies the edge's route policy and Caddyfile.
A running Caddy loads a configuration from `Caddyfile.next`; only one it accepts becomes the file the edge starts from, and
Arca keeps a copy of it on the edge's data volume. What a stop or a failed write leaves open in between is kept in
`edge-certificates/config.json` of the state folder, and the minute look finishes it (`crates/arca/src/edge_config.rs`). Cloudflare tunnel ingress and managed
DNS are derived from public routes only. Pending DNS removals stay in the edge record until reconciliation succeeds.
A public route may carry a certificate of its own (`route::PortCertificate`), for a domain whose DNS is not at
Cloudflare: Caddy gets it by TLS-ALPN-01 on port 443, and the route stays out of tunnel and DNS. The record holds where
the certificate stands, and the rendered file lets Caddy ask the authority only after Arca saw every address of the name
lead to this edge (`crates/arca/src/own_domain.rs`). A thread of `arca serve` takes that look each minute while such a
route waits, and alone starts a request. Caddy orders again at every config load, so Arca counts its loads during a
request, and `edge-certificates/asked.json` in the state folder keeps what was asked and not given for an hour, also after
the route is gone. An issued certificate stays so whatever a look finds.
Tailnet routes bind to the embedded listener. LAN routes permit RFC1918 clients and private routes also permit
clients in the Tailscale address range.

The tenant record also carries an optional display label. `tenant_label_set` updates it independently of the
tenant's identity, project and network allocation.

## The kernel update

Arca updates its own programs with nobody at a terminal (`crates/arca/src/self_update.rs`; operating notes in
[`OPERATING.md`](OPERATING.md), "Keeping Arca up to date: the kernel update"). The parts and why they are split:

- **The schedule is in `serve`; the run is not.** A run restarts the very units that run `serve`, so `serve` only
  decides that a look is due and starts `arca update run` as a transient unit of its own systemd manager. The run is
  one process from the look to the rollback, and nothing it does depends on the node it restarts staying up.
- **The machine, not the node, is the unit of an update.** One machine can run several Arca programs: the installer's
  `arca.service`, the guide's hand-made shim and node, links, a second node with its own copy of the program. The run
  finds them all from the manager's `ExecStart` lines and an `Automagik Arca` version answer, groups them by the file
  their paths resolve to, and replaces each file behind the release. A lock in the manager's runtime directory keeps
  it to one run at a time, and its result is written into every node's state directory it found.
- **Order and proof.** Shims restart first, then nodes, then links, one at a time. A restart counts only when the
  unit is up within `update.healthSeconds`, a node answers on its own socket, the unit then stays the same process with
  no restart for `update.healthSeconds` more, and its own `/proc/<pid>/exe` says the release's version. Anything else
  puts every changed program back and restarts the units again. The proof is the running process, not the file on disk.
- **A run can be cut off.** Before the first rename the run writes `pending.json` into every node's record, and removes
  it when every unit is confirmed or rolled back. A run that finds one settles it first: it finishes the update when
  every unit it names is healthy on the release, and rolls it back otherwise. A release that was rolled back is held
  back until a newer one is published, so a bad release is not retried every six hours.
- **Only a signed release installs.** `SHA256SUMS.sig` must be an Ed25519 signature of `SHA256SUMS` by a key the program
  holds (`RELEASE_KEYS`, verified with ring); the binary and the release's own `install.sh` must match `SHA256SUMS`, and
  the binary must answer `--version` on this machine, before any program is touched. The release workflow signs with a
  key from an environment secret. No key exists yet, so today a node only reports what is available.
- **Only release builds are replaced.** A program older than the release is replaced only when its bytes are the
  published binary of the version it says. A build from a branch is kept, so a node running a branch is never moved
  onto a release it did not ask for.
- **The owner's attention wins.** A node with an owner approval card waiting is not restarted: each `serve` writes its
  count of waiting cards each minute, and the run waits for zero.
- **Where the program cannot be written.** A program on a read-only file system is the OS image's: Arca OS brings its
  `arca` with the OS update, and the kernel update leaves it alone (`os-managed`). A program in a directory only its
  user may not write (a user unit running a program in a system path) gets the release staged in that user's own
  state, with a manifest and its SHA-256; `serve`, `shim` and `link serve` hand over to it (`exec` of the very file
  they hashed) at their start when it is newer than themselves. Staging is refused when another unit runs the program
  and would not hand over.

To build, test and release Arca, read [`docs/BUILDING.md`](BUILDING.md).
