# Changelog

What changed in each release of Automagik Arca, in plain words. The newest release is first.

## Unreleased

- **Imported virtual machines move from one Arca node to another, with one approval.** `instance_move_plan` on a node without
  Incus checks a whole batch against a paired node and lists everything that speaks against it. The disks go over Arca Link
  while the guests run. Then each guest stops, boots on the other node and must answer there as it did before. At most one
  copy ever runs, and the old one stays until you finish the move. A guest that may have worked on the other node and
  failed its check is held until you choose a copy.
- One machine can leave a shared tenant on the way and get a new one of its own.
- While a move uses a machine, both nodes refuse to remove it or its tenant, and say which move it is. What a failed move left on
  the other node goes by itself once the two nodes reach each other. If the source is gone for good, you end the move there.
- After a step back to an older release, a machine that was handed over stays stopped on its old node, so it never runs twice.
- Both nodes need this release. A moved machine gets a new address when the two nodes use different ranges. Machines with
  secrets, routes, links, published ports or extra volumes do not move yet; the plan names each. See "Moving imported virtual
  machines to a paired node" in `docs/OPERATING.md`.
- **An operator can move a running workspace to a linked host, as an experiment.** `arca fc-migrate prepare`, `send`,
  `settle` and `finish` move a guest whose disk is a local file, with its memory and its open files. The two hosts sign each
  step, so the guest never runs on both, and `status` says on each host what to do next. Both need the same Firecracker
  version, kernel series and CPU model. The target's Arca does not list the guest yet, so do not use this for a guest that Arca
  must keep managing. It is off by default: `kernel.workspaceMicrovm.liveMove` turns it on, and a guest must have started after that.
- `arca fc-migrate resolve` is gone, and with it the option to resume the source on an operator's word. After a cut, `settle`
  asks the target for its signed record. Settle any open move with the old release before you update.
- **A machine whose disk hangs for a while no longer drops out of the fleet view for that reason.** Arca waited for the small
  files of its link to the other machines on the same threads that send its heartbeats. On a machine with one or two cores,
  and at times on a larger one, the others then showed it as suspect or silent although it ran. Nothing was stopped or moved.
- When you make a pairing link, or join or remove a machine, on a node with such a disk, Arca no longer says that it failed
  while the disk still makes the change. It waits for the disk and says what was saved, so the answer can take longer. If the
  machine that joins has already given up before the node starts to write its files, its pairing link stays usable and
  neither side lists the other.
- A machine that you remove is now disconnected at once, also at the moment it connects or if your node opened the
  connection. It could stay connected.

## 0.167.0 (2026-12-29)

- **A public route can serve a customer's own domain, wherever its DNS is.** Add the route with
  `"certificate": "tls-alpn"`, and the customer points one DNS record at the node. The edge then gets and renews the
  certificate over its own port 443, without Cloudflare. Nothing is asked of the certificate authority until the name really
  reaches the edge, and the answer says what is missing. Routes you have keep their certificates as they are. It needs an
  edge, so a node without Incus cannot do it yet. See "A domain whose DNS is not at Cloudflare" in `docs/OPERATING.md`.
- **One bad route no longer takes the other sites down at the next start of the edge.** The edge starts only from a config
  that its Caddy took. `route_add` now refuses a route that needs Cloudflare's DNS challenge while the edge has no
  `CLOUDFLARE_API_TOKEN`, and a name with an `xn--` label that is no punycode: Caddy refused the whole config for either.
  A config that Caddy runs and that could not be saved is saved within a minute, and one it refused is said in `route_list`.
  For a config written while the edge was stopped, an existing edge gets the check with the template's new entrypoint
  (`service_reconfigure`).

- feat(routes): certificates for domains whose DNS is not at Cloudflare (#647)

## 0.166.0 (2026-12-29)

- **An imported Linux VM is now shut down properly.** Stop and Restart asked the guest to shut down, but its kernel had no keyboard
  driver to hear it, so after 35 seconds Arca killed it, which is a power cut for the guest. The guest kernel now has the driver,
  the guest has 70 seconds, and the answer says whether it was a clean shutdown or a forced one.
- **When the host stops or restarts, also into a new Arca OS version, Arca first shuts down all workspaces and imported VMs,** all at
  once and within about 85 seconds. They start again with Arca, as before. An update or a restart of Arca alone leaves them running.
  **The unit that runs Arca has to allow it:** a system unit needs `After=dbus.service` and at least 90 seconds to stop. The unit in
  an Arca OS 2 image has the first only once that image brings it. With the installer's own service on Ubuntu, Arca gets 5 seconds,
  which is enough to ask the guests but not to wait for them. See "When the host stops or restarts" in `docs/OPERATING.md`.
- **`arca call` waits for a removal as long as for a Stop,** and a call that names a linked node waits as long as one to this node. They
  gave up after 60 and 30 seconds, while the node went on.
- A VM keeps the kernel it started with. After this update, put the new `vmlinux` in place and start each imported VM once more. That
  one stop is still forced, unless you run `reboot` inside the VM first, which ends it cleanly.

- fix(microvm): shut Firecracker guests down cleanly (#641)

## 0.165.0 (2026-12-29)

- **`arca git`: the checks' own `/tmp` is private**, whatever the Lander's umask, and they can see that the host has cgroup v2.
- **`arca git init` imports the tags too**, and the checks see them. A pass counts only while the tags are the same.

- feat(git): let Arca's own Lander check Arca (#648)

## 0.164.0 (2026-12-23)

- fix(gpu-fabric): meter Verda spot slots from live price_per_hour plus disk (#646)

## 0.163.0 (2026-12-23)

- fix(gpu-fabric): bound floor queue and add cold-start boot hint (#644)

## 0.162.0 (2026-12-23)

- feat(gpu-fabric): add a watchdog, model lists and a floor fallback (#638)

## 0.161.0 (2026-12-23)

- **New command `arca git`: every Arca release now brings the Lander.** It needs no Arca node, and there is nothing more to
  install. The separate `arca-git` program stays, with the same commands.
- **A copy of somebody's repository can follow it.** Each update is merged, tested with your own checks, and waits for your
  yes. [How it works](docs/GIT.md).

- feat(git): arca git, so every release brings the Lander (#632)
- fix(gpu-fabric): rent one recorded Verda spot machine per demand (#640)

## 0.160.0 (2026-12-23)

- **You can approve from another page of yours, such as your Void, with the passkey you already have.** Name the page in
  `approval.pages`. It works for actions only: passkeys, apps, GitHub connections, OS updates and signing in stay on the node's own
  page. See "Approving from another page of yours" in `docs/OPERATING.md`.

- feat(approval): approve actions from the owner's other pages, such as Void (#639)
- feat(gpu-fabric): rent Verda spot machines with or without a kept disk (#635)

## 0.159.0 (2026-12-23)

- Repeating a large copy with `arca import apply` no longer needs `--max-silence 600`, which 0.152.0 told you to add. Reading on
  the source now counts as moving data, also when the source compares files for hours and sends nothing. A source that hangs is
  still stopped after 60 minutes.
- When Arca ends during an import, all processes of that copy on this machine end at once. If one is still there, the next apply
  says that an earlier copy is still ending and when to run it again. Arca ends no process on the source: after a lost
  connection rsync there can read on until it next has something to send, for hours with a large database folder. A retry
  meanwhile is safe, only slower.
- A repeated copy no longer joins two equal files that were one hard-linked file in the first attempt.
- Install the new `arca-import-ssh-linux` and its manifest with this release.

- fix(import): do not stop a copy while the source still reads (#619)

## 0.158.0 (2026-12-22)

- **A machine with Arca OS 2 can be updated remotely,** with the steps the older machines already have: `os_update` shows
  what is there, and `os_update_apply` stages a version, restarts into it, retries it or goes back, each with your approval.
  The card names the version and the SHA-256 of its release, and exactly that one is installed. A version that leaves the
  machine less reachable than before falls back by itself. It needs an OS image that holds the update step; no image
  published before this release does. See "On Arca OS 2" in `docs/OPERATING.md`.
- New step `follow` of `os_update_apply`: an Arca OS 2 machine takes its releases from another source or channel.
- `lastErrorKind` of `os_update` can now be `space`: a disk of the machine has no room for the update.
- **`service_status` and `service_list` say why a GPU service did not start, or that its removal did not finish**, as
  `stoppedBecause`. Before, both looked like a service that somebody had stopped. The reason has the exit code or signal, and
  not what the program wrote: that is in `service_logs`. The answers of a create, a start and a restart no longer have the
  program's last lines either.
- `arca call action_approve` waits ten minutes instead of one. When a wait runs out, `arca call` says whether the node got the
  call and may still be working on it, or nothing was started.
- The guide has the set-up steps of GPU services for a Linux machine with a shell, and what has run on a real card.

- feat(os2): update a machine with Arca OS 2 remotely (#614)
- fix(gpu): say in the status why a GPU service did not start or go (#624)

## 0.157.0 (2026-12-22)

- **A release now has the root helper of Firecracker microVMs**, `arca-fc-helper-<version>-linux-x86_64`, with its checksum in
  `SHA256SUMS`. Until now you had to build it yourself, and hosts kept an old one after an upgrade. On a host that has the
  helper, download the `install.sh` of the release you are going to and type `sudo sh install.sh --fc-helper`, then upgrade
  Arca. It checks the file, keeps the old helper as `arca-fc-helper.previous`, and prints the command that goes back. No
  microVM stops.
  - **The helper goes first, then Arca, while no runner job is running.** With the older helper, the runner pools of a newer
    Arca may take no job.
  - It does not put an older helper over a newer one unless you name the version, and it refuses a folder that others than
    root may write.
  - Nothing else replaces the helper: neither Arca's updater nor a normal run of `install.sh`.
  - Arca says in its log at start, and `install.sh` after an upgrade, when the helper is not the release's.
  - `arca-fc-helper --version` says which release it is from.
  [Install or update the root helper](docs/RUNNERS.md#install-or-update-the-root-helper) has the details.

- fix(fc-migrate): keep the runtime alive while a hook of a cluster move blocks (#621)
- feat(release): ship the Firecracker root helper and let root install it (#623)

## 0.156.0 (2026-12-22)

- feat(mvm-engine): compute what a pool may offer in one pure function (#631)
- fix(fleet): read memory pressure in percent when ranking nodes (#633)
- feat(git): a copy of a repository gets updates its owner accepts or refuses (#626)
- feat(alerts): say when ci jobs wait and what holds them (#630)

## 0.155.0 (2026-12-22)

- feat(runners): let the firecracker engine keep running jails (#627)
- feat(runners): keep a record of each job machine on disk (#628)

## 0.154.0 (2026-12-22)

- **New program `arca-git`, first version: a repository's main branch can live on your own machine.** It takes a change from
  `alex-serve land`, merges it, runs the repository's checks on the merged result in a sealed box, and moves the branch with a
  signed receipt. A change to the checks themselves waits for a person. A hosting site can stay as a copy. It is not in the
  release files yet: build it from source. [What it does and does not protect against](docs/GIT.md).

- feat(git): add arca-git, which lands changes on a branch kept on your own machine (#625)

## 0.153.0 (2026-12-22)

- fix(runners): close scale-set sessions cleanly on stop and stabilize snapshot key (#620)
- chore(claude): disable commit and PR attribution trailers (#622)

## 0.152.0 (2026-12-22)

- **An import copies the source again on every `arca import apply`, unless you add `--resume`.** Before, an apply that had
  been stopped halfway could deliver its days-old copy as the last one, with a new plan and without an error. After a dry run
  Arca even told you to use `--resume`, which did the same. Now:
  - without `--resume`, Arca first checks that the source answers, then deletes the earlier image and makes a new one. The SSH
    plugin keeps the files it already has, transfers what differs, and then compares the checksum of every file;
  - `--resume` says how old the copy is, and is refused with `--source-fenced`, because Arca cannot tell whether the source was
    already stopped then. If the upload of a last copy fails, run apply again without `--resume`;
  - the result has `copy` with `started_at`, `age_seconds` and `reused`, and a failed apply names its folder;
  - `plan`, `apply` and the error about `--source-fenced` say what to stop on the source before the last copy.
- A copy may take longer than an hour. It is now stopped after 60 minutes in which no data moves, instead of 60 minutes in
  all. `arca import apply --max-silence <minutes>` allows more. Give it 600 when you repeat a copy of more than about 180 GB:
  the source can then compare files for over an hour without a sign.
- When files disappear on the source during the copy, as they do on a machine that runs, a rehearsal goes on and says so. A
  last copy stops and says that something on the source still writes.
- `arca-import-ssh-linux` now copies a machine that runs Docker or has snaps. It took their mounts for more data disks and
  refused. It still refuses a second disk or partition, NFS, FUSE and a Docker volume on its own disk, and the error now names
  them: `the source has filesystems that the import does not copy: /data (ext4)`.
- The plugin now also refuses a btrfs root, disks, NFS and FUSE below `/run`, `/tmp`, `/dev` or `/boot`, and a machine whose LXD
  or Docker snap has storage of its own. It accepted the first two before and left their data out without a word.
- Install the new `arca`, the new plugin and its manifest, and make a new plan. Make it while everything on the source still
  runs: Docker unmounts a volume that has its own disk when it stops, and Arca does not see the disk then.
  [Import a Linux VM](docs/IMPORT-PLUGINS.md) has the steps.

- fix(import): copy Docker machines over SSH, and never deliver an old copy (#615)

## 0.151.0 (2026-12-22)

- **A node that makes changes and has no templates directory gets one when this release starts,** with the shipped
  templates it can run. That is for Arca OS 2, where nobody can run `arca templates install`. A node that has the directory
  keeps it as it is. A template you edit or delete stays that way at later starts.
- **This gives tenants nothing new to create from.** A node with tenants is offered only the GPU templates, which no tenant
  can use. On a node that adds tenants later, a tenant's `service_create` is refused until you delete the file
  `.offered-by-arca` in the templates directory. See "Templates on a node without a shell" in `docs/OPERATING.md`.
- New, and **not yet run on a real card**: a node without Incus can run your own services on its NVIDIA cards, in a container
  on the host's kernel. **It is off** until root adds `"gpuServices": true` to `/etc/arca/firecracker.json` and the node's
  config has `gpuServices`. It also needs `crun` 1.31 or newer. If you ran a draft of it, remove its services before you
  update, because their data volumes are left behind.
- **Install this release's `arca-fc-helper` before you add root's key, and remove the key before you go back to an older
  helper.** Arca's own update does not install the helper. An older one refuses every command that needs its settings
  while the key is in the file, also as `false`. No microVM can then be started or stopped, and an Arca whose config has
  `workloads` or `gpuServices` does not start at its next restart.
- `arca templates install` has three new templates for it: `gpu-look`, `gpu-look-all` and `gpu-llama`.
- An app or function image whose packed layers are already over the 4 GiB limit is refused before the first layer is
  fetched.

- feat(gpu): run the owner's NVIDIA services with crun on a node without Incus (#611)

## 0.150.0 (2026-12-22)

- Arca now keeps a Firecracker app running by itself when the app was created from a template with `autostart`: from its
  create, after each restart of Arca, and after a request to it has failed. `instance_stop` keeps it off.
- **Every other Firecracker app stays idle after a restart of Arca, this update included,** until a request wakes it or you run
  `instance_start`, as before: those created without `autostart`, and all that were moved from Incus, whatever their
  `autostart` says. No request reaches a tunnel or a Tailscale connector, so one that was moved from Incus stays down after
  each update until you run `instance_start` for it.
- `instance_restart` of a Firecracker app keeps the app wanted. When its start fails, or Arca ends during the restart, an app
  with `autostart` is started again by Arca, and any other by its next request. Before, it was left stopped.
- A stop of a Firecracker app gives open streams 10 seconds and then the app 10 seconds of its own. Before, they shared 15.
  `service_status` says `stopping` until the microVM is gone and nothing uses the data volume, and `starting` while it boots.
- When Arca stops or restarts, it first stops its Firecracker apps cleanly, those that are still starting too. That can take
  25 seconds.
- `service_status` says in its `note` when the host has too little free memory for an app that Arca should run, and the overview
  names the states `starting`, `stopping` and `idle`.
- With a workload rootfs built from this release, a stop signals an app's entrypoint alone (`KillMode=mixed`), as a container
  engine does. An entrypoint that starts other processes must pass the signal on.

- feat(workloads): run a standalone Omni in one microVM (#609)

## 0.149.0 (2026-12-22)

- **Check your Firecracker image folder before you install this release's `arca-fc-helper`.** Arca's own update leaves the
  installed helper in place. The new one takes a kernel, a root file or a scratch disk template only when it is root's and
  nobody else may write it. The same goes for every folder on the way to it. Runner jobs, workspaces, imported VMs and apps do
  not start with:
  - a file that a user still owns, for example one put there with `sudo mv`, `cp -a` or `rsync -a`;
  - a file with mode 0664;
  - a link into a folder that a group or others may write, or through one, `/tmp` included.

  To look, run `sudo namei -l <file>` for each file in the `images` folder of `/etc/arca/firecracker.json`. To fix one, run
  `sudo chown root:root <file>` and `sudo chmod go-w <file>`, and the same for a folder. The error names the file or folder and
  gives these commands.
- The helper no longer accepts an app image as a guest's kernel or root file. This does not yet guarantee which kernel runs.
- A workspace import checks the kernel and the root file before it stops the old VM. `instance_restart` of a workspace or an
  imported VM does the same, and leaves the guest running when a file is refused or missing.
- When the node's configured root file is refused or missing, a workspace still starts with the one it had. The answer and
  Arca's log now say so: `started with <old>; <new> was refused: <reason>`.

- fix(fc-helper): take kernels, root files and scratch disks only from root's files (#613)

## 0.148.0 (2026-12-19)

- chore(toolchain): upgrade Rust to 1.100.1 and adopt Cargo 1.100 lints (#606)

## 0.147.0 (2026-12-18)

- feat(workloads): sync template secrets on Firecracker reconfigure and update (#605)

## 0.146.0 (2026-12-18)

- feat(workloads): add localOciDir source and pool hostDestinations (#604)

## 0.145.0 (2026-12-18)

- fix(images): harden Live Bulletin OIDC login (#546)

## 0.144.0 (2026-12-17)

- feat(os-update): wire incus-osd OTA state and approval-gated apply (#601)

## 0.143.0 (2026-12-17)

- feat(vm-import): add authenticated cold pull export (#600)

## 0.142.0 (2026-12-15)

- chore(templates): update Alex to the sha-1837433 multi-arch image (#595)

## 0.141.0 (2026-12-15)

- fix(firecracker): flush and unmount app data before teardown (#593)

## 0.140.0 (2026-12-15)

- feat(firecracker): support bounded ephemeral mounts for apps (#591)

## 0.139.0 (2026-12-14)

- feat(templates): ship alex firecracker app template (#589)

## 0.138.0 (2026-12-14)

- feat(gpu-fabric): enforce compute profiles and retry before streaming (#587)

## 0.137.0 (2026-12-14)

- feat(gpu-fabric): add leased slot registry and harden unattended billing (#584)

## 0.136.0 (2026-12-14)

- fix(arca-ui): guard cutover proposals and keep checklist badges aligned (#583)
- fix(provider-gcp): skip SQL Admin for Cloud Run targets without SQL volumes (#581)
- fix(provider): raise registry refresh limits to 256 pages and 16 MiB (#579)
- feat(gpu-fabric): bound paid leases and stopped disks with durable budgets (#577)

## 0.135.0 (2026-12-14)

- feat(provider-aws): gate native compute lifecycle on passkey approvals (#575)

## 0.134.0 (2026-12-14)

- fix(provider-gcp): correct Cloud Run discovery and handle disabled APIs (#574)

## 0.133.1 (2026-12-14)

- feat(ui): add resource costs, providers, GPU controls and absorption plans (#573)

## 0.133.0 (2026-12-14)

- feat(provider-aws): add federated read-only inventory and native quotes (#571)
- feat(provider-gcp): gate native compute lifecycle on journal approvals (#570)
- feat(provider-gcp): add federated read-only inventory and native placement quotes (#569)
- feat(provider): journal budget reservations and fence offline execution (#568)
- feat(provider): expose offline inventory and signed absorption plans through CLI and MCP (#566)
- feat(provider): plan service absorption and sign efficiency proofs (#565)

## 0.132.0 (2026-12-13)

- feat(provider): add read-only inventory and signed placement policy (#564)
- Extract the verified stdio plugin host and freeze import v1 compatibility (#563)
- fix(arca-dsh): check the tool definition selected by DSH 0.3 (#561)

## 0.131.0 (2026-12-13)

- feat: import Linux VMs through digest-pinned source plugins (#558)
- fix(fc-helper): release file locks explicitly before closing descriptors (#560)
- Run imported ext4 images as standalone Firecracker VMs (#556)

## 0.130.0 (2026-12-12)

- feat: zero-Incus HTTP ingress over arca-link, tenant routes, and local workspace storage (#552)

## 0.129.0 (2026-12-12)

- feat(gpu-fabric): add streaming inference gateway and GPU rental watchdog (#554)

## 0.128.0 (2026-12-12)

- feat(arca): support tenants on Firecracker-only nodes (#548)
- fix(images): handle early-close BrokenPipeError in live-bulletin test client (#544)

## 0.127.0 (2026-12-11)

- feat(images): add generic arca-live-bulletin OCI image and publish workflow (#542)

## 0.126.0 (2026-12-11)

- feat(tools): add fail-closed offline PII guard core behind ZeloBackend (#540)

## 0.125.0 (2026-12-11)

- fix(workloads): cache Firecracker digests and extend lifecycle timeouts (#538)

## 0.124.0 (2026-12-11)

- feat(workloads): support rollback-safe service_update on Firecracker apps

## 0.123.0 (2026-12-11)

- feat(storage): add dynamic NVMe thin-pool hot-add and free-space placement (#535)

## 0.122.0 (2026-12-10)

- fix(images): decouple request-log index build from boot readiness (#531)

## 0.121.0 (2026-12-10)

- feat(images): add standalone LiteLLM + loopback Postgres Firecracker App image (#527)

## 0.120.0 (2026-12-09)

- fix(workloads): accept Firecracker create grants and add public egress (#525)

## 0.119.0 (2026-12-09)

- feat(fleet): add the advisory fleet plane and Canvas stream (#524)

## 0.118.0 (2026-12-09)

- chore(link): bump iroh from 1.4.1 to 1.6.0 (#523)

## 0.117.0 (2026-12-09)

- feat(router): activate Firecracker apps and functions (#522)

## 0.116.0 (2026-12-09)

- feat(mvm-engine): build OCI images and add app and function guests (#521)

## 0.115.0 (2026-12-09)

- feat(cx): add journaled Fractal-CX pools and signed sessions (#520)

## 0.114.0 (2026-12-09)

- feat(metrics): add native sysupdate and smartctl host readers (#519)
- feat(mvm-engine): add journaled lifecycle and pool admission (#518)

## 0.113.0 (2026-12-09)

- feat(node): make Incus configuration optional (#517)

## 0.112.0 (2026-12-09)

- fix(fc-agent): use RNDADDENTROPY and RNDRESEEDCRNG when seeding guest RNG (#515)

## 0.111.0 (2026-12-09)

- fix(deps): sync workspace crate versions in Cargo.lock to 0.110.0 (#516)
- refactor(mvm-engine): extract the Firecracker engine and userfaultfd pager (#514)

## 0.110.0 (2026-12-09)

- feat(tailscale): native OAuth key minting and device cleanup (#512)

## 0.109.0 (2026-12-08)

- fix(workspace): recover Firecracker workspaces after host crashes (#513)

## 0.108.0 (2026-12-08)

- fix(incus): send incus protocol on tenant image import copy (#511)

## 0.107.0 (2026-12-08)

- feat(service): support hot online data volume growth in service_reconfigure (#509)

## 0.106.0 (2026-12-08)

- feat(witness): add cosign-signed arca-witness OCI image and workflow (#510)

## 0.105.0 (2026-12-08)

- perf(ci): cut wiring/sampler/compaction test timeouts, consolidate remaining test binaries, and pre-bake runner deps (#508)
- perf(ci): consolidate integration test binaries and shard nextest in ci.yml (#505)

## 0.104.0 (2026-12-08)

- feat(elastic): add per-replica host cgroup signals and replica_signals verb (#507)

## 0.103.0 (2026-12-08)

- perf(ci): path-gate ci.yml, tune dev dep opt-level, adopt nextest, and cut slow test bottlenecks (#504)

## 0.102.0 (2026-12-08)

- fix(firecracker): enable CONFIG_BLK_DEV_WRITE_MOUNTED for loop mounts (#503)

## 0.101.0 (2026-12-08)

- fix(runners): reset job runner umask to 022 and restart journald (#502)

## 0.100.0 (2026-12-07)

- feat(firecracker): enable ext4 casefold and loop in guest kernel (#501)

## 0.99.0 (2026-12-07)

- fix(firecracker): include containernetworking-plugins for Trixie debootstrap (#500)

## 0.98.0 (2026-12-07)

- chore(firecracker): pin workspace rootfs to automagik v3.192.0 and include /opt/omni (#499)

## 0.97.1 (2026-12-07)

- fix(doctor): mint turnId and send inviteCode on stream (#498)

## 0.97.0 (2026-12-07)

- fix: deflake CI and harden HA recovery (#496)

## 0.96.0 (2026-12-07)

- fix(ha): harden witness, storage, takeover, migrate, garage, and fabric (#494)

## 0.95.0 (2026-12-07)

- feat(ha): ship Garage S3 and stateless active-active replica plans (#492)

## 0.94.0 (2026-12-07)

- feat(ha): add Firecracker live and cross-cluster migration (#490)

## 0.93.0 (2026-12-07)

- feat(ha): add NATS JetStream clustering and active-active cell placement (#489)

## 0.92.0 (2026-12-07)

- feat(ha): restore golden workspace snapshots during fenced takeover (#486)

## 0.91.0 (2026-12-07)

- feat(storage): add witness-fenced Ceph and DRBD backends (#484)

## 0.90.0 (2026-12-07)

- feat(ha): postgres-autopg PG 18 hot read-replica, DATABASE_READ_URL, and witness-fenced promotion (#482)

## 0.89.0 (2026-12-06)

- feat(ingress): per-group Cloudflare tunnels, health-gated connectors, and Caddy mesh retry buffer (#477)

## 0.88.0 (2026-12-06)

- feat(ha): declarative dual-10GbE WireGuard fabric, arca-link LAN hints, and witness client hardening (#475)

## 0.87.0 (2026-12-06)

- feat(group): staggered rolling group_update and group-aware service_follow (#474)

## 0.86.0 (2026-12-06)

- fix(cargo): sync arca-witness workspace version in Cargo.lock (#473)
- feat(witness): add signed epoch leases and witness CLI (#466)
- feat(group): redundancy group desired-state record and status (#461)

## 0.85.0 (2026-12-06)

- feat(tenants): add tenant_caps_set and service_reconfigure limits (#464)

## 0.84.0 (2026-12-06)

- Merge pull request #459 from automagik-si/feat/457-runner-proof-a1

## 0.83.0 (2026-12-06)

- feat(workspace): pin Automagik 3.188.6 in Firecracker rootfs and emit DEEPSEEK_API_KEY_FILE (#458)

## 0.82.0 (2026-12-05)

- feat(workspace): pass Firecracker workspace LLM gateway config and RAM-only keys (#453)

## 0.81.0 (2026-12-05)

- feat(approval): progress, receipt, pending queue and theme on /ap pages (#455)

## 0.80.0 (2026-12-05)

- fix(arca): cap serve Tokio worker threads (#454)

## 0.79.1 (2026-12-04)

- Merge pull request #447 from automagik-si/feat/446-arca-dsh-optional-router-origin

## 0.79.0 (2026-12-04)

- Merge pull request #445 from automagik-si/fix/444-kernel-pages-arca-ui

## 0.78.0 (2026-12-04)

- Merge pull request #443 from automagik-si/refactor/442-arca-ui-public-scope
- Merge pull request #436 from automagik-si/feat/one-ui-stage3-retire-legacy-ui
- feat(arca-dsh): add standalone external Automagik DSH plugin (#441)

## 0.77.1 (2026-12-04)

- Merge pull request #439 from automagik-si/test/360-runner-residue-flake
- Merge pull request #438 from automagik-si/test/437-flaky-browser-start
- Merge pull request #435 from automagik-si/feat/one-ui-admin-owner-ops

## 0.77.0 (2026-12-03)

- Merge pull request #433 from automagik-si/feat/one-ui-stage1-node-telemetry

## 0.76.2 (2026-12-03)

- Merge pull request #434 from automagik-si/feat/one-ui-stage6-open-ir-ui

## 0.76.1 (2026-12-03)

- Merge pull request #432 from automagik-si/feat/one-ui-stage4-ap-chief-ui

## 0.76.0 (2026-12-03)

- Merge pull request #427 from automagik-si/feat/one-ui-stage2-invitee-ui
- Merge pull request #431 from automagik-si/feat/one-ui-stage3-kernel-approvals

## 0.75.0 (2026-12-03)

- Merge pull request #429 from automagik-si/feat/one-ui-stage3-canvas-approvals-ui
- Merge pull request #430 from automagik-si/fix/onboard-acp-local-bin-search

## 0.74.0 (2026-12-03)

- Merge pull request #428 from automagik-si/fix/426-g7-refusals
- Merge pull request #424 from automagik-si/fix/419-status-available-not-newer

## 0.73.0 (2026-12-03)

- Merge pull request #423 from automagik-si/feat/stage5-real-onboard-doctor

## 0.72.0 (2026-12-03)

- Merge pull request #425 from automagik-si/feat/ing-g7-cloud-front-dns-adopt

## 0.71.1 (2026-12-03)

- Merge pull request #422 from automagik-si/feat/one-ui-stage1-admin-ui

## 0.71.0 (2026-12-03)

- Merge pull request #420 from automagik-si/fix/417-agent-call-deadline
- Merge pull request #421 from automagik-si/test/418-pileup-settle-reads

## 0.70.0 (2026-12-03)

- Merge pull request #416 from automagik-si/feat/410-workspace-release-status-2

## 0.69.0 (2026-12-03)

- Merge pull request #415 from automagik-si/test/411-fc-review-tests-2

## 0.68.0 (2026-12-03)

- Merge pull request #412 from automagik-si/fix/409-converged-removed

## 0.67.0 (2026-12-03)

- Merge pull request #408 from automagik-si/feat/ing-g5-unified-ingress-verbs

## 0.66.0 (2026-12-03)

- Merge pull request #407 from automagik-si/fix/366-fc-crash-mid-start

## 0.65.0 (2026-12-03)

- Merge pull request #403 from automagik-si/feat/ing-g3-tsnet-edge
- Merge pull request #406 from automagik-si/fix/366-fc-clean-ebusy
- Merge pull request #405 from automagik-si/fix/366-fc-stop-failed-start

## 0.64.1 (2026-12-03)

- Merge pull request #404 from automagik-si/fix/install-incus-csv-compat

## 0.64.0 (2026-12-03)

- Merge pull request #401 from automagik-si/feat/ing-g4-cloudflare-tunnel-edge
- Merge pull request #402 from automagik-si/ci/rel-dev-moved

## 0.63.0 (2026-12-03)

- Merge pull request #400 from automagik-si/feat/ing-g2-tenant-label

## 0.62.0 (2026-12-03)

- Merge pull request #399 from automagik-si/feat/one-ui-1c-onboard-install-embed
- Merge pull request #398 from automagik-si/feat/ing-g1b-edge-publish-workflow
- Merge pull request #396 from automagik-si/fix/366-all-fc-4-start-gate

## 0.61.0 (2026-12-02)

- Merge pull request #397 from automagik-si/feat/ing-g1-edge-tsnet-spike
- Merge pull request #395 from automagik-si/feat/one-ui-1b-self-hosted-ui
- Merge pull request #394 from automagik-si/feat/366-all-fc-3-follower

## 0.60.0 (2026-12-02)

- Merge pull request #393 from automagik-si/fix/339-uid-pool-ranges
- Merge pull request #392 from automagik-si/feat/366-all-fc-2-import-workspace

## 0.59.0 (2026-12-02)

- Merge pull request #391 from automagik-si/feat/366-all-fc-1-every-tenant

## 0.58.0 (2026-12-02)

- Merge PR 390: start a Firecracker workspace from the node's current root image (#366 light; Neon SHIP at 870ef40f)
- Merge PR 389: pin the official Node v24.14.0 tarball checksum (#366 light; Neon SHIP at a9e7db68)

## 0.57.0 (2026-12-02)

- Merge PR 388: Cloud Automagik workspaces on Firecracker for an opted-in tenant (#366 light; Neon SHIP at 7393ed59)

## 0.56.0 (2026-12-01)

- Merge PR 374: guest agent workspace role (#366 AG1; Neon SHIP + Astra no code defect at ad15ffa3)

## 0.55.0 (2026-12-01)

- Merge PR 368: arca-microvm and arca-ws-keeper crate skeletons (#366 C0; Neon SHIP at 517e6e40)
- Merge PR 370: one structured tenant policy for ACLs and workspace rules (#366 NP1; Neon + Astra SHIP at 1c2c77d2)
- Merge PR 367: held snapshot jail keeps its slot; sweep list neither blocks nor hides a jail (#361; Neon + Astra SHIP at 09901fb4)

## 0.54.0 (2026-11-30)

- Merge PR 358: Firecracker helper follow-ups (#355; Neon + Astra SHIP at 652eb568)

## 0.53.0 (2026-11-30)

- Merge PR 354: Firecracker helper fixes on dev (#339; Neon SHIP + joint merge decision at 6aeda388, follow-ups in #355)

## 0.52.0 (2026-11-29)

- Merge PR 345: janitor refuses a cancel once the running job reads as ended

## 0.51.0 (2026-11-29)

- Merge PR 344: github_link test client reads the answer when the page closes before the body
- Merge PR 343: fc-helper tests write jailer stubs from a child shell, no ETXTBSY
- Merge PR 341: instance_move refresh rounds send only the delta since a shared move snapshot
- Merge PR 340: Firecracker microVM launcher that restores a memory snapshot per job

## 0.50.0 (2026-11-29)

A VM whose template declares `update.pin` can move to another image by digest with `service_update`. Arca records
the new guest pin, restarts a running VM, and restores its previous pin if the update fails. The VM keeps its disks.

A tenant's owner entry can set `snapshots: true` to allow Incus snapshots on project creation or reconciliation.
This setting defaults to off. It lets Arca snapshot a tenant service's data volume.
No verb takes such a snapshot yet, and Arca neither restores nor removes one, so each uses space in the storage pool
until it is removed outside Arca. `service_update` still takes no snapshot there, and a data-volume snapshot does not
block an update.

- Merge PR 300: update VM image pins in place
- Merge PR 293: tenant projects hold data-volume snapshots

## 0.49.0 (2026-11-28)

- Merge PR 338: job machines name their NIC enp5s0 and set agent.nic_config, Rule 59's other two parts

## 0.48.0 (2026-11-28)

- Merge PR 336: job machines carry the agent drive, so their agent starts on a host whose QEMU has no 9p

## 0.47.0 (2026-11-28)

- style(runner): cargo fmt the firmware key tests (#332)
- Merge PR 333: a job machine copied from a kept machine takes fresh firmware variables from the host it runs on

## 0.46.0 (2026-11-28)

- Merge PR 329: a runner group Arca made open to no repository is opened to all private repositories, by itself and with retries

## 0.45.0 (2026-11-28)

- Merge PR 327: the browser test's skip is seen and a wrong Chrome path fails; an old browser is told why it is refused

## 0.44.0 (2026-11-28)

- Merge PR 326: the GitHub page's own form posts pass the Origin rule in a real browser, proven by a browser test

## 0.43.0 (2026-11-28)

- Merge PR 324: a state-less GitHub return acts only when exactly one node holds the installation, within one hard deadline, and only GitHub's 404 means not held

## 0.42.0 (2026-11-28)

- Merge PR 323: GitHub's return address acts only for the owner's signed-in session, and a connection is matched by its own App
- Merge PR 322: a late install answer reads the node's real connections, returns fall through to the node that owns them, and the docs name who may approve

## 0.41.0 (2026-11-28)

- Merge PR 321: GitHub is connected by one prepared link, and a linked node from the owner's own page with the owner's passkey checked on that node

## 0.40.0 (2026-11-28)

A service whose instance was marked hung reads its journal again once the instance is stopped. When a command inside
an instance does not answer, Arca marks the instance and runs nothing more in it. The mark was meant to go when Arca saw
the instance stopped, but nothing cleared it short of restarting the node, so `service_logs` kept reading the console
log, which is empty after a restart, and answered no lines without saying why. Now `instance_stop`, `instance_start` of a
stopped instance, `instance_restart`, a `service_update` that stops or restarts the service (the Automagik follower's
own updates included) and a `service_reconfigure` that restarts it clear the mark. A start of a running instance stops
nothing, so the mark stays. A mark also ages: after five minutes the next `service_logs` tries the journal once, one try
at a time, and an answer clears the mark; `journalNotRead` says how long is left until that try, which is longer
after a long declared command. `service_logs` also says where its lines came from, in a new
`source` field (`journal` or `console`), and when it did not read the journal, a new `journalNotRead` field says why.

An approved `instance_restart` no longer leaves the instance stopped. When Incus failed the restart's start half after a
slow shutdown, the call ended refused and the service stayed down until someone started it. Now Arca reads the instance
after the failure, and one that is stopped is sent one plain start, never forced. A restart Incus has not finished by
Arca's 90-second wait is waited on for 45 seconds more first, and if it is still running Arca sends nothing and refuses
the call with the new code `InstanceRestartUnknown` (outcome `unknown` in the journal), so it never starts an instance
Incus is still restarting. The answer says what happened, and the
instance action journal has a `separate_start` or `restart_unfinished` line. One instance state change may now take up
to 280 seconds, and every relayed approval and the canvas instance cards wait 310 seconds.

Repeated read-only tool calls no longer pile up. A caller that times out and asks again used to start one more handler
beside the one it left running, so a slow read could fill the node's CPUs with reads nobody was waiting for. Now the
same read by the same token joins the run that is still going.

`service_update` checks for instance snapshots before changing the service. If any exist, it names them and leaves the
service alone. The update takes no snapshot. Rollback rebuilds the root from the old image.

`service_create`, `function_create` and `tenant_create` no longer read every instance on the node with its live state.
Incus can take seconds to read one virtual machine's state, and the whole listing took as long as the slowest machine,
so a create in one project could be refused `incus_unavailable` because of an unrelated machine elsewhere. A create now
lists the instances without state, then reads the state of each running instance with a card on the service network,
since only those can hold an address a create must not hand out. A virtual machine on a host bridge that names a `mac`
reads the state of each running instance with a card instead. The reads run side by side and share one budget of 10
seconds. A create never fails because one of them did not answer: it counts that instance's records, leases and
devices, goes on, and names it in a new `stateProblem` field of its answer. Stopped instances and instances off the
service network are never waited for.

- Merge PR 316: a runner job machine gets Arca's own network card and rules, on the pool's own bridge
- Merge PR 318: hung-mark follow-ups (per-instance clears, the real wait in the answer, a probe that dies ends) and the v0.39.0 template entry that turns the release-list test green
- Merge PR 313: a hung mark clears on a stop or restart, ages out after five minutes, and service_logs says where its lines came from
- Merge PR 317: a restart whose outcome is not known says unknown, and no wait error lets a start join it
- Merge PR 311: a restart that leaves the instance stopped is followed by one start, and a restart still running is waited on, never started into
- Merge PR 315: runner proof follow-ups (leak check reads everything collected, live-pool guard, measured-on-btrfs wording, budget example)
- Merge PR 312: the per-job runner hand-over is proven on a real machine
- Merge PR 305: identical read-only calls in flight are joined
- Merge PR 304: a create never depends on every instance's state
- Merge PR 294: refuse service_update over instance snapshots
- Merge origin/dev (v0.39.0 release) into dev
- Merge PR 301: bound workspace server lane checks

## 0.39.0 (2026-11-26)

Owners can change a VM's named `createSettings` in place by approving a `service_update` card. The card and
service update journal show each changed value. Arca writes the guest settings file and restarts a running VM.

GitHub runner pool slots start each job with clean Docker, tool and dependency caches. `jit` also checks that
the old work, socket and home layer are gone before it requests a runner. In `registration-token` mode the
completed hook waits while the controller clears `_work` as root, empties the caches, restores the slot network's
routes and firewall rules, and replaces the Docker daemon. The persistent runner keeps its registration, and
changes to its files can still affect its later jobs. Set `keepBetweenJobs: true` at create to reuse caches within
their shares in either mode.

Arca can now run a formula's command inside its service's container: a `system` container or an OCI container of the
node's own service project. It is started as the formula names it, as root and with no environment added, under the
image's `/usr/bin/timeout`, and waited on until its `seconds` and 5 more. The last 64 KiB of each output is kept, a
longer output is no error, and what is kept is masked as `service_logs` masks a log. When the kept tail starts inside a
secret or a key, it can still show part of it; issue #292 closes that, and it must land before any verb runs a formula
command. A command whose end Incus does not show, by the deadline or because its answer was lost, marks the instance
hung until Arca sees it stopped. No verb runs a formula yet, so nothing changes on a node by this release alone. See
OPERATING.md.

New `automagik-workspace` VMs install Automagik 3.160.2 by verified digest, then follow the stable server lane.
The keeper checks each newer digest against its fixed release record and verifies its build provenance before
pulling it. If the new server or gate fails its health check, the keeper restores the previous image. Both moves
reuse the existing `/data` mounts and appear in `service_logs`.

- Merge PR 298: Automagik workspace follows Automagik's server lane, install pinned to 3.160.2
- Merge PR 269: formula command for app updates
- Merge PR 283 fix 3: clear workspace and network residue between jobs
- Merge PR 283: runner pool slots start each job clean
- Merge PR 284: runner slots get cpuset and the limits the job sees, memory ceiling setting, registration-token mode
- Merge PR 282: change a VM service's create settings in place
- Merge PR 274: service_update health port asked, not assumed

## 0.38.0 (2026-11-19)

Arca can now take an Incus snapshot of a service's instance together with each custom volume it mounts, under one
name, without stopping or starting it; restore the parts it names on a stopped instance; and remove them. A disk that
is a path of the host is listed as not snapshotted. If one part fails, the parts already taken are removed and the
answer names the failing part. The node's service project may now hold snapshots: its owner's entry gains a
`snapshots` step that sets `restricted.snapshots` to `allow`, written with no card the first time such a snapshot
needs it. No verb uses this yet, so nothing changes on a node by this release alone.

A `system` container template's `appUpdate` may name several `components` of one instance, in the order they are
updated, each with its own `update`, `health` and `version` under the same rules as the single form, and either form
may say what else the update restarts (`alsoRestarts`) and what it deliberately leaves alone (`notUpdated`).
`service_status` shows the component names and both lists when the formula has them; a formula of the single form
answers as before. Nothing runs a component yet, no shipped template has one, and releases before this one refuse a
template with these keys. See OPERATING.md.

The approval page now shows pending owner approval requests from linked kernels, including service claim codes, and
relays passkey approvals and declines. The linked kernel decides the request, and only the requesting token can read
the approval string there. See OPERATING.md for the relay token's tool list.

Container templates can declare a TCP port or an HTTP path and port in `health`. All eight shipped templates that
serve on a port now declare `health`. New services made from those templates carry `health` in their records at
create. Existing services gain it at their next successful `service_update` using the updated template. A direct
check keeps a permanent TCP ACL rule from the node's bridge address to the service's health port while the record
carries that check.
`service_update` now names the check it ran. An image that starts but never serves on its named port is rolled back.
Older releases refuse templates that carry `health`. Once a service record carries `health`, downgrading past
this release is unsupported. Older releases silently skip those records, so the services disappear from list
and status.

- Merge PR 271: a linked kernel's owner approval requests reach the owner's page
- Merge PR 268: an appUpdate formula of several ordered components
- Merge PR 267: app update design addendum for #266 and #265
- Merge PR 264: service snapshots of an instance with its data volumes, restore and removal

GitHub Actions runner pool slots have dedicated CPUs and report their class's CPU count and memory limit to jobs
that run directly on the runner. Set `memory` to `ceiling` to admit slots without reserving each one's full memory
up front. Each slot keeps its own limit, and the pool's running slots share the memory left after `reserveMemory`.

## 0.37.0 (2026-11-18)

A container template may carry `appUpdate`, a formula for updating the app inside its service: a `health` command and
a `version` reader, and on a `system` container an `update` command that takes the version as one argument
(`{version}`). Arca reads and checks it strictly when the template is read and `service_status` shows
`"appUpdate": { "formula": "template" }` for a service whose template has one; no verb runs a formula yet, no shipped
template has one, and every other service answers as before. Releases before this one refuse a template with the
field. See OPERATING.md.

The shipped `gitlab` template pins GitLab CE 19.4.8 by the publisher's image index digest and keeps configuration,
data and logs on one volume. Create it stopped and supply `GITLAB_EXTERNAL_URL` before starting it. The new
[migration runbook](docs/GITLAB-MIGRATION.md) covers an empty-service rehearsal, backup and restore, edge routing,
an optional SSH listener and rollback. It has not yet been run on a live node.

The owner's signed-in session is asked about a plan another agent proposes as soon as it starts waiting, with nobody
typing: its client opens `GET /mcp`, the node's own event stream, and each plan is put to it there as a yes-or-no
question, once while the node runs. A yes approves and runs it, a no declines it, and the session is told what became of
it; the stream never carries a plan that erases, for any caller, and a session whose passkey is older than 12 hours is
sent the step-up page first. `server/discover` offers such a caller `2025-11-25`
alone, the version with requests from the node, so Claude Code opens the stream with no setting. Such a caller gets an
`Mcp-Session-Id` at `initialize`. See docs/OPERATING.md.

`service_labels_set` merges a service's plain labels, with null removing a key. `service_status` and `service_list`
rows now include the label map. Writes use ownership checks, If-Match and read-back outside the effect journal;
uncertain answers carry an explicit code. Label keeping during snapshot rollback is best effort and never prevents
the rollback or changes its result.
Both reads are marked as carrying untrusted text because labels are caller data.

`tenant_image_import` uses an approved card to copy an exact image from the node's store into a tenant and add its
alias. The card binds source properties and the destination's exact properties and alias state, and shows any
property replacement explicitly. Completed steps stay in the tenant's store after failure; a new card can finish
them. There is no import record, automatic rollback or delete. Success and refusal outcomes have closed schemas.
Repeated completed imports send no Incus writes. No file or remote fetch is accepted. See docs/OPERATING.md.

The approval page lists connectors separately from waiting cards. A waiting Tailscale connector has a sign-in button
that checks the owner's passkey before reading and opening its link. The link is never cached or recorded by Arca.
The page reuses connector rows for up to 15 seconds, and a successful passkey sign-in makes its next read fresh.
`reach_disconnect` needs an approved erasing card: it unlinks and removes the connector and its state volume. Remove
the machine's remaining entry in Tailscale's admin page yourself.

An imported service's `service_status` and `service_list` row now shows the uuid its import recorded, instead of
`null`. An approved database run whose template is missing now answers `refused` with the `arca templates install`
hint, instead of `not_found`.

Connector logs hide more sign-in identifiers and link remnants. Terminal titles and hyperlink targets are cleaned
while preserving ordinary lines and the output of other services.

Connector logs also hide short sign-in identifiers by their login link's host and path. Masking may hide a matching
word elsewhere in the log when terminal formatting intervenes.

Database approval cards on nodes with a configured image show requested private destinations, kernel access and
private ports in plain words, and say that they are not used because this node makes its database from its configured
image. A request that names only a private port shows that port.

- Merge PR 262: the owner's signed-in session is asked about a waiting plan on the node's own stream
- Merge PR 263: read and check a template's appUpdate formula
- Merge PR 253: connector log masks detected sign-in identifiers in a last pass
- Merge PR 255: GitLab CE 19.4.8 service template and migration runbook
- Merge PR 252: app update design for #240
- Merge PR 239: kernel review LOWs batch 2, connector log masking and plain card words
- Merge PR 238: kernel review LOWs batch 1
- Merge origin/dev v0.36.0 release into local dev
- Merge PR 237: reach_disconnect and the Tailscale sign-in behind the owner's passkey
- fix(merge): tenant image import reads the journal through its own import
- Merge PR 227: tenant image import copies an approved image into a tenant with guarded property writes
- Merge PR 234: services carry owner labels, set through service_labels_set, and label reads are marked untrusted

## 0.36.0 (2026-11-17)

An owner-approved `instance_start` card now starts an instance inside a tenant even when the proposing token's tool
allowlist omits `instance_start`. Direct tenant starts still require the verb in the token's tool allowlist.

Service adoption rechecks an instance under the kernel lock before recording it, so an overlapping removal cannot
bring its record back; a failed candidate read is skipped until a later service call. An owner-approved
`service_release` can forget a missing adopted instance without an import allowlist entry, freeing its name and
address for `service_create`.

`journal_list` shows re-bind history alongside its unchanged effect rows; `watch_report` explains the service mark on a renamed backup without adding drift or alerts.

`service_rebind` follows an approved replacement instance and its observed root/data storage without changing backups; after one re-bind the node cannot go back to an older Arca, whose reader refuses the binding record.

`reach_connect` creates, links and starts a Tailscale connector after the owner approves a proposal bound to the
template's image and content digest. `reach_list` shows connector state and tailnet details without the sign-in link.
Keyless startup allows 10 minutes for sign-in; connector logs hide the login link, and a timed-out connector is
shown as `gave-up`. An unreadable Tailscale status is `unknown`, and status reads omit peers to keep large tailnets
within the output limit. Keys remain separate, through `service_secret_set` and a restart.

A database proposed from the node's `postgres-autopg` template now shows and binds its private destinations, kernel
access and private port in the same words as a service card. Its approved run spends the database approval once and
creates the service only while those facts and the template content still match the card. Direct creates still need
an approved card when any of those three facts applies.

Virtual-machine templates may set the boolean `limits.memoryHotplug`; the Automagik workspace template sets it to
`false`, so growing its memory needs a config change and a restart. Status and list show the recorded value inside
`limits`. A VM created before this release keeps its record and is not changed; the pin applies to VMs created
from this release on. VM update (rebuild) and reconfigure remain refused. Records carrying `memoryHotplug` are one
more reason downgrading below this release is not supported once a service was created or written.

`service_list` and `service_status` rows add `id`, `uuid`, `createdAt`, `startedAt`, `limits`, and `data.volume`;
the stable `id` survives service rebuilds and kernel restarts. Service records gain an `id` at creation or their
next normal write; releases up to 0.35.0 cannot read such a record and show the service as failed or not found.
Downgrading below this release is therefore not supported once a service was created or written.

- Merge PR 233: journal_list shows service re-binds and watch marks a contested binding
- Merge PR 235: templates can turn VM memory hotplug off
- fix(merge): the approved-database parity test sets aside each record's random id
- fix(services): data.volume reports the recorded data volume after a re-bind
- Merge PR 232: service status and list rows carry id, uuid, createdAt, startedAt, limits and data
- Merge PR 236: approved postgres create runs through the template database path
- fix(merge): the proposal tests count 33 actions
- fix(merge): the action-name list in the verbs test is a slice
- fix(merge): ActionKind::ALL counts both service_rebind and reach_connect
- Merge PR 229: reach connector list and sign-in link masking
- Merge PR 228 doc fix: the rebind paragraph carries its rule heading, Rule 78 (one line, checked by the ownership-document test at merge)
- Merge PR 230 follow-up: a non-object candidate reply is skipped, and an import whose record is pending says so
- Merge PR 228: service_rebind moves a service's binding to another instance through a journalled two-phase change, with a per-service unsaved mark
- Merge PR 230: a removed instance is never re-adopted, and an approved release clears an adopted record whose instance is gone
- Merge PR 231: an owner-approved instance_start runs inside its tenant
- Merge PR 226: a token bound to one tenant reaches only that tenant's routes

## 0.35.0 (2026-11-16)

A config PATCH whose answer times out or is lost reads the object back to settle its intent. A read that still shows
its old values may precede a late synchronous PATCH: Arca keeps the original values as its inverse and retries the
entry on the next document, rather than claiming the change did not land. Gateway errors (502/503/504) also leave the
answer uncertain for config and ACL array PATCHes and synchronous creates; ACL array PATCHes keep their original rules
as the inverse when an uncertain answer still reads as the old rules. Runtime recovery polls open intents without
waiting on Incus operations, with one 5 s Incus I/O budget; an absent synchronous create stays open until it can be read
back present or restart recovery settles it. PATCH requests get 30 seconds, and service config errors include the
kernel's reason in the answer and log.

The effect journal supports a binding record from this release; once one is written, older Arca versions refuse the journal.

Container templates may set `rootSize` and `portIsolation`. The root size counts with the data volume against a
tenant's disk cap at create. Without these keys, containers keep their previous disk and NIC settings; created
services keep their recorded values through reconfigure, image updates and rollback. A tenant's front rule excludes
the service's `droiddPort` control port, leaving no front rule when that is its only port. On an existing node, a
tenant service made from the shipped `omni-api` template loses its front rule at the next reconcile of its record;
the host bridge's control rule stays. Approval cards show a container's requested root size in both the node and a
tenant. See docs/OPERATING.md.

- Merge PR 224 follow-up f8fdd73c: services_bridged accepts a container template's root size (test-only, diff read by the Orchestrator)
- Merge PR 224: a tenant gets a desktop template with port-isolated services and a root size in the node's own project
- Merge origin/dev v0.34.0 release commit d6075d08 into local dev
- Merge docs/review-wording-followups (PR 225): review wording follow-ups for PRs 216, 217 and 223, comments and docs only (diff read by the Kernel Captain and the Orchestrator at 696a22f2)
- Merge PR 222: a workspace gets a one-repository GitHub App token under a unique App name with the returned slug and bot login; reach secrets are delivered before any repository work
- Merge PR 221: a workspace clones its project's repository once into its home, keeping the 0711 root for member runners
- Merge feat/journal-binding-event (PR 219): the journal records which service owns a moved instance and refuses a destination owned by another entry or on another entry's source data volume
- Merge fix/patch-timeout-settles (PR 215): an Incus write that times out or answers 502/503/504 is settled as may-have-landed with its original pre-image, never journalled as not landed

## 0.34.0 (2026-11-16)

Linking a `tailscale` connector to the edge now supplies its forward target as well as allowing its PROXY header.
`TS_TARGET` remains an override, including the existing `NAME@ADDRESS:PORT` form. Both it and `TS_AUTHKEY` are optional:
a connector may start with no key, and an unset optional secret is absent from the container's environment. Other
templates keep requiring their secrets. Connector records now keep their template's kind (`tailscale` or `cloudflare`),
with a template fallback for services made before this change.

<!-- The release writes the next section here by itself: one line per change that landed, from its commit subject.
Write under this comment only what a reader needs beyond those lines; the release puts its heading above it. -->

`arca token mint --tenant <id>` binds a token to one tenant. Omitted tenant arguments resolve to that tenant;
other tenants and node-wide operations outside a small read/proposal allowlist are refused. Scope, tools and
service limits still apply, and proposals are checked before saving. Bare service names become tenant-local.
Tokens without the new line keep their current behavior. Older releases skip an unknown tenant-bound token,
or refuse the directory if they predate unknown-line skipping; revoke these tokens before that downgrade.

`instance_move` now moves a stopped virtual machine, where every virtual machine was refused before. It stays stopped:
nothing starts or stops it here, its copy is made once and started on the target, and the move counts only once the
copy's guest answers: its Incus agent, or one of its addresses answering a TCP connection from this node (an address
Incus lists for a guest that never booted does not count). Otherwise the copy is deleted and the source is left as it
was. A virtual machine that runs is still refused, with the words to stop it first. When the linked host's entry names
its Ceph cluster (`approval.linkedHosts[].ceph`: `cluster`, and optionally `client` and `readClient`) and every pool the
machine uses is Ceph on both hosts, its disks and its config image (UEFI variables, TPM state) go by `rbd export-diff |
rbd import-diff` from this node into an empty machine Incus makes there at the source's exact size, between two Ceph
clusters in either direction, reading the source's cluster only; a source started and stopped again during the copy
makes the copy roll back. Otherwise Incus pushes it, as before for a container. The moved copy keeps its cloud-init
instance id, so cloud-init does not run its first-boot steps again (containers too). The preflight now sizes a virtual
machine's Ceph, zfs or lvm disk from what Incus says (its volume's size, its root device's, the pool's `volume.size`,
else its volume state's), counted whole, where it said the disk could not be measured; a copy by Ceph, which takes no
snapshot, counts the disk, its custom volumes and its config image, not its snapshots. The card names both nodes, the
disk's size, what the room it needs counts, that the machine stays stopped, its own rollback promise, and for a copy by
Ceph each side's cluster, pool and client; the finish card says the source's snapshots go with it. OPERATING.md
("Stopped virtual machines") says what a copy by Ceph needs on the node. Not yet run between two real Ceph clusters.

A token can be limited to named services and to a time: `arca token mint --services dev,gtm --expires 12h`. A limited
token reaches only the verbs that name a listed service (or a listed service's instance), is refused every verb that
reaches the whole node, every GET route and every call relayed to a linked node, and reads `service_list`,
`snapshot_list` and `watch_report` cut to its own services, with no other service's name in them. An action it proposes
is checked against its list when it is proposed. A token past its `expires` is refused. A token file may also say
`by=` the token that handed it down; it loads only while that token does and is no wider than it (the verb that hands
tokens down comes later). From this release on, a token file line of a key the release does not know leaves only that
token out instead of refusing the whole token directory. A release before this one refuses the whole directory on the
new lines, so revoke limited tokens before downgrading past it.

`storage_list` never offers mapped RBD, NBD, loop, device-mapper, ZFS volume, DRBD or zram devices as
whole-disk snapshot storage: kernel device origins are checked, and unreadable or unrecognised origins are not
free. A mounted mapped image now has the `system` role with no folder offer, where it could previously be `in use`
and offered as a folder target. `storage_add` refuses these devices before an exclusive open or any write, including
when the device becomes a mapped image after approval; SATA, NVMe (including native multipath), USB and a VM's own
virtio disks keep their offers. Disks attached over iSCSI, Fibre Channel or SRP, and NVMe over fabrics with native
multipath, count as machine disks and are protected only by the usual in-use checks.
The `automagik-workspace` template prepares workspace homes, the CLI store, workspace, secrets and run directories
under its existing persistent `/data` mount; `HOME` and `AUTOMAGIK_HOME` are `/data`. The server runs as the configured
image user and requires `automagikPnpm`, explicitly pinned to the image's `/usr/local/bin/pnpm`, with no fallback.
The proposed herdr app home and terminal socket are passed to the image's unchanged entrypoint; no roster is
pre-populated. The current image pin stays. The operating guide adds admission, first-boot checks, removal and
remaining owner actions for one workspace per project, with passkey/phone sign-in prerequisites. This prepares
the template; it deploys nothing.

Arca writes and syncs the console's token before publishing its PID at startup. A console reading the token as soon as
that PID appears no longer finds a missing or previous token; a second start refused by a live node still leaves its
token file alone.

Service templates may set `limits.diskRead` and `diskWrite` in bytes/s or IOPS, and `limits.ingress` and `egress` in
bits/s. Containers and virtual machines receive these caps on their root disk and NIC at create; a bad value or an
Incus refusal fails the create, with no retry without the cap. Incus applies caps at start: if a fresh capped create's
initial start fails, its instance, record and other new service resources are rolled back, while files supplied before
the create are kept. Unset caps leave the old behaviour unchanged.
`service_status` shows the recorded limits under `settings.limits`. See "Service disk and network limits" in
docs/OPERATING.md for units and storage-driver requirements.

- Merge feat/service-io-limits (PR 220): per-service disk read/write and network ingress/egress caps; a fresh capped create whose first start fails rolls back everything it added
- Merge fix/console-token-before-ready (PR 223): the node writes and syncs the console token before it publishes its pid, so a reader keyed on the pid never sees a stale token
- Merge feat/workspace-homes (PR 218): one Automagik workspace per project gets explicit persistent homes on /data for uid 1000 and a required pnpm path
- Merge fix/storage-mapped-devices (PR 217): storage_list and storage_add never offer mapped RBD/NBD/loop/dm/zvol/DRBD/zram devices; native NVMe multipath stays a machine disk
- Merge feat/reach-g2 (PR 216): linking a tailscale connector to the edge supplies its forward target; TS_TARGET/TS_AUTHKEY optional
- Merge origin/dev (v0.33.0 release) into dev
- Merge feat/token-service-scope: a token can be limited to named services and a time
- Merge feat/instance-move-stopped-vm: a stopped VM moves between hosts, Ceph moves size without snapshots

## 0.33.0 (2026-11-16)

`instance_import` copies from a source pool on another Ceph cluster than the Incus pool, in either direction, where it
refused before ("the copy needs one cluster"). `kernel.instanceImport.cephCluster` now names the source's own cluster:
the node holds that cluster's config (`/etc/ceph/<name>.conf`) and the read-only client's keyring beside it, and reads
the source with them while it writes the Incus pool with Incus's own user on Incus's cluster. Arca only reads the
source cluster. The card's new `Ceph` row and the answer's `ceph` field name both clusters. Each disk streams through the
node through a pipe, with up to about 100 MiB per `rbd` process whatever the disk's size, at about 10 seconds per GiB
held on 1 Gbit/s. A failed copy names its side, cluster and client. A card still waiting when `serve` restarts with
another import config shows the source cluster of the new config, the one the run reads. See docs/OPERATING.md.

A new shipped template, `tailscale`, is the Cloudflare connector's twin for a tailnet: one service that runs Tailscale's
own node (release 1.104.7, by digest) in userspace networking, with no tun device and no capability, under the service's
name (or another one given with the target), and forwards TCP 443 on its tailnet address to one linked service as raw
TCP with a PROXY protocol v2 header, TLS left to the target. The auth key (`TS_AUTHKEY`) and the target (`TS_TARGET`,
`[NAME@]ADDRESS:PORT`) are set with `service_secret_set`; it is created stopped and `instance_start` starts it. Its
state is on its own data volume, so it logs in once and a single-use key is enough. Like the Cloudflare connector it has
no port and reaches only what it is linked to. docs/OPERATING.md, "Reaching a service over your own tailnet
(Tailscale)", has the steps.

Support reports: `support_report` (any viewer) files a report, with a title of at most 200 characters, a body of at most
16 KiB, and optionally a severity, a service and a tenant, as one line of `<stateDir>/support-reports.jsonl`; a token
files at most 10 an hour, and no field holds a control character (except a newline in the body) or a bidi override. It
changes nothing and needs no approval. The support side pulls the reports from `GET /reports?after=<id>` (NDJSON, the
same shape and paging as `/alerts`) or `support_reports`, with the caller's words under `report` and marked untrusted,
and marks one picked up with `POST /reports/<id>/ack` or `support_report_ack`. Only an operator token, or a token whose
tool list names the verb, reads the feed or acks: a plain viewer never reads other people's reports. An OAuth refresh may
not name either verb unless the owner approved operator, and the consent page says what naming one gives. `support_report_status` tells the filer whether its report was picked up. The kernel sends
nothing outward and holds no credential of the support side.

The approval page approves every card in one sitting. It reads what is waiting again every minute while it is in view
and when it comes back into view (never under a card being approved), so a card's ten-minute statement no longer goes
stale on an open page, and a card proposed after the page loaded shows up by itself. Its own readings, and the reading after a refused tap, never move a card:
plans and the assistant's requests stand in one list, a new card of any kind goes after every card drawn, a card that
stopped waiting leaves a placeholder of its height, and open Details stay open. The owner's own approval or decline (or
a passkey registered or removed) closes up the cards below. For a second after the cards changed, a tap on them, the connected apps or the passkey
list does nothing, and the keyboard focus comes back after. A card refused `Expired` anyway is
renewed and asks for one more tap. Each card's passkey challenge is computed when the list loads, so a tap goes straight
to the passkey prompt; in Safari a later tap could bring no prompt at all before. What went wrong with a card is said on
that card. Decline on a linked machine's card now declines it there, not on the page's own machine. A linked machine's
delete plans are listed and approved through the relay (`approval_submit`); its relay token needs `approval_submit` on
its list of tools, and the card says so when it is missing. A relayed approval waits as long as its action can run (a
`service_update` with `timeoutSeconds` 300 waits 1110 seconds, not 180: one slow Incus step, its own health check and
the old version's after a rollback), and an `Unreachable` answer reads the list again. Each approval or decline from
the page writes one log line with its outcome code: `approved`, `approved, then failed <code>` (the approval was spent
and the action failed), `refused <code>`, `unreachable` or `declined`.

`service_disconnect` works again for a consumer whose template environment has a plain value, such as `"true"`. A
disconnect used to store every value of the consumer's own environment as one of its secret files. The provider hides a
stored value wherever it reads it back, so a value like `true` hid the mark on the consumer's own network ACL: the
disconnect was refused after the provider's side had closed, and every later change to that service was refused the
same way. A disconnect now rebuilds only the names the link gave. A node that already holds such a file keeps
refusing until the file goes: it is `secrets/service-<name>/v-<sha256 of the value>`, and no record refers to it.

The edge allows the PROXY protocol header from each service linked to it (`service_connect` to the edge), by the
service's own address, besides the port device's loopback, so a connector that sends one needs no hand edit inside the
edge. Connect, disconnect and the removal of a linked service write the edge's Caddyfile again and reload Caddy; the
routes are untouched. An edge with no service linked to it keeps exactly the config it had.

- Merge feat/edge-allow-linked: the edge's PROXY allow list names the services linked to it
- Merge fix/disconnect-data-volume: a disconnect restores only the link's own names, so a plain template value no longer blocks later changes
- Merge fix/approve-page-every-card: the approve page lists every waiting card and a tap approves only the card tapped
- Merge feat/support-report: support reports with named-only support verbs and a refresh that never widens scope
- Merge fix/automagik-keeper-netns: the keeper heals a gate, tunnel or relay left in an old network namespace after the server restarts
- Merge feat/automagik-member-runner: an opt-in member runner for Automagik workspaces, uid 1000 locked down when on, placeholder pin until Automagik publishes the runner
- Merge feat/tailscale-connector: a one-click Tailscale connector template that joins a tailnet and forwards a port inside Arca with PROXY v2
- Merge fix/import-reword-no-lock-wait: plan handlers never wait on the kernel lock; serve rewords waiting import cards before it shares the kernel
- Merge feat/vm-import-cross-cluster: import a VM's disk from another Ceph cluster, the card names the cluster read

## 0.32.0 (2026-11-16)

`automagik-workspace` takes `accessEmails` as text: one address or several, comma-separated, passed unchanged to the
gate. A `service_create` that gives a list is now refused (`expected a string`), since the template's default is text;
a workspace made before with a list keeps working, as its own keeper reads it. It pins Automagik 3.146.5, and its
keeper pulls the server's image only once the image's GitHub build provenance (repository `automagik-si/automagik`)
verifies with cosign v3.1.4, pinned by version and sha256; an image that does not verify is not pulled and the server
does not start. Its first boot downloads cosign from github.com and release-assets.githubusercontent.com.

- Merge origin/dev v0.31.0 release into dev
- Merge feat/automagik-template-text-emails: automagik-workspace takes accessEmails as text, pins Automagik 3.146.5 and verifies its build provenance before the pull

## 0.31.0 (2026-11-15)

A container service made from an OCI image keeps `/run` in memory (a tmpfs), never on the container's disk: a
short-lived secret staged there no longer touches the disk. Incus mounts a tmpfs on an OCI container's `/run` only
when the image keeps nothing there, so Arca now empties the image's `/run` on the root disk before the first start,
after each `service_update` rebuild, and in a `service_reconfigure` of a service made before (its card says
`/run becomes memory, restart once`), or in the one restart of a `service_update` with `withTemplate`, which carries
the same `/run` row. No project restriction is loosened and it works in tenants too. The mount has `mode=755` but
neither `nosuid` nor `nodev`, and no size of its own: the service's memory limit bounds it when the template sets
`limits.memory`. Arca leaves `/run` on the disk, untouched, when an entry there is not root's (a non-root image's own
directory, which it needs) or cannot be read back by its name, and `postgres-autopg` says `"runTmpfs": false`, since
its image keeps its socket directory there. A template says `"runTmpfs": false` for any other image that needs its own
files in `/run`. The answers say `run: "memory"`, or `run: "disk"` with the reason when `/run` was left on the disk,
in which case the service runs as before.

Arca can keep itself up to date. Every node looks for a newer release of `automagik-si/arca` every six hours (the new
`update` config key: on by default, releases only, at any hour; a window, the pre-release channel and the interval can
be set). It installs a release by itself only when the release's `SHA256SUMS` is signed by a key the program holds, and
no release signing key exists yet: until one is made, a node says which release is available (`unsigned`) and installs
nothing. The release workflow signs `SHA256SUMS` once the `ARCA_RELEASE_SIGNING_KEY` secret exists. A signed release is
installed with nobody at a terminal: the run finds every systemd unit that runs an Arca program (the installer's
`arca.service`, the guide's hand-made units, links, nodes with their own program path), checks the binary and the
release's `install.sh` against `SHA256SUMS`, replaces each program behind the release and keeps the old one as
`<program>.previous`, and restarts shims, then nodes, then links, one at a time. Each unit must come back within
`update.healthSeconds`, a node must answer on its own socket, and the unit must then stay up for `update.healthSeconds`
on the release's version. A unit that does not rolls every program back, fires the new `kernel-update-failed` alert,
and holds that release back until a newer one is published. A run cut off half-way is finished or rolled back by the
next one. A build from a branch is never replaced, and a node with an owner approval card waiting is not restarted until
none waits. The templates are brought up to the release as the installer does. `arca_status` shows the current and
available versions under `update`; `arca update check` says what a run would do, and `arca update run` is the run
itself. On Arca OS the program is in the read-only image, and the OS update brings it (`os-managed`); a program its user
may not write is staged in that user's state, and `serve`, `shim` and `link serve` hand over to it at their start.

- Merge feat/auto-update: arca updates itself from signed releases, with health watch, roll back and a one-fd hand-over
- Merge feat/janitor-hardening: no lazy fetch from a scanned partial clone, plus review 1 hardening
- Merge fix/service-run-tmpfs: /run in memory for services, kept across reconfigure, update withTemplate and rollback

## 0.30.0 (2026-11-15)

`instance_import` moves one virtual machine from an outside hypervisor (the `onevm show -x` XML, passed in by
the operator) into Incus behind one owner card: the same CPUs, memory, firmware, disks and MACs, the source's
security groups as an Incus network ACL, a cloud-init seed from its context, a full sparse disk copy from the source
Ceph pool (read-only) into the Incus Ceph pool, and a read-back after the start. `instance_import_undo` stops and
removes an imported VM; the source is never written. A node needs `kernel.instanceImport` for either.

`action_propose` now reaches ghcr.io when a card shows Omni's API image (`ghcr.io/automagik-si/omni-api`): a
`service_create`, with or without `digest`, or a `service_update` of it. To name the build on the card's `Version`
row, the node asks anonymously over HTTPS for a pull token, the repository's tags (at most 5 pages) and the digests of
the newest 50 version tags. Nothing else is sent, no redirect is followed, and one round ends within 5 seconds. The
answer is kept as one map for at most ten minutes, so a node asks at most once a minute when unnamed digests are
proposed, and otherwise once every ten minutes. A node that cannot reach ghcr.io shows `version unknown` and refuses
nothing; a node with an egress allowlist that should name versions must allow `ghcr.io:443`, which Incus already uses
to pull the image.

One MCP door reaches the whole fleet: every read the door serves, and `action_propose`, take an optional `node`, the
name of one of `approval.linkedHosts` (`arca_status` lists them). The caller is checked on this kernel first, as for a
call of its own; the call then runs on that node with its linked token, and its answer comes back as the node gave it,
with `linkedNode` naming it (every field the node wrote is kept, so the answer fits the tool's own schema). A proposal made this way waits on that node, and this kernel's approval page shows it with the
machine named on the card. A name that is not linked is an invalid argument listing the linked names; a node that does
not answer is refused `Unreachable`, and one that refuses the token `LinkToken`. Without `node` nothing changes. The
linked kernel's token must admit the relayed verbs: the page's three-verb token does not. OPERATING.md ("Asking a linked
node") gives the one `--tools` line to mint it with; never mint it without `--tools`.

A node can make a token for the machine's own console: with `console.tokenFile` in the config, `serve` makes one viewer
token at each start, limited to `node_metrics`, `arca_status`, `alerts_list` and `service_list`, holds it in memory only
and writes it to that file at mode 0400. A reload keeps it, a restart replaces it, and a stop removes the file. The start
is refused when the file's directory is open to group or others or not the node user's, or when a link or another file is
at its path. `token_list` shows it as the console's (`console: true`, `stored: false`), `arca status --security` counts it
among the tokens that only look, and `token revoke` of it says to remove the key instead. A `403` to a `tools/call` with a stored
token now carries one line that names the refused verb; a GET route's `403` stays bare. See "The console's token" in docs/OPERATING.md.

`arca.db` no longer commits on every 5-second tick. The raw 5-second points stay in a ring in the server's memory for one
hour, and only their minute and hour rollups are written, one transaction a minute: 60 commits an hour where there were
780, which matters on consumer SSDs without power-loss protection, where every commit with `synchronous=FULL` is a real
flush. Alert events are still committed in the tick that makes them, with `synchronous=FULL`, and nothing else that is kept
changes. A crash or a power loss now loses at most the raw samples of the minute that had not closed; the raw window is
empty after a start until it fills again, and a read of it says so in words. A store from an earlier release has its raw
rows read into the ring at the first open and deleted from the file at the first rollup.

`node_metrics` and `arca metrics --json` say what the machine's compute and power are, as additions; no field a client
reads today changes. `cpu.threads`, `cpu.physicalCores` and `cpu.busyThreads` tell the logical CPUs, the physical cores
and how many threads were busy apart: `cpu.cores` keeps counting logical CPUs, so a 12-core, 24-thread machine still
says 24 there. A new `power` block gives each CPU package's power in watts from its powercap energy counter (a rate
between two samples, through the counter's wrap), their sum, each discrete GPU's own power (an NVIDIA card's
`power.draw`, or a discrete card's hwmon `power1_input`), and the whole-chip sensors in `power.chip`: on an APU, amdgpu's
`PPT` sensor holds the CPU and the integrated GPU, so it is never listed as a GPU. Arca tells the two apart by what the
driver shows beside the sensor (the vddnb voltage only on an APU; fan controls or `pcie_bw` only on a discrete card); a
sensor it cannot classify is never added. `measuredPowerW` holds each part once: the whole-chip sensors when they have a
figure, otherwise the CPU packages, and never both. `notAdded` names what was measured and left out because it overlaps,
and `notIncluded` what the sum does not hold: memory, disks, fans, the power supply's own loss, and any part without a
figure. It is not the power at the wall. A source without a figure says why in words: no counter on this machine, the counter is there
and this process may not read it (most kernels let only root read the package counters; the file is named), or only
one sample so far. A new `instanceCpu` block gives each running instance's CPU as threads in use since its previous
read, with its project and name: at most 50 rows, the largest first, and a count and a sum of the rest. An instance
that started, restarted or was replaced between two reads has no figure for that sample, never a negative or a huge
one. `/metrics` gains `arca_node_cpu_threads`, `arca_node_cpu_physical_cores`, `arca_node_cpu_busy_threads`,
`arca_node_cpu_package_power_watts`, `arca_node_cpu_power_watts`, `arca_node_gpu_power_watts`,
`arca_node_chip_power_watts`, `arca_node_power_measured_watts` and `arca_instance_cpu_busy_threads`.

A delete plan nobody approved within its fifteen minutes can be shown to the owner again without a restart: the new
operator verb `plan_renew` puts each lapsed plan back with fifteen new minutes and the same id, from what the journal still
holds, and says why for each one it leaves (a declined entry, an entry the desired state carries again, nothing left to
delete, or an earlier effect still unresolved). It sends nothing to Incus and writes no journal line. Until now a failed
create that had already made its data volume left that volume, and the network rule held for it, with no card to approve
once the plan lapsed.

The `github-runner-pool` controller builds one runner image on its machine before it begins any slot: the pinned
runner image with the Ubuntu packages of a new setting, `aptPackages` (by default `libatomic1`, `build-essential`,
`zstd`, `wget`, `skopeo`, `xz-utils`, `zip`, `rsync` and `gh`, which GitHub's `ubuntu-latest` has and the runner image lacks; settable at create), and
every runner starts from it. Without `zstd` no `actions/cache` saved with it restores; without `libatomic1` pnpm cannot
start.
A build that fails is said in `service_logs` with the step and the package manager's last lines, no runner starts
without the image, and it is tried again after a minute, then less and less often (up to five minutes). An orderly
stop or restart of the controller inside the machine leaves a runner at its job to finish it, and the next controller
records it; a crash or an out-of-memory kill can lose the job. A pool that exists keeps the script and the settings it
was created with: it gets neither until it is created again.

The `github-runner-pool` template has a second registration mode for organisations that allow no App or token able to
register runners anywhere: `registration` set to `registration-token`, with `runnerGroup` naming the group. An owner's
one-hour registration token (the secret `GITHUB_REGISTRATION_TOKEN`) registers each slot once as a persistent runner;
each runner keeps its own registration in a root-only folder, the token is deleted once every slot is registered, and
the pool holds no GitHub credential. This mode keeps each slot's container, work directory and caches between jobs: a
bridge until each job has a machine of its own. The `jit` mode is unchanged.

`service_update` takes `withTemplate: true`: the same rebuild also makes the service what its current template says,
as `service_reconfigure` would (environment, links' values, secrets, ports, `rawLxc`, no-new-privileges, entrypoint),
behind one owner card and with one restart. The card shows the new digest and every setting that changes, secrets by
name only, and the approval binds both; an edit of the template after the proposal needs a new card. If the new
version does not come back healthy, Arca puts back the old image and the old record, its entrypoint among them: a
service that ran its image's own entrypoint runs it again. A reconcile now marks an entrypoint it writes
(`user.arca.entrypoint`) and takes off only a marked one. Without the flag an update is unchanged.

`service_reconfigure` makes a running container service what its current template says (environment values, the
secrets it declares, ports, links' values, `rawLxc` and `noNewPrivileges`) behind one owner card that shows the exact
difference key by key, secrets by name only; then it restarts the service once and reads its config back. Templates may
declare `rawLxc` lines (`lxc.sched.core=0`, say) that Arca keeps in `raw.lxc` beside `lxc.no_new_privs=1` through every
reconcile; a service without them is reconciled as before. The create and reconfigure cards show `raw.lxc` whole, and
give every line but `lxc.sched.core` and `lxc.no_new_privs=1` a plain-words row saying it may loosen the container's
isolation.

`images/github-runner/` builds GitHub's `ubuntu-latest` runner image as an Incus virtual-machine image from GitHub's
own scripts (actions/runner-images, pinned to one release per Ubuntu line, 24.04 and 26.04), with the runner program,
the `runner` user, GitHub's environment and a filled toolcache inside, and one just-in-time job per machine.
`check-release.sh` follows GitHub's releases; each build publishes what differs from GitHub's image in
`docs/runner-image/<tag>/`; `compat/` runs the same jobs on GitHub's runner and ours and compares them.

`service_update` now moves a running container service made from a local image pinned by fingerprint, as it already
moves one made from an image by digest on a registry: the call's `digest` is the new image's fingerprint, the image
must already be in the service project's image store, the record takes the alias the installed template pins it under
(or keeps its own), and the data volume is kept. Keep the old image in the project store until the update has
succeeded: a rollback in a project without snapshots rebuilds the old root from it.

Routes: a node's edge, a Caddy container made from the new shipped `arca-edge` template, serves `https://<name>` for
any instance of the node, in any project, with a certificate by the Cloudflare DNS challenge. `route_add`,
`route_remove` and `route_list` keep the routes in the edge's own record; Arca writes the edge's whole config from them,
reloads Caddy, and opens each target in the edge's firewall rules. A private route answers only the local networks and
the tailnet. See "Routes" in OPERATING.md.

- Merge feat/vm-import: import an OpenNebula VM disk into Arca
- Merge fix/ci-flaky-reconfigure: a reconfigured exact secret line names the secret's own file; withTemplate updates get the same fix
- Merge feat/janitor: arca-janitor disk cleanup with git-work and mount safety
- Merge feat/service-update-with-template: service_update withTemplate, one card and one restart
- Merge feat/omni-version-followup: Version row for digest-less creates, stuck-resolver deadline, ghcr local tests
- Merge feat/instance-move-plan: move an instance to a linked host
- Merge feat/plan-renew-lapsed: plan_renew re-makes lapsed delete plans
- Merge feat/power-metrics: node power with the shared chip counted once
- Merge feat/omni-any-build: any Omni build by digest, version named on the card
- Merge feat/mcp-consent-scope-pick: the owner picks the level on the consent page
- Merge feat/mcp-device-grant: MCP device grant
- Merge feat/metrics-raw-ring: raw metrics points stay in memory, one commit a minute
- Merge feat/console-read-path: the machine's console token
- Merge feat/canvas-doctor-tui: Doctor in a terminal
- Merge feat/mcp-linked-host: MCP linked-host relay with linkedNode
- Merge feat/runner-image: GitHub runner VM images, built and recorded
- Merge fix/runner-l20: a runner GitHub just handed a job is kept at the bound
- Merge feat/owner-mcp-approvals: owner approvals from the MCP session
- Merge feat/runner-per-job: a fresh VM per GitHub job, sized by its label
- Merge fix/route-edge-stopped-change: edge root kept across update/rollback, entrypoint carried by service_reconfigure
- Merge feat/mcp-oauth: OAuth sign-in for the MCP endpoint, passkey consent and scope step-up
- Merge feat/service-routes: edge routes by card, kept across edge rebuilds
- Merge fix/ci-analysis-signin-retry: a sign-in wait past the budget stops the run, a non-numeric retry-after keeps the backoff
- Merge fix/ci-analysis-r2-lows: stop on a dead credential, skipped days leave the window, sign-in honours retry-after
- Merge fix/ci-analysis-real-data: CI analysis budget, App token by default, real-data fixes B1-B8
- Merge fix/runner-pool-regtoken: registration-token mode for the GitHub runner pool
- Merge feat/service-reconfigure: change a running service's settings by card
- Merge fix/ci-analysis-own-pool-test: the own-pool pricing test uses each label alone
- Merge fix/ci-analysis-lows: CI analysis review LOWs, honest fork words
- Merge feat/runner-onboarding: one-link GitHub runner onboarding
- Merge fix/ci-flaky-tests: flaky tests fixed without quarantine
- Merge feat/ci-analysis: functions may reach the internet when asked, and the CI analyzer package
- Merge feat/fleet-update-view: fleet update view in the canvas
- Merge feat/service-update-local-image (K1): service_update moves a local-image service to another pinned local image keeping its volume
- Merge feat/instance-move-preflight: read-only go/no-go before moving an instance to a linked host

## 0.29.0 (2026-11-13)

A function whose `command` is a shell and its script (`["/bin/sh", "-c", <script>]`) now starts on a node whose Incus
links liblxc 5.0 or older too: the script goes as the one word a service template's script goes as, so the image needs
`base64`. A function created earlier keeps the entrypoint it was made with: where it does not start, remove it and
create it again. A service template's script may again be about 32,700 bytes (it was about 24,500 since 0.27.0): the
entrypoint cap is now 43,760 bytes, measured on the base64 that is sent.

- Merge PR 165: a function's shell script goes as one word

## 0.28.0 (2026-11-13)

Two new templates keep a cold copy of one node's NATS streams on a second node, over a private link between the two: `nats-primary` is the `nats` template with its leaf node port 7422 also offered on the node's link address (`privatePort`, so its create needs `kernel.serviceListenAddresses` and the owner's card), and `nats-replica` is a NATS of its own whose one leaf node remote dials that port, through `kernel.serviceDestinations`, with the address and the primary's leaf password as two secrets the owner sets. Each stream on the replica is a mirror of the primary's, made with the nats CLI, and OPERATING.md gives the set-up, how to read the mirrors' lag, the promotion when the primary is lost (it first cuts the replica's link, so an old primary that comes back cannot join it), and how to change the pair's password. The replica dials only the address the owner set, never one the primary tells it of. The `nats` template is unchanged. No pair has run on two nodes yet.

- Merge PR 162: nats-primary and nats-replica, a cold NATS replica on a second node over a private link
- Merge PR 161: README and quickstart name Incus 7.3 as what Postgres and NATS need

## 0.27.0 (2026-11-13)

- A service template whose entrypoint runs a shell script (postgres-autopg) is created and starts on Incus 7.6, which
  refuses a line break in `oci.entrypoint`, whichever liblxc that Incus links: Arca sends the script as one word with no
  whitespace in it (its base64, with `${IFS}` for each space), which the container's own shell decodes and runs. This
  needs Incus 7.3 or later. An entrypoint argument with a line break that is not such a script is refused before
  anything is created. A service made earlier from a script entrypoint cannot start or be updated on Incus 7.6: remove
  it and create it again.

A service template may set `privatePort`, which offers one port of the service on one host address that the node's config names (`kernel.serviceListenAddresses`), for a second node over a private link, and on no other address; the owner's create card names the address and the port. See OPERATING.md.

The `nats` template now writes its own configuration (every message fsynced, a JetStream domain, monitoring on 8222, and a leaf node listener on 7422 that only the user `leaf` may join, though no link reaches it yet) and pins NATS 2.14.10, which keeps the fsync promise that 2.10 does not for a block compaction; clients on 4222 still log in with nothing and `NATS_URL` is unchanged. A `nats` made before keeps its command line; `service_update` can move its image and keeps `/data` (a nats made up to 0.22.0 has none and is refused), but NATS documents no jump from 2.10 to 2.14 and its rollback puts 2.10 back over a store 2.14 may have rewritten, so a new service made from the template, which has the new settings, is the safe path (see "A message bus: nats" in docs/OPERATING.md).

- Merge PR 156: nats template v2 on NATS 2.14.10 by digest, every message fsynced, a JetStream domain, a leaf node listener and monitoring, and CI runs its script under the image's shell
- Merge PR 159: a service can listen on one private address of its node, named in the node config, for a peer node over a private link
- Merge PR 158: a script entrypoint reaches the container as one word with no whitespace, so it starts on every liblxc, and the fake models how Incus and liblxc split it

## 0.26.0 (2026-11-13)

A service template may set `noNewPrivileges: true`, so a setuid or setcap binary inside the container cannot raise
privileges. It is off unless set, so every existing template and service is unchanged. It needs
`restricted.containers.lowlevel=allow` on the service project, a step on the node that Arca does not take; see
OPERATING.md. `service_update` gives an existing service the key, or takes it away, to match its template, with a
restart (which interrupts it) and a health check, and no rebuild, so its data stays where it is.

- The guide names `admin` tokens beside `doctor` and `operator`, and says what puts the declared host network back
  and what does not.

- Merge PR 155: the guide names admin tokens with doctor and operator, and says exactly what is and is not repaired by itself
- Merge PR 154: a service template can run its container with no-new-privileges, gained or dropped on a running service by an update that restarts it and puts the old setting back if it fails

## 0.25.0 (2026-11-13)

Arca now owns each host's forwarding and firewall as declared state, so a reboot or a Docker restart cannot take the
containers' way out again (Docker 29 turns IP forwarding on by itself and sets the `FORWARD` policy to `DROP`). The
owner's file `/etc/arca/host.json` says whether the host forwards and which bridges may reach out. A new root part of
the `arca` binary, `arca host-network run`, started by the system unit `arca-host-network.service`, sets the two
forwarding switches and puts one accept in and one for the answers out for each bridge into Docker's `DOCKER-USER`
chain, adding nothing twice. It does this when it starts: at boot after `docker.service`, and again on every Docker
start, since the unit is tied to Docker. Every minute it reads the host again and writes a status file (in sync, or
which item drifted), and it answers on a socket to two verbs only, `read` and `apply-declared-state`, neither with an
argument. The node raises the new critical alert `host-network-drift` for each item that drifts, and a new action,
`host_network_restore`, is a normal approval card: when the owner approves it, the node asks the socket to apply, and
the result is the read-back. `arca host-network install --takeover <unit>` writes the declared file from what the host
has now, copies the binary to a root-owned place, starts the unit and disables the hand-made unit named, so the hand fix
is replaced and not doubled; `--dry-run` prints every step. See "Host forwarding and the firewall" in docs/OPERATING.md.
Not done here: IPv6 firewall rules, and the canvas does not yet draw the new card (the owner's approval page does).

`service_update` no longer erases a service's data silently. It refuses, before it writes anything, a service whose
template declares a data volume but whose instance has none, which is how a database, a nats server or an Omni API made
before the volumes keep their data: the update would rebuild the root disk and the data with it. The refusal says so in
plain words and names the service and its template; it holds for a direct call, for `action_propose` and for an approved
proposal when it runs. To update such a service and start over with no data, `eraseData: true` is stated with the
digest, and it needs the owner's approval: `service_update` can now be proposed with `action_propose`, and the card says
that all the data is erased and cannot be brought back. A service that has its volume, and a service whose template
declares none, update exactly as before.

Two nodes joined by a private link, such as a fiber cable, can now use it for the link between them. The `link` config
section takes `peers`, a map from a peer's name to the `ip:port` addresses it is also reached on, and `port`, a fixed
UDP port so that address stays the same. While a named address works it carries the traffic ahead of the VPN, a LAN
address and the relay; when it does not, the link falls back to the normal path. Only the side that opens a connection
chooses its paths, so set `port` on both nodes and name each other in `peers`, or one direction may still use the VPN.
`arca link peers` now shows, while `link serve` runs, the path each peer is reached on from its open connections:
`direct` or `relay` with the address and whether the config named it, or `idle` when no connection is open. A taken
`port` stops `link serve` with a message that names the port. Without the two keys the link behaves as before; a
serving node also writes a small `paths.json` every 2 seconds. This turns on iroh's `unstable-custom-transports`
feature, which iroh 1.4.1 requires to prefer a path; iroh stays pinned to that exact version.

- Merge PR 152: a link prefers a named private path such as a fiber, falls back on its own, and arca link peers shows the path of each open connection
- Merge PR 150: service_update keeps a service's data, refuses an old-style service that would lose it, and erasing needs the owner
- chore(lock): arca-hostnet follows the workspace version, 0.24.0
- Merge PR 148: a node declares its host firewall and forwarding in /etc/arca/host.json, a root unit applies it, and drift raises an alert with a restore action

## 0.24.0 (2026-11-13)

A new token scope, `admin`, sits above `operator`, and a node holds one admin token at a time: `arca token mint --scope
admin` with another admin token on the node is refused naming it, and `--replace` retires the old one and has a running
node read its tokens at once. The admin token can approve a waiting action proposal from the terminal of an MCP client
that declared elicitation: the call stays open, the client is asked in the card's words, and an explicit accept with yes
approves and runs the proposal once. The journals record it as approved in the terminal by that admin token (the run is
made as `terminal-approval:<token id>`), never as the owner's. A decline, a cancel or a timeout leaves the proposal on
its card, and every other token and client is answered as before. See "Approving a plan from the terminal" in
OPERATING.md.

- Merge PR 102: Automagik's brand is copied into docs/brand from Automagik 00765fdb, and a brand copy cuts no release
- Merge PR 149: an admin token held by one terminal approves gated actions in that terminal through MCP elicitation; every other client keeps the web card

## 0.23.0 (2026-11-13)

A node can now record a program that runs outside Incus, such as a macOS LaunchAgent next to the Incus VM, so it shows
in `service_list`, and on the machine's canvas of a node that runs services (a node that only looks shows it in
`service_list` alone). `external_add` takes a name, the kind `host-program`, an `http` or
`https` address and an optional `health` label; `external_remove` takes the record out. Both need a doctor token and run
at once, with no approval card, because they only write a line in the node's state (`external.jsonl`, which is also
its journal) and change nothing on the machine. The row says it is recorded and not managed by Arca; `service_status`
does one TCP connect to its address (3 seconds) and says up or down. Every verb that changes a service refuses it in
words that name `external_remove`.

A database (`postgres-autopg`), a nats server and an Omni API (`omni-api`) made from the shipped templates now keep
their data on a volume of their own: 20GiB for the database, 10GiB for nats and for Omni's media. `service_update`
rebuilds a service's root disk from the new image and keeps only its data volume, so data on the root disk would be
gone after an update. A service made before this release keeps its data on its root disk and gets no volume: the
changed templates are brought up to date by `arca templates install`, and apply to the services made from them
afterwards. Updating a service that has no data volume erases what it wrote to its root disk, and the docs now say so.

An `action_propose` answer now says where and by when: the approval page's address (`approvalUrl`), the time the card
expires, fifteen minutes after it was proposed, and how many owner passkeys the node itself trusts (`passkeysTrusted`).
While none is trusted, its `nextStep` says how to enrol one first, with the `ssh -o ExitOnForwardFailure=yes -L` line
when the page is on localhost only. A node set to trust another page host's passkeys (`approval.trustOwnerKeysFrom` or
`approval.peerKeys`) says instead that the card is approved on that host's page and needs no passkey on the node.
Before, the answer named none of this, so the person who asked for the action did not know where to approve it, nor
that it would lapse.

- Merge PR 137: an action_propose answer says where to approve the card and by when
- Merge PR 144: postgres-autopg, nats and omni-api keep their data on a volume of their own
- Merge PR 145: a node records a program that runs outside Incus, and status checks it by one TCP connect

## 0.22.0 (2026-11-13)

Each release now also publishes `arca-<version>-linux-aarch64`, beside the x86_64 binary and in `SHA256SUMS`, built
on GitHub's arm64 runner with the same glibc 2.34 ceiling, so a Linux virtual machine on an ARM Mac can install and
upgrade from a release. `install.sh` picks the binary by `uname -m`: `aarch64` and `arm64` get the aarch64 one,
`x86_64` the x86_64 one, and any other machine is refused in plain words, as before.

- Merge PR 143: Arca publishes a linux-aarch64 binary beside x86_64

## 0.21.0 (2026-11-13)

A service made from `automagik-server` now follows Automagik's releases by itself: every 10 minutes (`follow.intervalSeconds`)
the node reads Automagik's published record of its newest server image, and when it names another digest and a newer
version than the service runs, moves the service with `service_update`, which keeps its data and puts the old version
back if the new one's port does not answer. The version a service runs is kept in its record (it starts from the
template's pin), so the follower orders it however many releases are cut and across restarts. It does not start a
service its owner stopped, waits while Incus is still working on the service's instance, and deletes the image a move
leaves unused. Each change is a line in `service-updates.jsonl`, with the image's attestation result (a failed check
is logged, not refused). `service_update {name, follow: false}` keeps a service where it is, and `{name, follow: true}`
follows again. `automagik-workspace` is a virtual machine and does not follow.

- Merge PR 138: Arca follows new Automagik server releases and moves automagik-server to the new digest by itself

## 0.20.0 (2026-11-13)

`action_propose` now says in its input schema what each of its 22 actions takes: `args` has one branch per action, titled with the action, with that verb's fields, the ones it requires, and an example, so an assistant no longer learns them by trial and error. The door holds `args` to the branch its `action` names, so a refusal names the field of that action (`/args: missing required field name`) before the action's own check runs. A field the kernel fills in when the proposal is made (a GPU's instance kind, a disk's model, a snapshot's pool) takes any value, as before, and its description says the kernel fills it in.

- Merge PR 136: action_propose's args name each action's fields, and a wrong one is refused in that action's words

## 0.19.0 (2026-11-13)

Four sentences in the README and the guide said more, or less, than Arca does. Arca cannot run an app you name as a
service, but a small program in an image you name can run on a timer as a function once you approve its card. Each
machine runs its own Arca; machines you pair form a group, and an assistant can call a paired machine with a token that
machine made, but Arca does not yet spread services across machines by itself. `arca init` does find the default
config when `--config` is left out, like every command that writes. A function's image is pulled with the credential
set for its registry, if there is one.

The approval page speaks to the owner. It says "Arca asks before it changes anything", not only before a delete. An
action's card leads with one sentence of what the assistant wants ("Your assistant wants to create a Postgres database
called blog."), and says how to undo it in a `To undo` row. A create from a template also says what it takes of the
node in a `Uses` row (the CPUs and memory its template sets, or Arca's default share for a service, 2 CPUs and 2GiB;
in a tenant, its 16GiB disk; and its data disk), read from the template the approval binds. The verb's name, the target, the image by digest, the template's content and the fingerprint are in a
Details disclosure that starts closed and is named for its card, and a delete plan's and a request's fingerprints are
folded the same way; an image with no digest stays up front, since that row says what runs is not held to the approval. No
card row names a verb any more: a database's `Made as` row and a stopped create's `Start` row say what can be done
in words. After an approval the page says "Approved. Done: " and the card's sentence, not the verb that ran. The
signed statement and what the approval binds are unchanged.

When the node refuses the viewer token `arca status` found beside a missing `assistant-1.secret`, the refusal now names
the file it used, by its name alone; before, it spoke of a token file the owner never named. `arca --help` and
`docs/OPERATING.md` now say this step of `arca status` beside the other defaults.

- Merge PR 135: README and guide say what Arca runs and how paired machines relate, truthfully
- Merge PR 133: arca status names the token file it used when the node refuses it; tests for the PR 123 guard
- Merge PR 131: approval cards say in plain words what a change does and uses

## 0.18.0 (2026-11-12)

On a node that only looks, a read that worked no longer begins with "this node only looks: nothing here can be
changed ...": the answer comes first and that note after it, so an assistant that reads only the first text block no
longer reports a refusal. The text of `watch_report`, `service_list` and `arca_status` now carries the answer itself
(each instance, each service, and whether Incus answers and how long the node has run), not only a count.

A running service made from an image by digest now moves to a new digest in one call: `service_update {name, digest}`
stops it, rebuilds its root from the new digest (its data volume, config, secrets and firewall rules stay), starts it,
checks that it answers (through its host port, within 120 seconds or `timeoutSeconds`) and records the digest so a
restart keeps it. A failure at any step puts the old version back and the answer says it was rolled back. It needs a
`doctor` token and no owner approval, and works inside a tenant. It does this for `automagik-server`; there is no
update path for `automagik-workspace`, a virtual machine, yet. This replaces moving such a service by a remove and a
create, which deleted its data.

- Merge PR 132: the README's link row puts the Website first
- Merge PR 127: service_update rebuilds a running service on a new image digest and rolls back on a failed health check
- Merge PR 130: watch-only reports put the answer first
- Merge PR 125 delta: the real-Chromium RS256 test reaches the page and proves an RSA passkey enrols and approves

## 0.17.0 (2026-11-12)

Arguments a tool does not take are now answered as a tool result with `isError: true` and `droidd/error` `invalid_arguments`, in the same words, instead of a JSON-RPC error `-32602`, so an assistant reads why and corrects the call (MCP 2025-11-25). A value outside a closed list, such as an `action_propose` action that is not one, now lists the allowed values and names the nearest one. `arca call` prints such a failure as `{"code": "invalid_arguments", "message": ...}`. A call that names no tool, or a tool the server does not have, is still a JSON-RPC error.

A new Automagik starts from Automagik's published image: `automagik-server` and `automagik-workspace` now pin
Automagik's release 3.136.4 by its digest (they pinned 3.95.0 and a build of commit `5fe0be6`), with nothing built on
the node: Incus pulls the server's image at the create, and a workspace's Docker pulls it after `instance_start`. Omni channels are not in 3.136.4; they come through Automagik's welcome once
Automagik's fixed release is pinned. The hand-built `automagik` template and its build script stay as they were, for
the Omni channels plugin until then and for publishing on the tailnet. An installed
copy nobody edited is brought up to date by the upgrade; a service made before keeps running its own image, and
`service_status` shows the newer release under `update`. Keep such a service on its release: moving it today is a
remove and a create, and the remove deletes its data.

On the approval page, while no passkey is trusted, a waiting card's button says "Set up your passkey first" instead of
"Approve", and a tap on it takes the owner to the passkey setup, which is at the top of the page. Before, it asked for a
passkey there was none of and failed. Once a passkey is trusted the cards are drawn again with their Approve buttons.

The MCP server names the release it is. `serverInfo.version` said `0.1.0`, the version of the verbs' contract, on
`initialize` and beside every `2026-07-28` result; it is now the release, the version `arca --version` prints. A
`server/discover` answer now carries `serverInfo` too, where before the server was named only inside its `_meta`.

Passkeys can now be RSA keys (RS256) as well as P-256 keys (ES256). Some Windows Hello and TPM authenticators make only
RSA keys, and setting up such a passkey failed at its last step. The page now offers both, enrols either, and checks
either's signature on every approval and sign-in. A passkeys line names its key's `alg`, `ES256` or `RS256`.

`arca status` works on a node that was upgraded rather than installed fresh. Such a node keeps its viewer token beside
its config under another name (`viewer.secret`), and `arca status` with no `--token-file` asked only for the
installer's `assistant-1.secret`, so the first command after an upgrade told the owner to mint a token. When that file
is not there, `arca status` now uses a viewer token of this node from the same directory; a token of a wider scope is
never taken in its place. A `--token-file` or `ARCA_TOKEN_FILE` that names a file is still read alone.

- Merge PR 124: arguments a tool does not take are a tool result the model can read and correct, with the nearest name for a mistyped one
- Merge PR 129: the earlier-version comments and docs say the Automagik files shipped unchanged up to 0.16.0
- Merge PR 123: arca status on an upgraded node uses a viewer token beside the config when the installer's token file is missing
- Merge PR 125: passkeys that sign with RS256 enrol and approve, as ES256 ones do; EdDSA is not offered until something verifies it
- Merge PR 126: the MCP server names Arca's release as its version, as arca --version does, and server/discover says it too
- Merge PR 121: a new Automagik runs Automagik's published image v3.136.4; the hand-built template stays for Omni and tailnet publish
- Merge PR 122: while no passkey is trusted, every card says to set one up first and takes the owner to the setup

## 0.16.0 (2026-11-12)

The canvas Doctor can now propose a tenant's create and removal, a deploy's removal, and a function's create and
removal: every action the kernel lets a viewer propose. Each still waits for the owner's passkey on its card. To know
what to propose it now reads the tenants (with what each instance uses and the deploy it came from) and the functions
with their newest runs. A removal of a tenant, a deploy or a function deletes data or secrets for good, so its card and
its Approve button are drawn in the alert colour.

The `automagik` image is now named after everything it is built from: `arca-automagik-<commit>-dsh-<harness>`, 12 hex
digits of the Automagik commit and of a SHA-256 over the build's other inputs (the build script with its Node, Tailscale
and plugin pins, the DSH package files, and the dashboard's port). Before, it was named after the commit alone, so a
build with a newer DSH or any other new pin was refused as an image that exists, and the old one had to be deleted by
hand. The template changed, so an installed copy nobody edited is brought up to date by the upgrade. A node's image of
before stays, and a service made from it keeps running; a new `automagik` service is refused with the new name until
that image is built with `templates/automagik.build.sh`.

- Merge PR 120: v0.15.0's automagik.json is on the list of earlier versions, so an upgrade replaces it
- Merge PR 109: the Automagik image is named after every input of its build, so changing any pin builds a new image beside the old one
- Merge dev at v0.15.0 into set G
- Merge PR 107: the tenant removal card says the tenant's address block, when it was made, and the services it holds as of the proposal, and that services made later go too
- Merge PR 103: the canvas Doctor proposes all 22 kernel actions and reads tenants and functions, with the kernel's untrusted note first in what it reads

## 0.15.0 (2026-11-12)

The `automagik` image is now named after the harness too: `arca-automagik-<commit>-dsh-<harness>`, 12 hex digits of the
Automagik commit and of the SHA-256 of the DSH lockfile. Before, it was named after the commit alone, so a build with a
newer DSH was refused as an image that exists, and the old one had to be deleted by hand. The template changed, so an
installed copy nobody edited is brought up to date by the upgrade. A node's image of before stays, and a service made
from it keeps running; a new `automagik` service is refused with the new name until that image is built with
`templates/automagik.build.sh`.

More of a key is hidden in `service_logs`, a failed command's words and a function's output, and less of what follows
it. A PEM block whose END line was not printed is hidden over the lines after its BEGIN line that look like a key
(base64 of 16 characters or more, or a PEM header), and no longer to the end of the text, so a log or a function's
result after it stays shown. A text that begins inside a key (an END line with no BEGIN line before it) is hidden
from its start to that END line, so a window of a container's journal that starts inside a key shows none of the key
when the key's END line is inside the window. A run of 16 or more base64 characters that lies inside a stored key's
body is hidden, printed at another width or with each `/` written `\/`. A label may hold lowercase letters and
hyphens (`OpenVPN Static key V1`). A function's kept outputs and its runs' lines are redacted again when
`function_runs` reads them, with the secrets stored then.

Known gaps: a stored key whose letters were changed in case is still shown; for a key that is not a stored secret, its
lines after a BEGIN line with no END are still shown when each carries a prefix (a journal's timestamp, a colour code),
and so is a key longer than a journal window when neither its BEGIN nor its END line is inside the window; a stray END
line hides the text from its start, so a function's result that names such a line is hidden too; a stray BEGIN line
hides everything up to the next END line. `docs/OPERATING.md` lists them all.

- Merge PR 108: the 0.14.0 notes say what 0.14.0 shipped, and the key-hiding notes say when a window inside a key is hidden and what is still shown
- Merge dev at v0.14.0 into set F
- Merge PR 99: a key is hidden by its shape without hiding what follows it, in one pass over any log, and the journal is read at the lines asked
- Merge PR 104: the Automagik image is named after its commit and its DSH harness, so a new DSH builds a new image beside the old one and none is deleted by hand
- Merge PR 105: the guide's table says one step lets a node change things, and what that step leaves to the config
- Merge set E fix into set F
- Merge PR 65 commit 2: the Automagik image is built with DSH 0.2.2-rc.2

## 0.14.0 (2026-11-12)

The metrics sampler no longer reads the listing of every instance with its live state each tick. On a node where one
running virtual machine's guest agent is slow, that listing took up to its 10 second deadline, so a tick often had no
instance readings at all, and it slowed every service create made at the same time. Each tick now lists the instances
without state and reads each running instance's own state one after another, 2 seconds each and 4 seconds for all, the
ones asked longest ago first. `node_metrics` names, in each sample's new `instancesNotRead`, a running instance whose
CPU and memory a tick did not read, and why, in fixed words; its CPU and memory are left out of that tick's export.

On such a node the `crash_loop` alert was unknown whenever that listing failed, since it reads the instances' starts.
It is now evaluated there again: it can fire for a crash loop that was hidden before, and an alert held firing as
unknown can now clear.

A virtual-machine template can say what must hold between its settings (`settingRules`: one amount at least
another), and a create whose settings would not pass is refused when it is proposed, before any card. The two GitLab
runner pool templates now state what their script already refused on the machine's console: `concurrent` and
`jobCpu` from 1 to 999, `memoryOvercommitPercent` from 100 to 200, and 1 to 12 `runners`. Both files changed, so an
installed copy that was not edited is brought up to date by the upgrade, and a card for one of them that waits across
the upgrade is refused when approved, and must be proposed again.

A create is refused when the instance it would get has the name of another service's instance on the node: the
node's own service `x-<tenant id>` and that tenant's service `x`. Before, the second one was recorded and Incus
refused it.
A secret of several lines, such as a key file a virtual machine reads, is now hidden in `service_logs`, in a failed
command's words and in a function's output. Before, a log was cleaned line by line before the stored values were looked
for, so a value of several lines was never found and a key the guest printed on its console was shown to any token
that may read logs. Each line of such a secret of 16 characters or more is now hidden as a value of its own, and every
PEM block (BEGIN to END) is hidden whole before the log is cut into lines, a stored secret or not. A PEM block whose
END line was not printed is hidden to the end of the text, so a log after such a line shows `[secret]` and nothing more.

More of what a `service_create` would refuse is now refused when it is proposed, in the create's words, so no card is
shown for it: a name that is taken, a deploy the approved create could not add to, a tenant's machine on a host
bridge, a tenant's service from a template that opens a host port, a MAC another record holds, and a config with no
service project. A proposal with a bad name is told about the name first. What is read from Incus (a free address,
an instance Arca does not know, a local image) is still asked by the approved create alone; `docs/OPERATING.md`
lists it.

No token can be minted with the id `owner-approval` any more: it is the name an approved action runs under. If your
token directory holds `owner-approval.hash` from an earlier release, the node still starts, ignores that file and says
so in its log; remove it with `arca token revoke owner-approval`.

The refusal of a create that names a deploy somebody else opened is reworded, so it is true for every caller: "deploy
<id> was opened by another caller: only the caller that opened a deploy adds to it, and an approved action runs as the
owner's approval, never as the token that proposed it". A client that matched the old sentence must match this one.
A stop of an Automagik workspace or of a GitLab runner pool could be lost inside the machine. The script that
keeps each of them took its stop signal in the same process that did its work, and bash 5.2 can drop such a signal
without running the script's stop (seen under bash 5.2.21; Debian 13's own bash, which these machines run, was not
tested). A workspace's keeper then ran on until systemd killed it, a minute and a half later. A pool's controller
was killed too, after two and a half minutes, and that kill reached the controller alone: GitLab Runner and the
jobs' containers are Docker's, not the service's. So GitLab Runner was never told to stop taking jobs and went on
taking them, with no controller, until Docker stopped it as the machine went down or the pool's next start removed
it. Both scripts now take the signal in a process that does nothing else and stops the work from there, so the stop
cannot be dropped. A machine made from an earlier release keeps the script it was made with.

The GitHub runner pool's script had the same fault, in its controller and in every slot, and has the same change. A
lost stop there left runner containers running and registered on GitHub with no controller. The controller and its
slots now read their stop from a line that the one process holding the signal lets go of, and none of them has a
trap. The controller no longer signals its slots at a stop: each has read the same line and is cleaning up, and is
given the same minute to finish.

A card that waits while the node is upgraded to the version that binds a template's content (a create, or a database
made from the template) is now refused when its approval is submitted, and the approval is not used; propose it
again. Before, the approval was accepted and the create then refused.

A `service_create` the node has no room for is now refused when it is proposed, in the words the create uses (what is
in use, what is asked, what is allowed, and the config key), so the owner is never shown a card for it. Before, the
card was shown, the approval was accepted and used up, and only then did the create refuse. This covers the node's
caps on virtual machines (`kernel.vmLimits`, `kernel.bridged.limits`) and a tenant's caps. The approved create still
checks them, because the node can fill up while a card waits. One refusal for room can still follow an approval: no
free address in the service subnet.
Every service call read the live state of every instance on the node before it did anything, and Incus takes a
running virtual machine's state from its guest agent: on a node with a machine full of containers (a runner pool) that
one read took about ten seconds, the whole time it is given, so calls failed. Service calls no longer read live state:
`service_list`, `service_status`, `service_logs`, a secret, a link and the tenant reads answer at once whatever a
guest is doing. One thing works now that the guide promised and the node never did: `service_status` of a running
virtual machine on a host bridge shows the address its own network card holds (until now `ipv4` was always empty for
such a machine, in the list and in the status). It reads that one machine's state for it and, when Incus does not
answer, still answers, with `ipv4Problem` saying why. `service_list` reads no state, so such a machine's row has an
empty `ipv4` and the new `ipv4In: "state"`, which says the address is there to be read and is not "none". A create still reads live state, to pick an
address nothing holds. A read of Incus that fails fast is made once more.

A service call that failed because Incus was slow or did not answer said only `internal: the tool failed`, and the
node's log had no line for it. Such a call is now refused in words that say Incus did not answer, for which service,
and that the same request may be made again, under the code `incus_unavailable` (`incus_answer` when Incus answered
something this node cannot use, `state_not_saved` when the kernel could not save the change). When an answer is still
`internal`, the node's log gets one line with the verb and the reason. A virtual machine's secret may be 4096
characters and one line break at its end (a key file read whole). Such a value needs 8 characters that are not line
breaks: one of only line breaks is refused, and so is one that was accepted before, of fewer than 8 characters and
line breaks to make up the count (seven characters and a line break). A stored secret that long, or one of many
bytes a character, is taken out of logs and outputs like any other when it is one line; a secret of several lines is
not taken out by its value yet. A
container's or a function's secret that ends with a line break is refused in words that name the line break. A text
that is too short or too long for its field is refused in words that name the limit. See "When Incus does not answer,
and when the answer is internal" in docs/OPERATING.md.

A template whose image is `local:<alias>` and that already carried a `digest` was accepted before, and the digest was
ignored. It is enforced now: a create from such a template is refused unless the image under the alias has that
fingerprint, and a digest that is not `sha256:` and 64 lowercase hex digits is refused when the template is read. Check
a local template's `digest` against `incus image list` before you upgrade, or take the digest out.

Every run of a function now starts from its image's own root. Before a run starts, its container's root is rebuilt
from the function's image: from the copy the node already holds, the one the function's record took when it was
created, or from the registry by the approved digest when that copy is gone. So no run finds what an earlier one
wrote, which replaces the limit 0.13.0 named. A root that cannot be rebuilt is a run that does not start, and its
line says why. A run's line gains `root`, `rootImage` and `rootMs`. A function's first run rebuilds nothing, and its
line says `root` is `new`: a container that has never started still has the root its create made from the image, and
Incus cannot start one that was rebuilt before its first start.

What the owner approves on a card is now what is created. A proposed `service_create` or `postgres_create` is given,
by the node, the image its template names and a fingerprint of the template's content (its file and the scripts it
names). The card shows an `Image` row and ends with a `Template content` row, and the approved create runs only while
the template on the node is still exactly that one: an edit, or a template installed again by an upgrade, refuses the
create with "propose it again". An image named without a digest is shown with words that say so. Two new optional
arguments, `image` and `templateDigest`, are filled in by the node; a caller that states one must state the node's
own. A proposal for a template that is not installed, or whose script is missing, is now refused when it is made.

**If your node has templates from 0.13.0 or older:** upgrading with the installer now brings them up to the release.
A shipped template that nobody edited is replaced with this release's and named in the report; one you edited is
kept and named, with the command that replaces it. For a node the installer does not run as a service, run `arca
templates install --config <file>` once after the upgrade (or `arca init --enable-changes` again). 0.13.0 said to
use `--replace` for this, which also overwrites your edits: it is no longer needed. A service that already exists is
not changed.
A service's or a function's image can now be on a registry that asks for a credential. The credential is set by the
registry's address (`registry_secret_set`, with `registry_list` and `registry_secret_remove`) and is kept in the
node's secret store; no record, proposal, card or journal line holds it. Incus is sent it in the registry's address
when the image is fetched, and Incus keeps that address with the image for as long as it keeps the image, where
whoever may use Incus on the machine can read it: so set only a credential that can read, and only what the node
pulls. A create whose image is fetched that way says so on its card and runs only from an approved proposal; the
image, and the credential with it, leaves Incus with its last function or service. Every ten minutes the node looks
at the images it fetched that way, turns off Incus's own re-fetching of them where it is on, and deletes one that
nothing has been made from for fifteen minutes; each such step is a line in `registry-images.jsonl`.
`docs/OPERATING.md`, "A registry that asks for a credential", has the whole of it.

A commit to the node's store that works but takes over one second is no longer called a failed write. It has its own
counter, `arca_store_slow_commits_total`, and its own alert, the warning `store-commit-slow`.
`arca_store_write_failures_total` and the critical alert `store-write-failed` now mean only a write the store refused. A
dashboard or an outside alert built on `arca_store_write_failures_total`, or on `store-write-failed`, stops firing for a slow
disk: watch the new counter or the new alert for that. Both counters start at 0 when the server starts, as before.

A GitHub runner pool now keeps every class one place under `maxSlots`. A free place goes to the class with the fewest
runners, and when a class has no runner while every place is held, one runner that waits for a job is retired for it;
a runner that has a job never is. A pool created with `maxSlots` below the number of classes does not start, and says
both numbers and what to set. It is still a cap on registered runners, not on running jobs, and a place is not
memory: "A place for every class" in `docs/OPERATING.md` says what is kept and what is not. Pools that exist keep the
script they were created with; a pool of one class works as before.

The GitHub runner pool template now states that rule (`settingRules`), so a create with `maxSlots` below the number
of classes is refused when it is proposed, before any card, and no machine is made for it. The rule is the plain
one: a pool of one class created with `maxSlots` 0, which ran with one place, is refused at create too; set 1. The
template's file changed, so an installed copy that was not edited is brought up to date by the upgrade, and a card
for it that waits across the upgrade is refused and proposed again.

- Merge: the fake Incus answers slowly again for the sampler tests, and reads that must miss their deadline are never answered (fixes the set E build: PR 92 removed slow_reads, PR 95 used it)
- Merge PR 96: clippy runs on every target in CI and in the release, and the test code's lints are fixed
- Merge PR 97: the link race test stops and joins its status thread before it fails, and the canvas snapshot test's waits are bounded and still catch a cache that waits on the device
- Merge PR 98: a GitHub runner pool keeps GitHub's own refusal even when its answer is cut off, says when a runner is updating, and a slot started at a stop registers nothing
- Merge PR 95: the metrics sampler lists instances without live state and reads each running one's state within a budget, naming the ones it did not read
- Merge PR 94: asking whether link serve runs no longer makes a starting serve stop as already running
- Merge PR 92: four load-flaky tests wait on the thing itself, and the canvas snapshot test counts held Arca requests
- Merge PR 91: a GitHub runner pool asks a runner again after its update, and a lost answer to a sent request is not a pool failure
- Merge PR 90: a multi-line secret is hidden line by line and a PEM block is hidden whole before a log is cleaned
- Merge PR 89: a settings rule names its setting in 1 to 64 plain characters, functions and template databases are name-checked, GitLab pools state their ceilings
- Merge PR 88: the GitHub runner pool takes a stop in one process, so bash 5.2 cannot lose it
- Merge PR 87: a service call no longer waits on a guest's agent; instances are listed without live state
- Merge PR 86: settings rules are refused when proposed
- Merge PR 80: a GitHub runner pool keeps one runner per class
- Merge PR 82: a refused secret value is refused in words
- Merge PR 85: an upgraded node replaces the keeper and GitLab pool scripts earlier releases shipped; CI fetches tags
- fix(service): more of what a create refuses is refused when it is proposed, and no token takes the name approved actions run under
- fix(templates): the workspace keeper and the GitLab runner pool take a stop signal in a process that runs no command substitution
- feat(registry): an image on a registry that asks for a credential is fetched with the one set for that registry, and the node sweeps what it fetched
- fix(service): a create the node has no room for is refused when it is proposed
- fix(alerts): a slow commit to the store is called slow, and only a write that failed is a failure
- fix(service): a card's rows come from one read of its template
- fix(function): a function's first run rebuilds nothing, because Incus cannot start a container rebuilt before its first start
- an upgrade through the installer brings the shipped templates up to the release and keeps what the owner edited, and no printed command holds a placeholder a shell would misread
- an approval card for a service or a database shows its image and binds the template's exact content, and the create refuses a template changed since
- every run of a function starts from its approved image's own root, rebuilt from the copy the node recorded at create
- fix: a GitHub runner pool looks at every slot once per pass, so a place that frees goes on in turn and no free slot starts a tick late
- a template's local image may be pinned by its fingerprint, and a create refuses when the name holds another image
- fix: a database card that waits across a node restart keeps what it said, and says 'generates' only when a password will be generated
- fix: the canvas plugin loads on a DSH 0.2.2-rc.2 host as well as rc.1, with its range pinned by a test (diff read by the Orchestrator)

## 0.13.0 (2026-11-12)

On a node that only looks, the refusals of an instance start, stop or restart, of a storage change and of a GPU
assignment no longer hold the word `watch-only`, which they did in 0.12.0: they carry the same sentence as every other
refusal and every answer of such a node, `this node only looks: nothing here can be changed until the node is running
with changes turned on (arca init --enable-changes, then restart the node if init did not)`. Their codes are unchanged
(`InstanceLifecycleDisabled`, `StorageDisabled`, `GpuDisabled`): match on the code, not on the words.

**If you installed the templates with 0.12.0 or older:** the shipped `postgres-autopg` template now makes the
database's password itself, so a database you approve on the page starts by itself. Your node keeps the template it
already has. To get the new one, run `arca templates install --replace --config <file>`; it overwrites shipped
templates you edited. A `postgres-autopg` service that already exists is not changed, and keeps its password.
Arca now runs functions: a program in an OCI image by digest, run on a timer, each run one start of a container of its
own that is stopped again when the program exits. A function is created and removed only from a proposal the owner
approves, and its card shows the image and digest, the command, the timer, the limits of a run (time, memory, CPU), the
names of its secrets and everything it may reach: the services of this node its links name, each on one tcp port, the
private addresses the node's config names for it, and no connection to any public address. One way out stays, and
the card says it: names are looked up through the node's DNS, which asks the internet's name servers, so a program
can send a little data out in the names it asks for. Secrets are set by name
(`function_secret_set`) and a run is given only the ones its function names. Each run writes one line to a run log
that is also the meter (start, duration, CPU time, memory peak, outcome, the program's result line), read with
`function_runs`; a run writes nothing to the desired state or the effect journal. A program's last output line is its
result, one JSON object with `"ok"`. Six new verbs: `function_create`, `function_remove`, `function_secret_set`,
`function_list`, `function_run`, `function_runs`. Known limit: a run can write its container's root file system, and
the next run finds what it wrote (Incus refuses to start an OCI container with a read-only root). `docs/OPERATING.md`,
"Functions", has the whole of it.

`postgres_create` now works on a node set up from a clean install. On a node whose config sets no
`kernel.postgresImage`, it makes a service from the node's `postgres-autopg` template, with the image fetched by
digest and the password the template generates: give the name only. A database made this way is a service: connect
to it with `service_connect`, remove it with `service_remove`; `postgres_list` shows it with `service: true`. A proposal's card
shows the image and binds it, and a template changed before the approval refuses the create.

No call chooses a database's image any more. A `doctor` or `operator` token's own `postgres_create` used to run any
digest-pinned image it named; it now uses the node's template, or `kernel.postgresImage` where the config sets it, and
a call that states another image is refused. A node whose config sets `kernel.postgresImage` keeps the old kind of
database whole, and its records and lists are unchanged; `image` is now optional in the call.

- a database from a clean install is the shipped Postgres service, made through the owner's card, and no token names its own image
- functions, a program that runs on a timer in a container of its own, created only from the owner's card, with limits and a run log that is the meter
- after arca init a person sees one next action, the shipped Postgres service makes its own password so it starts through the card alone, and the README says what 0.12 does
- a node that only looks still shows its services, their status and their logs, and refuses every write first, in one sentence
- a runner pool obeys a stop at once, in every loop and during a request

## 0.12.0 (2026-11-12)

- the installer shows the one line that connects an assistant, arca status says who approves and which tokens do not wait, and a machine with no screen is told what to run
- fix: token reload, link pair and link join never let a stale ARCA_CONFIG pick the node
- one rule for finding the config on every command, a stale ARCA_CONFIG never picks the node for a command that hands out or removes, and an unknown field is named
- fix: arca init calls the node's address the way token reload left it, so the merged set compiles (diff read by the Orchestrator)
- arca init --enable-changes, one guided step from a node that only looks to one that can make changes, and it names every token that could change things without the passkey
- arca token reload, a checked reload that never signals a stranger or a node still starting, and every hint names it

## 0.11.0 (2026-11-12)

The MCP server now speaks protocol version `2026-07-28` beside `2025-11-25`. For a client of `2025-11-25`, or one that
sends no version header, `initialize`, `ping`, `tools/list` and `tools/call` answer as before. The server used to read
no version from a request and now does, so four answers changed for such a client:

- `server/discover` answers; it used to be an unknown method.
- A `MCP-Protocol-Version` header naming a version other than `2026-07-28`, `2025-11-25`, `2025-06-18` or `2025-03-26`
  is refused with `400` and the list of supported versions.
- A `MCP-Protocol-Version` header sent twice, or one that is not visible ASCII, is refused with `400`.
- A version in `params._meta` is read even with no header: an unknown one, one that is not a string, and one that
  differs from the header are refused with `400`.
A service of the node's own project can now be let through to one private address on one tcp port, for example a
GitLab on another bridge of the node or on its tailnet. It takes two keys, and neither alone: the node's config names
it (`kernel.serviceDestinations: [{ "service", "address", "port" }]`, one IPv4 address, never a range or a name), and
the owner approves the service's create, whose card carries a `Private network` row with the address. A direct create
of a named service is refused with `NotApproved`. The service's own Incus ACL is the only thing that changes, and only
tcp to that address on that port becomes reachable: every other tcp port, udp, icmp and every other IP protocol to it
stay refused. Nothing of the host's firewall or routing is touched, so the node must already forward and masquerade
that path, and the destination then sees the node's own address: whatever trusts that address there trusts everything
in the service. A tenant's service, an address of the node's own and a virtual machine on a host bridge never get one;
`serve` refuses to start when the config loses an entry a service's record carries; `service_list` and
`service_status` show `destinations`, and status says for each whether it stands. An existing service is not changed
by an entry: remove it and create it again. Known limit: taking an entry out of the config does not close the address;
remove the service first. Not yet run on a live node. See "A service that may reach one private address" in
`docs/OPERATING.md`.

- a service of the node's own project may reach one private address on one tcp port, named in the node's config and shown on the owner's card
- the approval page on one machine with no domain, at http://localhost, and the first passkey's setup code on the terminal
- a loopback HTTP MCP door by default, the installer prints the line that connects an assistant, and arca status says whether the door is open
- every route of the approval page answers with or without a trailing slash, and the canvas page loads its assets from both
- a node never set up for services answers an empty service and tenant list, and one that still holds service records keeps refusing
- the common commands need no flag, arca status says the node in words, and a refusal says the next step
- the release build's path check reads a path whole, stops when it cannot search, and judges by what is committed
- the MCP door speaks protocol version 2026-07-28 beside 2025-11-25, and answers server/discover

## 0.10.0 (2026-11-12)

`service_status` now answers `update` for a service whose version is known: `pin`, the version it was created with,
`templatePin`, the one the template installed on the node names now, and `state`, `same` or `differs` (`unknown`
with a `problem` when the installed template cannot say). `service_list` carries `update` only on a service that
differs, and the canvas marks it "Other version". Both versions come from the node's own records and files: no
registry is asked, nothing is written, and it never says which of the two is newer. A virtual-machine template says
where its version is with a new key, `"update": { "pin": "<a key of settings>" }`; the shipped `automagik-workspace`
names `serverImage`. A container's version is its `digest`. It only tells you: the way to the template's version is
still `service_remove` and `service_create`. See "Whether the installed template names another version" in
`docs/OPERATING.md`.

- a service's status says whether the installed template names the same version as the one running, another one, or cannot tell

## 0.9.0 (2026-11-12)

- The README and `docs/QUICKSTART.md` now fetch the installer from the newest release
  (`https://github.com/automagik-si/arca/releases/latest/download/install.sh`) and no longer from the `dev` branch:
  what runs is the released `install.sh`, which that release's `SHA256SUMS` lists.
- A new template, `gitlab-runner-pool`: one virtual machine that runs the CI jobs of one GitLab, self-hosted or
  gitlab.com, with GitLab Runner 19.5.3 (by digest) and the docker executor. One pool serves up to twelve runners
  created in GitLab, each with its own token (`GITLAB_RUNNER_TOKEN_1` to `GITLAB_RUNNER_TOKEN_12`), limit and size of
  job, under one cap of jobs at once; `url`, `concurrent`, `jobCpu`, `jobMemory`, `serviceMemory`, `jobServices`,
  `runners`, `memoryOvercommitPercent` and `reach` are given at create. Every job runs in fresh containers on a network of its own, never
  privileged and never with the Docker daemon's socket; the virtual machine, not the container, is the boundary. The
  pool checks the jobs' memory against what the machine reports and does not start when they do not fit, with the
  numbers (`memoryOvercommitPercent`, 100 to 200, lets the caps add up to more than the machine has, for a mixed
  load whose jobs cannot be told apart); it says in one sentence each why a GitLab is not reached (the name, a timeout, the certificate, a token);
  and its status block has the jobs that run now and each finished job's result. With `reach` `tailnet` the machine
  joins a tailnet (`TAILSCALE_AUTHKEY`) to reach a GitLab that is only there, found by its full tailnet name, by
  ordinary DNS, or by the node `gitlabNode` names. `gitlab-runner-pool-large` is the same
  pool in a machine of 32 CPUs and 64GiB. It has not run against a real GitLab yet: see "A pool of GitLab runners"
  and "The GitLab pool" in `docs/OPERATING.md`.

- a pool of GitLab runners as a template, in two sizes: one machine, up to twelve runner registrations under one limit of jobs, each job capped and on its own network

## 0.8.0 (2026-11-11)

Releases are now cut by themselves: every change that lands on `dev` and ships is released, numbered and published
without anyone writing a version or a tag. The numbers changed with it. A release is `0.N.P`, with no `alpha` word:
`0.8.0` follows `0.1.0-alpha.7`, a change to what the binary is built from takes the next `N`, and a change that ships
without changing the binary takes the next `P`. The canvas package carries the same version as the binary. Arca is
still an alpha for single hosts; the number no longer says so, `docs/OPERATING.md` does.

Each release now carries `install.sh`, the installer, beside the binary. It installs the release it comes with, and
`SHA256SUMS` lists it with the binary: check a download with `sha256sum --check --ignore-missing SHA256SUMS`, and
stop unless it prints `arca-<version>-linux-x86_64: OK`.

- A workspace's own settings are given when it is created: the `automagik-workspace` template lists `reach`,
  `publicUrl` and the three Cloudflare Access settings in `createSettings`, so `service_create` takes them in
  `settings` and no copy of the template is made. `serverImage` is not listed: the image a workspace runs stays the
  template's to pin. `publicUrl` now ships empty, which means "not set".
- The `automagik-workspace` template can be reached on a tailnet instead of through a Cloudflare Tunnel:
  `settings.reach` is `cloudflare` (as before, and when it is left out) or `tailnet`. With `tailnet` the machine
  runs a Tailscale node (Tailscale's own image, by digest) in a network namespace of its own, which serves HTTPS on
  port 443 of the machine's tailnet name, never Funnel, and reaches the gate through a relay on a private network
  that leads to the gate's port alone. The node never shares the server's namespace, where it would hand every
  loopback port of the workspace to the tailnet. Its one secret is `TAILSCALE_AUTHKEY`, handled like the tunnel's token, and the node's identity is kept
  on the machine's disk. The gate then signs its owner in itself, with passkeys, after a first claim; the keeper
  says whether the node is logged in, under which name, and whether the gate is claimed, and never reads the claim
  code. Arca does not yet hand that code to the owner. Both reaches now pin the Automagik server build that has
  the passkey sign-in (`5fe0be6`). With the Cloudflare reach the connector is no longer started beside a gate that
  has no Access settings, where nobody could sign in through it. See "On a tailnet instead" in `docs/OPERATING.md`.
- An installer, `scripts/install.sh`: one command that leaves what `docs/QUICKSTART.md` leaves, a read-only node
  for the user who runs it. It checks the machine first (Linux, x86_64, glibc 2.34 or newer, `curl`, `sha256sum`, a
  runtime directory that is the user's alone, an Incus socket this user may open) and, when something is missing, says
  what and how to fix it and changes nothing. It refuses to run as root. It downloads one named release (the one its
  own `ARCA_VERSION` line names, which is the release it was published with, or the one `--version` names; it never
  asks GitHub which release is the latest), checks the program against the release's `SHA256SUMS` and puts it at
  `~/.local/bin/arca`; an older release is never put over a newer program unless `--version` names it. Where there is
  no config it writes the quickstart's and mints one `viewer` token; a config that exists is not changed. It runs the
  node as `arca.service`, a systemd user unit, and ends with the node's answer to `arca_status` and the two ways to
  connect an assistant. It starts a node only for a config it wrote, or through its own service from an earlier run,
  and only where it can ask the node afterwards: for any other config, and where `systemctl --user` does not answer,
  it starts nothing, prints the one command that starts the node and ends with exit code 3. A node that answers and
  cannot reach Incus is a failure. A second run replaces the program and restarts the service; `--uninstall` removes
  the unit and the program, while the program is still the file it installed, and keeps the config, the tokens and
  the state. It never runs `sudo`, writes only in the user's home, never prints the token, and works from a pipe and in
  a shell with no `XDG_RUNTIME_DIR`. It refuses a user who already has the operating guide's units
  (`arca-watch.service`, `arca-shim.service`). The addresses in the quickstart still read the script from the
  `dev` branch. It is tested against stand-ins, and was run for real only on a machine that already had Incus and
  Arca.
- Two families of refusal have their own codes, so a caller no longer reads the sentence to tell them from any other
  refusal. `capacity`: the call would pass a cap of a tenant or of the node (instances, containers, virtual machines,
  CPUs, memory, disk, tenants, addresses). `rate`: the caller asked too often or already has too much waiting
  (`kernel.tenants.createRate`, the 5 and 20 pending approval requests, the Omni pairing hold-off). Until now all of
  these came back as `refused`. **A caller that matched `refused` for them must match the new codes.** Every sentence
  is unchanged. Fields stand beside the code in the error's `data`. For `capacity`: `scope` (`tenant` or `node`:
  whose cap it is, since a tenant under its own caps can be refused because the node is full), `limit`, and when
  known `have`, `want` and `max` (bytes for memory and disk, a count otherwise). For `rate`: `retryAfterSeconds` when
  the wait is known. Either gains `proposeAgain: true` when it came from running an approved action, whose approval
  is spent. `RateLimited` and `TooManyProposals`, the codes of the two proposal refusals, keep their names;
  `RateLimited` gains `retryAfterSeconds`. The OpenRPC document lists the four codes under `x-arca-refusals`, each
  with its `family` (`capacity` or `rate`) and the schema of its `data`, and dropping a listed code, family or value
  is a break against a released document. The approval page's 403 answers carry the same fields, and its 429 answers
  carry `refusal: "rate"` beside `message`. The table is in `docs/OPERATING.md`, "Refusals for want of room and for
  asking too often".
- The README is now one short page: what Arca is, how to get it, how it works and what it runs, with the Arca logo and
  one diagram (the files are in `assets/readme/`, each with one file for a light page and one for a dark page). Its
  long sections moved into `docs/`: the quickstart is `docs/QUICKSTART.md`, with "Install with one
  command" above its steps by hand; the status table and "What it does today" open `docs/OPERATING.md`; the crate
  table is `docs/ARCHITECTURE.md`; "Build and test" and "Releasing" are `docs/BUILDING.md`. A link to
  `README.md#quickstart-a-read-only-node-in-five-minutes` now stops at the top of the README: the quickstart's address
  is `docs/QUICKSTART.md`.
- A new shipped template, `automagik-workspace`: one Automagik workspace in its own virtual machine (2 CPUs, 4GiB,
  20GiB), published through a Cloudflare Tunnel whose connector runs inside the same machine. A keeper runs the
  Automagik server, its gate (the same image, the only door to the server) and the connector in one network
  namespace, in the shape of Automagik's own compose file; nothing listens on the machine's addresses, and the
  template has no port, no link and no host listener. Its one secret is `TUNNEL_TOKEN`. Its settings carry the
  public address and the owner's Cloudflare Access application (team domain, audience tag, allowed e-mail
  addresses), all three or none. The first boot says on the console what it installs and what failed, and the keeper
  says whether each part is healthy (HTTP 401) and whether the tunnel has registered. The pinned server image is the
  first build with the gate and its Cloudflare Access sign-in. No workspace was brought up on
  a real machine in this work: see "An Automagik workspace in its own virtual machine" in `docs/OPERATING.md` for
  the steps and for what stays unproven.
- Automagik Arca carries the Open Intelligence tag of the [we unfold](https://weunfold.ai/) movement, in its
  one-colour cut with the we unfold mark: in the two READMEs, and at the foot of every page `arca serve` returns (the
  approval page, the canvas, its sign-in page and its error page). On a page it is an inline picture 170 px wide, in
  the page's ink on the page's ground in light and dark, loaded from nowhere and never a link. The files and where they
  come from are in `assets/open-intelligence/`.
- A service may talk to the kernel. A container template declares `kernelAccess: { "port": <n> }`, and its service, in
  the node's own project, finds the kernel's MCP at `http://127.0.0.1:<n>/mcp` inside its instance: one Incus proxy
  device that listens inside the instance and connects to the node's new services socket, `listen.services`. That
  socket serves the MCP routes alone and never the approval page, to the server's own user and to root, so no other
  local user reaches it and it has no port. Nothing crosses the bridge and no ACL rule changes. The token the service
  is given still decides everything: without one every call is 401. Such a service is created only from a proposal the
  owner approved, whose card says the access in words; it is refused in a tenant and on a node that sets no
  `listen.services`. `serve` refuses to start while a service has the access through a socket the config no longer
  serves. `service_list` and `service_status` show it. See "A service that may talk to the kernel" in
  `docs/OPERATING.md` and Rule 69 in `docs/OWNERSHIP.md`.
- `GET /metrics` and `GET /alerts` are held to a token's tool list, as the verbs they read are: a token minted with
  `--tools` needs `node_metrics` for `/metrics` and `alerts_list` for `/alerts`, or the route answers 403. A token
  with no tool list reads both, as before. **If a scraper's token has a tool list, add the verb to it.**
- `serve` binds the services socket only where every directory above it, too, belongs to the server's user or to root
  and cannot be written to by anyone else (a sticky directory such as `/tmp` may be above it).

- the release build no longer takes the runner-pool template's /home/runner paths for a leak, and names any path it does refuse
- versions are cut automatically: a push to dev that changes the product publishes a release with its program, its installer and their checksums
- a short README with the logo and the diagram; the quickstart, the layout and the build notes move into docs (owner's wording, safety lines exact)
- the workspace template takes its address, reach and sign-in settings at create, on the owner's card
- a tenant's block filled by something else is the node's capacity, not the tenant's
- the workspace template can be reached on a tailnet only, through a node in its own network and a relay to the gate
- out-of-room and rate refusals have their own codes, say whose limit it was and when to try again
- the approval card shows every element of a list setting; sizes, numbers and characters in settings are checked before approval
- settings at create for templates that list them, the runner pool's follow-ups, and default sizes that fit
- scripts/install.sh, one command that sets up a read-only node
- a finished folder copy leaves the list before it is journalled; the tests that depended on a machine's speed or on downloaded crates no longer do
- the runner pool's first boot installs the docker command and says what is missing; pool tests can no longer hang; every CI job has a limit
- the read-only web routes follow a token's tool list; the services socket checks the directories above it; a rebuilt record follows the device (security re-check SHIP)
- a template may give its service access to the kernel, through a socket that serves the token-protected API alone
- automagik-workspace, one Automagik workspace in its own virtual machine behind its gate and a tunnel
- the README opens with what Arca is, what works today and what does not yet (wording from the page's fact table)
- a link to a project that does not exist always lands on the default project
- Merge pull request #1 from automagik-si/fix/ci-timing-tests
- service_create takes start: false and creates the service stopped
- the Open Intelligence tag of we unfold, one colour, in the READMEs and in the pages' footers
- a virtual machine in a tenant has its stored secrets written into its guest
- the repository's own CI on Arca's runner pool for trusted events, hosted runners for the rest; a bench against GitHub's runners
- a virtual machine takes a first-boot script, settings and secrets; github-runner-pool template

## 0.1.0-alpha.7

The first release under the name Automagik Arca, and the first with a binary to download since `0.1.0-alpha.2`. The
tags `v0.1.0-alpha.3` to `v0.1.0-alpha.6` were never published as releases, so this section covers everything since
`alpha.2`.

**The name.** The product is now called Automagik Arca. The binary is still `arca`, and nothing a running node reads
has changed: the config keys, the paths, the verb names, the marks on Incus objects and the project names are the same.
The repository is `github.com/automagik-si/arca`.

**New in the binary.**

- `arca --version` (also `arca version` and `arca -V`) prints `Automagik Arca <version> (<short commit>, <target triple>)`.
  `arca_status` now reports this release's version, `0.1.0-alpha.7`, where it used to say `0.1.0`.
- A portable Linux x86_64 binary, linked against glibc 2.34, so it starts on Enterprise Linux 9, Ubuntu 22.04,
  Debian 12 and newer. `scripts/release.sh` builds it with its `SHA256SUMS`.

**Owner approvals.**

- `arca serve` serves an approval page. The owner approves with a passkey, one tap per change. The first passkey is
  enrolled with a one-time code shown on the node's own screen, with no terminal step, and a trusted passkey adds or
  removes another.
- An assistant can propose an action (`action_propose`) or ask for an approval (`owner_approval_request`); the owner
  approves or declines it on the page. The cards say what will happen and, afterwards, exactly what happened, also when
  an approved action then fails.
- One page can approve changes for another kernel on the same machine or on another machine.
- Every destructive verb takes an optional `confirm`.

**Services.**

- Services from templates: create, list, status, logs, removal, connections between services, secrets, and publishing.
  The shipped templates are installed in one step with `arca templates install`, and include a template that publishes
  a service through a Cloudflare Tunnel.
- Services have limits, autostart, data volumes of their own and a LAN port.
- Postgres databases over MCP, with consumer links.
- A service another manager created can be imported in place, and released again.
- The Omni verbs, built on the service model.

**Machines.**

- Virtual machines, on bridged nodes (the host's own bridges, with required caps) and on mixed nodes (containers on the
  managed network beside virtual machines).
- Tenants: isolated service projects on one node, each with its own caps and addresses, with provisional deploys.
- `instance_start`, `instance_stop` and `instance_restart` for Arca's own instances.
- Per-card GPU inventory and readings, and assignment approved by passkey.
- Adoption takes stopped containers too, lists what a container already uses as allowances, and `adopt verify` can
  check a service through an http address.

**Snapshots.**

- The owner plugs in a disk, picks it as snapshot storage, and takes snapshots of apps and data volumes onto it, each
  step approved. Folders are snapshotted through an unprivileged copy helper.

**Health.**

- Alerts: rules in `alerts.json`, `alerts_list`, a HEALTH line, and a Prometheus export (`GET /metrics`, `GET /alerts`).
  Readings cover disk pools, instances and crash loops, connection latency, SMART drive health, and incus-osd updates,
  Secure Boot and TPM.
- The node keeps its metric points and alert events in a SQLite store of its own, with rollups and retention.
- Host metrics read the Incus host's own totals and choose local or remote at runtime. The watcher sweeps on a schedule
  instead of on each call.

**Nodes talking to each other.**

- `arca link`: two nodes pair with a one-time code, keep their membership in sync, and carry MCP calls to each other
  (`arca call --peer <name>`).

**The canvas.**

- `packages/arca-canvas-dsh`, a DSH plugin: machines, projects, services, GPUs, phones and desktops on one canvas, every
  Arca host in one view, a Doctor chat that answers in plain language, and approvals inside the canvas. A remote canvas
  sits behind the owner's passkey.

**Tokens and the MCP door.**

- A token can be limited to a list of tools, and revoked; `SIGHUP` reloads the tokens.
- `journal_list` and `ontology_query` are new reads. The OpenRPC document carries each verb's `readOnlyHint`.

**Not in this release.** There is no `arca init`; Linux x86_64 is the only published binary.

## 0.1.0-alpha.2

The last release published before this one, on 2026-10-30.
