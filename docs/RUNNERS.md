# Runners: a fresh machine for every job

Design note for Arca's GitHub Actions runners, the replacement for the fixed-slot `github-runner-pool` template. It says
what is built, in what order, and why. The operating guide follows in [`OPERATING.md`](OPERATING.md) once the first
slice ships.

## What changes

| | The `github-runner-pool` template (today) | Runners (this design) |
|---|---|---|
| Where a job runs | a slot inside one long-lived pool VM: the runner in one container, Docker in a sidecar | its own virtual machine, cloned copy-on-write from an image snapshot, destroyed when the job ends |
| What a job finds from earlier jobs | the slot's toolcache, Docker images and build cache | nothing: the clone is deleted, not cleaned |
| What a job sees | the whole pool VM (`nproc` 16, 31 GiB) whatever its limit | exactly its size: a 4-CPU, 16 GiB job is a 4-CPU, 16 GiB machine |
| Docker | a sidecar daemon; a bind mount outside the workspace is empty | a normal systemd service on the job's machine, as on GitHub |
| Workspace | `/home/runner/_work/<repo>/<repo>` | `/home/runner/work/<repo>/<repo>`, as on GitHub |
| How many runners | a fixed number of slots, always on | as many as GitHub has jobs for, inside a reserved budget; none when the queue is empty |
| Where the GitHub credential lives | inside the VM that runs the jobs | in the Arca kernel only; a job machine receives one single-use runner configuration |
| Size per job | per slot class, fixed at create | per label: `runs-on` picks a size class |
| When sign-in fails | the pool retries silently | an Arca alert fires |
| Logs of a failed job | gone with the slot's container | the runner's output and `_diag` kept on the host for 7 days, readable by root only |

## The parts

```
GitHub (scale set API)                     Arca kernel (host side)                         Incus
──────────────────────                     ───────────────────────                         ─────
runner group ── scale set per label set ◄── listener: one long poll per scale set
                                             │  statistics, job messages
                                             ▼
                                           controller: demand = warm + assigned jobs,
                                             inside the pool's CPU/memory budget
                                             │                    ▲
                     generatejitconfig ◄──── signer (holds the    │ job ended, logs
                                             App key; mints one   │
                                             JIT config per VM)   │
                                             │                    │
                                             ▼                    │
                                           launcher (trait) ──────┴──► VM clone of the runner image
                                             Incus VM (default), or   runner + Docker on the VM
                                             Firecracker microVM      one job, then deleted
```

- **Listener.** A Rust port of GitHub's own scale set client (`actions/scaleset`, the protocol
  actions-runner-controller's listener speaks). One message session per scale set; a long poll (up to two minutes)
  answers with the scale set's statistics and its job messages. No webhook, no public address.
- **Controller.** Keeps, per size class, `min(max, warm + TotalAssignedJobs)` runners alive, as long as the pool's
  budget allows. It acquires the jobs GitHub offers, starts a machine for each runner it wants, records each job, and
  destroys the machine when its runner exits.
- **Signer.** The one place that holds the GitHub App's private key and its installation tokens. It derives the
  Actions service connection (a one-hour token) the listener uses, and mints every just-in-time (JIT) runner
  configuration, with an audit record per mint. The key never leaves it, and never enters a job's machine.
- **Launcher.** A trait with two implementations: an Incus virtual machine cloned from the runner image (the default),
  and a Firecracker microVM restored from a memory snapshot (a pool's `launcher: "firecracker"`, below). The
  controller, the listener and the tests do not know which launcher they drive.
- **Image.** A real Ubuntu VM image built from GitHub's own `actions/runner-images` scripts, with the runner program
  installed for user `runner` and Docker as a systemd service. Built and versioned separately; the launcher only names
  it.

## GitHub's side

Scale sets are GitHub's mechanism for runners that come and go with demand.

- The person picks the label names. A pool is configured with one or more **size classes**, each with the label set
  its jobs use in `runs-on` (for example `acme-4vcpu-ubuntu-2404`) and its machine size. Arca never rewrites
  workflows and never adds its own name to a label.
- Each size class is one scale set, named after its first label, in the pool's runner group. A scale set receives
  only the jobs whose `runs-on` matches its labels, so the label a job asks for decides the size of its machine.
- The runner group is GitHub's list of repositories that may send jobs here. It is the access control; a label is not.
  When the App's installation lists no repository (the usual case: the App asks only for the organisation
  permission, so GitHub offers no choice), Arca opens its own group to every private and internal repository of the
  organisation (`visibility: all`), public repositories off; when it lists repositories, to exactly those. A group of
  Arca's name it did not make is left as it is. The table, and how a change you make on GitHub is kept, are under
  "Mode 2" in [OPERATING.md](OPERATING.md). `github_bindings` says which holds as `runnerGroup.access` (`all-private`,
  `selected`, `unknown`; `none` for a connection made by Arca 0.45 or older that the next sync opens; `unchecked`
  after a sync that failed) and in words as `runnerGroup.accessWords`.

**Public repositories and fork pull requests.** A runner group serves a public repository only when its "Allow public
repositories" setting is on. Then a pull request from a fork can carry its own workflow file naming the pool's label, and
GitHub runs the pull request's copy of the workflow for `pull_request` events: anyone's code, with passwordless sudo, on
a machine of the pool. No credential reaches the machine, the machine is destroyed after the job, and its network card
reaches the internet only (see "The job machine's network" below): it sits on the pool's own bridge, and reaches no
service, tenant or other job machine, no private network and none of the host's addresses. It is still anyone's code using the node's internet connection and
its CPU. So, in GitHub's settings:

- leave the runner group's "Allow public repositories" off for a pool that serves private repositories only;
- before a pool serves a public repository, set that repository's (or the organisation's) Actions setting "Approval for
  running fork pull request workflows from contributors" to "Require approval for all external contributors", so a
  maintainer reads every outside pull request before it runs on the pool;
- the proof workflow below runs only by hand (`workflow_dispatch`), so it adds no trigger a fork can use; serving it
  from a public repository still needs the group's public setting on, with the approval setting above.

The calls the listener and the signer make (ported from `actions/scaleset`; Actions service paths take
`api-version=6.0-preview`):

| | Call | Credential |
|---|---|---|
| 1 | `POST /orgs/{org}/actions/runners/registration-token` | installation token (signer) |
| 2 | `POST /actions/runner-registration` `{url, runner_event: "register"}`: the Actions service URL and an admin token of about one hour | `RemoteAuth <registration token>` (signer) |
| 3 | `GET _apis/runtime/runnerscalesets?runnerGroupId=&name=`; `POST`, `PATCH`, `DELETE _apis/runtime/runnerscalesets[/{id}]` | admin token |
| 4 | `POST …/runnerscalesets/{id}/sessions`; `PATCH` (refresh) and `DELETE …/sessions/{sessionId}` | admin token |
| 5 | `GET {messageQueueUrl}?lastMessageId=` with `X-ScaleSetMaxCapacity` (long poll; 202 means nothing new); `DELETE {messageQueueUrl}/{messageId}` (ack) | message queue token |
| 6 | `POST …/runnerscalesets/{id}/acquirejobs` `[runnerRequestId…]` | message queue token |
| 7 | `POST …/runnerscalesets/{id}/generatejitconfig` `{name, workFolder}` | admin token (signer, audited) |
| 8 | `GET` and `DELETE _apis/distributedtask/pools/0/agents[/{id}]`: remove a runner whose machine died before its job | admin token |

**Permission.** A GitHub App installed on the organisation with the organisation permission "Self-hosted runners:
Read and write", and nothing else. No repository permission and no Actions read: the job messages already carry the
repository, the workflow run id, the job id, the workflow reference, the labels and the queue, assignment and finish
times. GitHub cannot narrow this permission to one runner group; the restraint is ours (the signer only acts in the
binding's runner group with the labels the person chose), and the key never leaves the kernel.

**The pool signs in through the signer.** A pool's `binding` is a GitHub App connection the person made on the
approval page (the one-link GitHub connect). A device-flow or push connection cannot serve a pool. A device-flow one
mints nothing. A push one does hand out the configurations its owner pushed (`github_runner_mint` answers them), but it
has no Actions service connection: the signer answers the pool's sign-in with `Empty`, so the pool gets no scale set,
logs the refusal, tries again, and never starts a machine. The pool asks the kernel's signer for the Actions service connection and for every
runner configuration; the signer refuses a scale set outside the connection's runner group and labels outside the
connection's label sets, and writes every mint to its audit log. The pool holds no key and no token of its own, and
there is no token file to place.

## Configuring a pool

The node config's `runners` key (a kernel-mode node only):

```json
{
  "runners": {
    "pools": [
      {
        "name": "acme",
        "binding": "gh-acme",
        "budget": { "cpu": 16, "memory": "64GiB" },
        "project": "arcak-runners",
        "image": "arca-runner-image-ubuntu24-20261111-370/image",
        "storagePool": "default",
        "classes": [
          { "labels": ["acme-4vcpu-ubuntu-2404"], "cpu": 4, "memory": "16GiB", "diskGiB": 80, "warm": 1, "max": 4 }
        ]
      }
    ]
  }
}
```

`binding` is the signer connection's id. The scale sets go into the runner group the connection made (above). A
session's sign-in, the pool's start included, first brings that group up to date (the signer's `sync`, for twenty
seconds at most, not again for ten minutes after one that succeeded); a sync that fails keeps the group as recorded,
logs why, and is retried by the node itself after about a minute, doubling up to ten minutes. Leave
`runnerGroupId` unset: a pool that names it does not run that sync, and a pool that names any other group makes its
scale sets there, and the signer then refuses every runner configuration, since it mints only into the connection's
own group.
Each class's labels must be one of the connection's label sets. A class whose labels are not boots a machine, is
refused at the mint and waits; it tries again every five minutes at most, one machine boot each time, and never runs a
job.
`name` is at most 52 characters: a machine's name is the pool's name, `-<class>-` and 8 hex digits, and Incus allows 63.
`image` is the runner image [`images/github-runner/build.sh`](../images/github-runner/README.md) made for a tag:
`arca-runner-image-<tag>/image` when the build kept the stopped machine `arca-runner-image-<tag>` with its snapshot
`image` (it must be in the pool's project; never start or change it, every job machine is a copy of that snapshot), or
`arca-runner-image-<tag>` when the build published it as an image. Any other local image alias or fingerprint, or
`<instance>/<snapshot>` of a stopped VM in the pool's project, works the same way.
`network` (optional) names an existing bridge for the machines' card; absent, the pool gets its own bridge (see "The
job machine's network"). A named bridge must be visible from the pool's project (a project with `features.networks`
sees its own networks only) and have an IPv4 address, its gateway: the pool's access rules are built from it. A
`network` Incus does not have (a misspelling) stops the pool, and the kernel's log says so. Any `eth0` a profile of
`profiles` gives is replaced by the card, and a profile or an image machine that gives any other device but the root
disk and the agent drive (a second card, a proxy, a passed-through device, a disk from a host directory, a host block
device or a shared volume) makes every create fail. `name` makes the pool's ACL `arca-runner-<name>`, which Incus allows up to 63
characters.
Records and logs go to `<stateDir>/runners/<pool>/`.

## The job machine

1. **Clone.** `POST /1.0/instances` with `type: virtual-machine`, the runner image as source, the class's
   `limits.cpu`, `limits.memory` and root disk size, the card below as `eth0` and the agent drive `agent`
   (`{"type": "disk", "source": "agent:config"}`), in the pool's own Incus project, marked
   `user.arcakernel.runner=<pool>`. The agent drive carries the Incus agent's config into the guest, so a job machine's
   agent starts on a host whose QEMU has no 9p file sharing (the RHEL family's qemu-kvm, for one), where Incus has no
   other way to give it; Incus builds the drive for each machine from the host's agent and that machine's own
   certificates, so it shares nothing between jobs. On a storage pool whose driver clones volumes (btrfs, ZFS, Ceph RBD) the root disk is
   a copy-on-write clone of the image's volume, and it costs only the blocks the job writes; on another driver
   (`dir`, LVM without a thin pool) it is a full copy. Only btrfs is measured (below, "How it is proven"): the copy and
   the start take one to two and a half seconds, the boot to a ready agent about 25 seconds. ZFS and Ceph RBD are
   expected to clone the same way and are not measured: a Ceph pool clones only with `ceph.rbd.clone_copy` left on
   (Incus's default), and only when the image or the kept machine is in the same storage pool as the job machines.
   A copy of a kept machine's snapshot is also sent `volatile.apply_nvram=true`, so it gets fresh UEFI variables from
   the host it runs on at its first start: a kept machine built on one host runs on another whose Incus names its
   firmware files otherwise, and the machine keeps its Secure Boot setting (on by default). A machine made from an
   image builds its variables that way anyway and is sent no such key. A kept machine moved between hosts needs a
   runner project that is not restricted, or one with `restricted.virtual-machines.lowlevel=allow`: a restricted
   project drops the key.
2. **Boot and wait for the Incus agent.** The launcher never uses a network path into the VM. The controller reads
   the machine's readiness 20 ms after its create, then waits twice as long each time, up to half a second.
3. **Hand over.** The controller asks the signer for one JIT configuration (`workFolder` `/home/runner/work`) while
   the machine boots, so neither waits for the other, and the
   launcher writes it into the VM through the agent's file API, on `/run` (memory), mode 0600, owned by root (`arca-job`
   reads it as root). It is never in the instance's config, on a command line or in a log.
4. **Run.** The launcher starts `arca-job` (a short script this repository ships and the launcher writes into the VM)
   through the agent. It stops the image's own `arca-runner.service` (which waits for a configuration handed over
   another way), reads the JIT file, deletes it, starts the runner as `runner` in a login session (so the limits apply)
   with `/etc/environment` loaded (as on GitHub), and writes the runner's output to `/var/log/arca-job/`. The runner
   takes exactly one job and exits. `arca-job` runs the runner program itself (`bin/Runner.Listener run`), not its
   `run.sh`: `run.sh` starts the runner again for ever after a "retryable" exit, and a configuration the runner cannot
   use is one, so a refused configuration would keep the machine forever. `arca-job` starts it again after an update
   exit (3 or 4, as `run.sh` does, at most three times) and once after a retryable exit (2), and then keeps the
   runner's exit code.
5. **Collect.** When the runner exits, `arca-job` packs its output and `_diag` into one archive. The launcher reads it
   through the agent and stores it on the host as `<state>/runners/<pool>/logs/<runner>/logs.tar.gz`, directory 0700
   and file 0600, owned by root. Logs older than seven days are deleted.
6. **Destroy.** Force stop, delete. Nothing is reused. A destroy that fails (Incus refused it or timed out) is tried
   again, waiting longer each time, and the machine keeps its share of the budget until it is gone.

**The job machine's network.** By default each pool has a bridge of its own, `arcarun-` and seven hex digits of the
pool's name hashed. Arca makes it when the pool starts (or finds it and reuses it), marked
`user.arcakernel.runner=<pool>`: a /24 with NAT, DHCP and DNS, no IPv6, and `dns.include_hosts` off, so its DNS does
not hand a job the names in the host's `/etc/hosts` (it still forwards every other name to the host's resolver). Its
subnet is the first /24 of `172.16.0.0/12`, tried from a point the pool's name fixes, that overlaps none of the node's
`kernel.serviceCidr`, its `kernel.reservedCidrs`, a route of the host's main routing table (`/proc/net/route`, read
the way `arca init` reads it), any Incus network's subnet in any project and the subnet of any address on an
interface Incus lists; so a restart, or a rebuilt node with the same networks, gives the pool the same subnet. Routes
the main table does not show (a VPN that keeps its routes in a table of its own, as Tailscale does in table 52) are
not seen: name those ranges in `kernel.reservedCidrs`. At each start an existing bridge is checked again against the
same list: when a route or a network that came since now meets its subnet, the pool does not start and the kernel's
log names the bridge, its subnet and what it meets. Arca never renumbers it; remove what overlaps, or delete the
bridge once no machine uses it and Arca makes a new one clear of it at the next start.

A pool that is gone from the config has its bridge deleted at the next kernel start, after its ACL, and so does a
pool that now names a `network`, or one renamed (the old name's bridge has no pool). Incus refuses either while a
machine still uses it; the kernel says so and tries again at the next start. A network of the bridge's name without
the pool's mark stops the pool and is left alone.

Its own bridge keeps a job off the node's service bridge: there, a job's DHCP requests could take every free address
of the service subnet (Incus accepts the DHCP broadcast before any rule, and checks only the frame's own MAC), so no
new service, tenant or job machine would start until the leases lapse; every job machine would take an address that
may sit inside a tenant's block; and the bridge's DNS would tell a job every instance name on it. A pool whose
`network` names a shared bridge accepts all of that, and Incus also lets its machines reach port 53 of any
`dns.nameservers` that bridge names.

A known limit: on its own bridge a job can still take every address of that bridge's DHCP range (the `0.0.0.0`
broadcast passes before the ACL). Services and tenants are not touched, but the pool's next machines get no address
until those leases lapse (Incus's default lease is an hour), so one hostile pull request can stall that pool's jobs
for about that long.

**The job machine's card.** Arca builds it; no profile gives it, and it is the machine's only card. `eth0` is on the
pool's bridge with `security.mac_filtering`, `security.ipv4_filtering` and `security.ipv6_filtering` on (the address
is the one Incus's DHCP gives it; a bridge without IPv6 drops every IPv6 frame), both default actions `reject`, and
the pool's network ACL `arca-runner-<pool>` in `security.acls`. It is named `enp5s0` in the guest whatever its PCI slot:
the card carries `name: enp5s0` and the machine `agent.nic_config: true`, so the agent renames it at each start to the one
interface the runner image configures (the agent drive takes a slot, and the guest's kernel would otherwise call it
`enp4s0` and never ask for an address). The machine is made stopped and read back: one with
any device but its root disk, that card and the agent drive exactly as Arca sends it (another card or a changed one, a proxy, an
InfiniBand or passed-through device, a disk from a host directory, a host block device or a shared volume, an agent drive
with a path or another source, from a profile or copied from the image machine) is deleted
before it ever starts, and the create fails naming the device. Only then
is it started. The ACL is made when the pool starts and found and reused at the next start; before each machine its rules
are built again from the host's addresses as they are then and replaced when they changed (a new host address is
rejected from the next machine on). It carries `user.arcakernel.runner=<pool>`; an ACL of that name without the mark
stops the pool from starting and is left alone. A pool that is gone from the config has its ACL deleted at the next
kernel start. The rules are a tenant service's, in the same order and shape, with the job's whole bridge subnet (at its
real prefix) and the node's service subnet rejected instead of the subnet outside a block, since a job machine has no
block of its own:

- egress: reject the bridge's whole subnet and the service subnet; allow DHCP (udp 67) and DNS (udp and tcp 53) on the
  gateway; reject the private ranges whole (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), the tailnet range
  (`100.64.0.0/10`), link-local and loopback; reject all IPv6; reject multicast, broadcast, `0.0.0.0/8` and
  `240.0.0.0/4`; reject the host's own addresses, the gateway among them; allow the rest (the internet);
- ingress: none. The default `reject` refuses every connection into the machine, from the host, a neighbour or another
  job machine; answers to what it opened pass.

Incus does not keep the rules' order: it puts every `drop`, then every `reject`, then every `allow`, then the card's
default action (`FirewallACLRules` in `internal/server/network/acl/acl_firewall.go`), so a reject always outweighs an
allow. The gateway's DNS still answers although the gateway is in a rejected range: Incus's filter for a card that has
an ACL accepts DNS (udp and tcp 53) to the bridge's own addresses, and a DHCP request sent from `0.0.0.0` to the
broadcast address, before it reaches the ACL's rules (`nftablesInstanceBridgeFilter` in
`internal/server/firewall/drivers/drivers_nftables_templates.go`). The allows for DHCP and DNS on the gateway state
that intent; they open nothing themselves. Any other DHCP packet a machine sends from its own address to the gateway or
the broadcast address meets a reject; whether a client's renewal needs one depends on the client, and it was not
measured. The card's rules sit in the bridge's own filter, per port (`InstanceSetupBridgeFilter` in
`drivers_nftables.go`, chains `in`, `fwd` and `out`), so they hold between two machines on the same bridge as much as
towards the host; in the forward path Incus turns a reject into a drop, so a refused neighbour times out.

**An existing pool after this change.** It needs nothing in its config: at its next start it gets its own bridge and
its machines leave the bridge their project's profile gave them. The pool's project must be allowed to make a network
(an unrestricted project, as a runner project is; with `features.networks` off the bridge lives in `default`), and
`172.16.0.0/12` must have a free /24. A pool that should stay on a bridge it was on names it in `network`. A profile in
`profiles` that gives a device other than the root disk, `eth0` or `agent` must lose it, or every create fails.

**A runner that refuses its configuration.** A runner that exits with an error before it took a job (its
configuration was refused, or the image cannot run it) is a failure, as a machine that could not boot is: its record
carries the runner's exit code, its logs and the note `the runner exited <code> before it took a job`, its runner is
removed from GitHub, and the class waits before it makes the next machine, longer after each failure in a row (five
minutes at most).

The pool never ends a runner that has a job: the job runs as long as it runs, and a failed read of the runner (Incus
restarting or stalled) is not an exit, so the pool reads again five seconds later. A runner without a job whose reads
fail sixty times in a row (five minutes or more) is ended, its runner removed from GitHub first; if the runner stays
on GitHub (GitHub has just handed it a job, or the removal call failed), it is watched on and its count starts again. A runner GitHub reports finished that has
not exited ten minutes later is stuck, and its machine is ended. An idle runner is replaced by a fresh machine after an
hour without a job, and an idle runner above what the class wants goes after five minutes; either way its runner is
removed from GitHub first (call 8), and the machine stays if the runner stays on GitHub (GitHub has just handed it
a job, or the removal call failed); the pool asks again thirty seconds later. A runner that exited without a job is removed from GitHub after its machine is destroyed.

The controller deletes every machine of its pool that it does not know: at start, every one it has no record of
([Taking up running jobs](#taking-up-running-jobs); the Incus launcher keeps no record, so for it that is every instance
in its project that carries its mark), and any it finds every five minutes after (a machine an earlier destroy or
listing could not reach).

**A stop closes the GitHub sessions.** A scale set has one message session at a time, and GitHub answers 409 to a new one
while an old one is open, for some minutes if nobody closes it. When the kernel stops, it stops its pools together with
its apps and waits up to 12 seconds for them. Each class's listener gives a call under way up to four seconds, then
closes its session, for which GitHub has five seconds; after that the pool ends its machines without a job. A session
that opens only during the stop is closed at once: it is asked for no messages and makes no machines. Every failure that
ends a listener's session closes it too, a failed refresh of its token included.

While a session is open its ids are in `runners/<pool>/sessions/<scaleSetId>/session.json` in the state directory:
`scaleSetId` and `sessionId`, never a token. The file goes when GitHub says the session is closed. A file still there
at the next try, after a crash or a close that failed, names a session to close before a new one is opened; a session
that GitHub has already ended is no error. If GitHub still answers 409 (another node has the session, or the crash came
before the file was written), the class tries again after 2, 5, 10 and 20 seconds, and then every 30 seconds.

**A kernel restart leaves a Firecracker pool's jobs running**, and the kernel that starts again takes them up
([Taking up running jobs](#taking-up-running-jobs), which also lists when it cannot). **It ends an Incus pool's running
jobs**: the kernel that starts again destroys every machine of the pool, busy or not, and the jobs on them fail on
GitHub and write no record here. Deploy a node with an Incus pool when its queue is quiet.

**Why a VM and not a container.** Docker inside an LXC container depends on the host's LXC and runc settings, and a
runc security fix in November 2025 broke it on Incus and other LXC hosts until their configuration changed. A CI
service cannot have that class of outage. A VM also runs systemd services, sets its own sysctls, can offer `/dev/kvm`
(nested virtualisation, a separate size class), and is a hardware boundary between jobs.

**What the guest image must provide** (the contract with the image build):

- user `runner` with passwordless sudo and membership of `docker`; Docker enabled as a systemd service;
- the runner program in `/home/runner/actions-runner` (the pool setting `runnerDir` changes it; Arca's build makes it a
  link to `/home/runner/runners/<version>`), started as `bin/Runner.Listener run`;
- the Incus agent (Incus VM images from the image server carry it; a built image adds the `incus-agent` setup);
- `systemctl`, when the image has its own `arca-runner.service` (Arca's build has; `arca-job` stops it);
- `bash`, `tar`, `gzip`, `runuser` (util-linux).

## Taking up running jobs

A job goes on in its microVM while the daemon is away, and the daemon that starts again watches it to its end.

**What identifies a machine** is its name (the pool, the class's index and eight random hex digits, which is also its
runner's name on GitHub), with a record on disk **and** a jail the root helper lists. No process id and no start time:
nothing here signals a process by number, and a jail is ended by its name, through its own cgroup.

**The record** is `runners/<pool>/machines/<name>.json` in the state directory, root's alone. It holds `v` (1), `name`,
`scaleSet` (the class's first label), `cpu`, `memoryMib`, the jail's `slot` and `root`, `createdMs`, `runnerStartMs`,
`runnerId`, `mintId` and, once GitHub said the job started, `job` (without its `acquire_job_url`). It never holds the
runner's configuration or another credential. It is written after the machine booted and its configuration was minted,
and **before** the runner starts, so no running job is without one. The job is added before the message that told of it
is acknowledged: GitHub does not send it again. It is removed right after the job's line is written. A record that
cannot be written is logged and the runner starts anyway: the job runs, it only cannot be taken up.

**At a start**, before the pool asks GitHub for any job and before it ends any machine it does not know:

| Record | Jail | What happens |
|---|---|---|
| yes | yes | **Taken up**, always. The usual watch finds out the rest: still running, finished while the daemon was away, or a microVM that ended (exit `-1`) |
| no | yes | Ended: a class boot's jail, or a machine whose runner was never started |
| yes | no | Logged; its runner is removed from GitHub by id, a job line is written with the job if it is known and the note `the machine was gone when Arca started`, and the record is removed |

A machine taken up with no job on record may still hold one (GitHub's message had not arrived). The pool asks GitHub to
remove its runner: an idle one is removed and its machine ends; one that holds a job is refused, and is watched on.
GitHub is the one that knows.

A machine taken up counts against the budget in full, even when the budget was lowered below it, and the first capacity
GitHub is told counts it. One whose class the configuration no longer has runs to its end and writes its job line; it
is in no class's numbers.

A record that cannot be read costs one machine: its jail is ended, with a log line that names the file, and the file is
removed. When the folder of records cannot be read at all, **the pool does not start and no jail is touched**.

**The limits:**

- the first update **to** a release with records still ends the running jobs, because the daemon before it wrote none;
- so does going back to a release without them;
- while jobs run, do not change the pool's `subnet`, its `uidRange` or the Firecracker program's file name: the jails
  are found by them;
- a reboot of the host ends every job;
- the Incus launcher does not take machines up.

## The Firecracker launcher: a job machine restored, not booted

The Incus launcher boots a whole virtual machine for every job (firmware, kernel, systemd, the agent), so a job with
`warm: 0` waits about a minute before it starts. The Firecracker launcher boots each size class **once**, keeps a full
snapshot of that machine (its memory and its devices' state), and gives every job a **restore** of it: the job machine
resumes with systemd, Docker and the agent already up. A pool picks it with `"launcher": "firecracker"`; `incus` stays
the default, and nothing of an Incus pool changes.

```json
{
  "name": "acme",
  "binding": "gh-acme",
  "launcher": "firecracker",
  "budget": { "cpu": 16, "memory": "64GiB" },
  "firecracker": {
    "uidRange": 0,
    "kernel": "vmlinux-6.18.65",
    "rootfs": "rootfs-ubuntu24-20261111-370.ext4",
    "subnet": "10.217.0.0/20",
    "dns": ["1.1.1.1", "9.9.9.9"]
  },
  "classes": [
    { "labels": ["acme-4vcpu-ubuntu-2404"], "cpu": 4, "memory": "16GiB", "warm": 0, "max": 4 }
  ]
}
```

`kernel` and `rootfs` are file names in the helper's image folder (below), never paths. `subnet` holds one `/30` per job
machine (a `/20` holds 1024); it must overlap no network of the host. `dns` are the servers a job asks: public ones,
since a job reaches no private address (the Incus launcher's jobs ask the bridge's gateway instead). `project` and
`image` are Incus's and are not used.

Give each Firecracker pool on a node a different `uidRange` from 0 to 255. The existing first pool uses range 0, which
is also the default when the field is omitted. Keep each pool's number when adding or reordering pools. Arca refuses
a configuration that gives two pools the same number.

**The parts.** Firecracker, pinned to v1.18.0, runs every microVM under its own jailer: a chroot of its own, its own
user, a cgroup, a new PID namespace. [`images/firecracker/fetch.sh`](../images/firecracker/fetch.sh) downloads that
release and installs `firecracker` and `jailer` only when the archive matches the SHA-256 pinned in the script; the
helper runs whatever binaries its settings name, so a host is set up with this script. The guest kernel and root disk are
made by scripts in [`images/firecracker/`](../images/firecracker/): `kernel.sh` builds kernel.org's longterm 6.18
(Firecracker supports 6.18 guests to 2028) from Firecracker's own guest config with Docker's needs merged on top
(overlayfs, cgroup v2, netfilter and NAT, bridge, veth, vsock, VMGenID), and the keyboard drivers without which a guest does
not see the Ctrl+Alt+Del that asks it to shut down. It checks each one held, the same bytes from the same inputs; `rootfs.sh` turns the runner image's root partition into one ext4 file, starting from the
`ubuntu-latest` toolset with the pre-baked CI packages, Chromium runtime libraries, and pinned `cargo-nextest` added,
no partition table, firmware, boot loader or kernel, and cloud-init, netplan's DHCP and apt's timers off. A small
static agent, `arca-fc-agent` (crates/arca-fc-agent), runs inside the guest alongside those pre-baked tools.

**Per class: the snapshot.** At the pool's start, for each class, the launcher asks the helper for the class's snapshot
key: a hash of the Firecracker binary, the kernel file and the root file (each by the SHA-256 of its whole content, so
a file only touched or copied again changes nothing; the agent is inside the root file), the class's vCPUs and memory,
the host kernel's release, the host CPU as a snapshot depends on it (vendor, family, model, stepping, microcode, flags,
from `/proc/cpuinfo`), and the launcher's own boot settings (the kernel's command line, the guest's MAC, the vsock id,
the machine settings, and `RUNNER_PROTOCOL`). A snapshot may only be restored on the software and hardware it was made
on, so a host update, a new CPU or other files make a new key and a new snapshot by themselves; the old one is deleted.

Arca's release is not in the key: an update of Arca alone keeps every snapshot. `RUNNER_PROTOCOL`
(`crates/arca-fc-agent/src/lib.rs`) is a number changed by hand. Add one to it when a change to what the host and a
runner machine's agent say to each other means that a machine restored from an older snapshot and the new host would not
understand each other.

**A snapshot is whole or absent.** `keep` syncs the root file, the state file and the memory file to disk, writes
`snapshot.json` beside them (the key and the size of each file in bytes), syncs that and the folder, and only then gives
the folder the key's name. The store has a class's snapshot only when `snapshot.json` names its key, each file has
exactly the size recorded, and the memory file is as large as the class's memory. Anything else, such as a file cut short
by a power loss, counts as missing and is made again. A snapshot that an older helper kept has no `snapshot.json`, so
each class makes its snapshot once more after the helper is updated. The contents are not read again at a start: that
would take a read of the class's whole memory.

The pool starts at once. A class whose snapshot the store lacks has it made in the background: a microVM of the
class's size boots from a copy of the root file, the launcher waits until the agent says Docker is active, pauses it,
takes a full snapshot (the memory file and the state file), and ends it without ever resuming it. The snapshot keeps
that copy of the root file beside it, frozen: it is the disk the snapshot's memory remembers. Until its snapshot is
made a class takes no job: it has no room (`capacity` 0, so GitHub hands it nothing) and the pool makes none of its
machines; the pool's other classes and the other pools run meanwhile. A snapshot that fails is logged with its reason
and tried again after a minute, then after twice as long each time, up to 15 minutes. A kernel stop does not wait for a
class's boot: the launcher's drop ends it. The snapshot is a full copy of the class's memory on the host's disk
(16 GiB for a 16 GiB class) and is never sent anywhere.

**Per job.** Each step is one call of the `Launcher` trait:

1. `create`: the helper makes the job's jail with a copy-on-write copy of the class's frozen root file (a reflink on
   XFS or btrfs: no block is copied, the job pays only for what it writes), hard links to the snapshot's two files (read
   only, shared by every job of the class) and the job's tap device, and starts Firecracker under the jailer. **For a
   runner pool the jails (`jails`) and the snapshot store (`store`) must be on one file system with reflinks.** Where a
   reflink cannot be made the restore fails and says why; it never copies the root file in full, which can be 100 GiB
   for every job. Before a class's first boot makes a jail, the helper checks that the two folders are on one file system
   and tries a reflink on a small file in `jails`, so on a host that fails either check the class makes no snapshot and
   takes no job. No setting allows full copies in a runner pool. That first boot does copy the root file in full, once
   for each snapshot, when the image folder is on another file system than the jails. App, function and CX pools use the
   same helper without this rule: their machines only read a small root file, so on a file system without reflinks, such
   as ext4, the helper copies it. The launcher then loads the
   snapshot with the job's tap in place of the class's (`network_overrides`) and the guest's clock advanced to now
   (`clock_realtime`), and resumes it.
2. `ready`: the launcher reaches the agent over vsock and makes the machine unique before anything else runs in it:
   it hands the guest 64 bytes from the host's random source. The agent credits those bytes to the kernel's entropy
   pool with `RNDADDENTROPY` on `/dev/urandom`, then forces a CRNG reseed with `RNDRESEEDCRNG`. This makes the reseed
   independent of when the guest handles Firecracker's VMGenID notification. If either ioctl fails, identity fails.
   The agent then sets the clock, hostname, a fresh machine-id, and the job's address, gateway and DNS servers.
   Only then is the machine ready.
3. `start_runner`: the launcher sends the agent the runner configuration and the same `arca-job` script the Incus
   launcher uses; the agent writes them on `/run` (memory, 0600, root) and starts the script, which runs the runner
   once, as above.
4. `runner_exited`, `collect_logs`: the agent answers the runner's exit code and the packed `runner.log` and `_diag`,
   which the host keeps exactly as for an Incus machine. A microVM whose Firecracker process has ended (it crashed, or
   the guest powered off) counts as a runner that exited `-1`: the job record says so, and no read is waited on.
5. `destroy`: the helper kills the jail's cgroup, deletes the tap and the jail with the job's disk. Nothing is reused.
   It answers success only once no process of the jail is left and its tap is gone (below); until then the jail stays.
6. `existing`: the helper lists the jails marked with the pool's name, less the class boot the snapshot maker has
   under way, so the pool's sweep ends the ones it does not know, as it does Incus machines. At the launcher's start
   every jail of the pool is ended, a class boot of an earlier run too, but for the jails of the machines on record
   ([Taking up running jobs](#taking-up-running-jobs)).

A snapshot is restored once per job and never resumed twice into the same state without step 2. What step 2 does not
change is the same in every restore of a class, as it would be in clones of one machine:
`/proc/sys/kernel/random/boot_id`; the kernel's secrets drawn at its boot (the TCP sequence and port offset keys, the
hash keys); Docker's engine id (`/var/lib/docker/engine-id`, read when the daemon starts, which a restore does not
redo) and the rest of the daemon's state; the root file system's ext4 UUID; the machine-id that already-running
services such as `dbus` read at the class's boot (`arca-job` restarts `systemd-journald` before starting the runner so
`journalctl` reads the job machine's fresh id); the guest's MAC. None of them is a secret a job is given: the runner
configuration reaches a machine only after its restore, on `/run`, and is deleted by `arca-job`.

**The network.** Each job machine has one tap device on the host, `fc` + seven hex digits of the pool's name hashed +
four of its slot, routed, with a `/30` of the pool's `subnet` of its own: the host side is the gateway, the guest the
other address. No bridge: two job machines share no link, so a neighbour cannot be reached, spoofed or listened to at
layer 2. The helper's `net-up` puts the pool's rules in an nftables table of their own, the same egress-only rules as
an Incus job machine's, its MAC and address filtering included:

- first, from the pool's taps (`prerouting`, before conntrack and routing): drop any IPv6, any frame whose source MAC
  is not the guest's, and any packet whose source address is not the one its tap's slot was given (a set of every
  slot's tap and address), so a job can neither forge another address nor take another job's;

- forward, from the pool's taps: drop the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), the
  tailnet range (`100.64.0.0/10`), link-local, loopback, multicast, `0.0.0.0/8`, `240.0.0.0/4` and all IPv6; allow
  the rest (the internet), masqueraded behind the host's own address;
- forward, to the pool's taps: only the answers to what the job opened;
- input, from the pool's taps: drop everything, so no host address (the gateway among them) answers a job.

**Hosts with firewalld or Docker.** The pool's table accepts what a job sends, but an accept in one nftables table does
not override a drop in another table on the same hook, so a host whose own firewall drops forwarded packets drops the
jobs' too: they fail closed, with no checkout, no pull and no DNS. `net-up` reads the host's forward chains and the
launcher logs one line naming the ones that would drop them. Docker sets the `FORWARD` policy to drop: add
`iptables -I DOCKER-USER -i fc<tag>+ -j ACCEPT` and `iptables -I DOCKER-USER -o fc<tag>+ -m conntrack --ctstate
RELATED,ESTABLISHED -j ACCEPT` (the pool's table has already dropped what a job may not reach). firewalld rejects
forwarding between zones it was not told about: put the pool's taps in the trusted zone (on a firewalld that takes
interface names with a trailing `+`, `firewall-cmd --permanent --zone=trusted --add-interface=fc<tag>+`), or add a
policy that lets their zone forward to the uplink's. `<tag>` is in the log line and in the taps' names. A host with
legacy iptables (not the nftables back end) is not read.

**The guest agent** (`arca-fc-agent`, Rust, static, no network listener) listens on vsock port 52. The host connects
to the jail's vsock socket, writes `CONNECT 52`, and sends one JSON request per connection, one line, answered by one
line (`{"ok": true, ...}` or `{"ok": false, "error": ...}`):

| Request | Answer |
|---|---|
| `{"op":"hello"}` | `ready` (Docker is active and the agent can start a runner), the agent's version |
| `{"op":"identity","hostname","machineId","seed","unixMs","address","gateway","dns"}` | done; applied in that order |
| `{"op":"start","script","jit","runnerDir","workFolder"}` | the runner's script is started |
| `{"op":"wait","ms"}` | `exit`: the script's exit code, or `null` while it runs (waits up to `ms`) |
| `{"op":"logs"}` | `size`, then that many raw bytes: `logs.tar.gz`, or `size: null` when there is none |
| `{"op":"status"}` | `logBytes`: how much the runner has written to `runner.log` so far |

The agent holds no credential: the runner configuration passes through it to `/run` once. The vsock socket lives in
the jail: the helper makes each jail folder mode 0750, root's with the jails' group, and starts the jailer under umask
007, so the sockets are the jail user's and the group's only. The jailer leaves the jail's root (its chroot) 0700 to
the jail's user; once the jail is placed the helper sets it 0750 again, its owner unchanged, so the group passes
through it to the sockets and the log. The kernel reaches them as root, or as a member of that
group. Every other mode is the helper's own, never its caller's: it sets umask 022 before anything else (a service
manager's `UMask=0077`, which sudo keeps, once made the jailer's folder 0700 and closed every jail to the kernel), and
gives each folder it makes its mode explicitly: the jailer's folder `<jails>/firecracker` 0755 (set again at every
jail, so one left closed is opened), a jail and its `root` 0750, the store's class folders 0755, and the store's pool
folder 0755 when the helper makes it, while an existing pool folder keeps the mode it has.

**The root helper** (`arca-fc-helper`) is the one program that needs root, and it does only this.
[Install or update the root helper](#install-or-update-the-root-helper) has the command that puts it on a host. Its settings are in
a root-owned file (`/etc/arca/firecracker.json`: the Firecracker and jailer binaries, the jail folder, the snapshot
store on the same file system, the image folder, the first jail user `uidBase` and the jails' group `gid`), never on
its command line; a settings file another user may write is refused, and so is a jail, store or image folder (or the
jailer's own folder in the jail folder, `<jails>/firecracker`) that anyone but root, or the helper's own user, may
write, or any folder above them that others may write. A root-owned sticky folder such as `/tmp` may be above them,
never one of them.

The image folder holds two kinds of files. The kernels, root files and scratch disk templates are the ones you put there. The
helper gives a guest only those that are root's and that nobody else may write, for example mode 0444. A link counts as the
file it leads to, and every folder on the way must be root's as well. To put a file or folder right, run
`sudo chown root:root <path>` and `sudo chmod go-w <path>`. The app images, `<digest>.v<number>.erofs` or `.squashfs`, are
stored there by Arca through `publish-workload-image`, and the helper refuses them as a kernel or a root file. An imported
VM's root file is its own disk in the store, so only its kernel comes from this folder. These checks do not yet guarantee which
kernel runs.

`workspaceStorage` in `/etc/arca/firecracker.json` selects the workspace disk backend.
It defaults to `"rbd"` when omitted. Set it to `"local"` on a standalone host to keep
sparse 20 GiB workspace disks in the private `<store>/.workspace-data` directory.
The store and the jails must share the same XFS filesystem so the helper can hard-link
each workspace disk into its jail. Local workspaces need no RBD tooling on a
standalone host without Ceph. Where RBD tooling is installed, the helper checks
for older RBD disks that predate the ownership markers. Each new
workspace records its selected backend and continues to use it for boot and removal
after the setting changes. Older workspace records default to RBD.

For the external source plugin protocol, offline guest normalization and import rehearsal, see [Import a Linux VM](IMPORT-PLUGINS.md).

A standalone node with `kernel.workspaceMicrovm` can also run an imported Linux
root filesystem. Push a raw unpartitioned ext4 image from a paired node with
`arca vm-import push <peer> <local-path> --name linux.ext4 --resume`. Repeating
the command after an interruption sends the remaining bytes. The receiving helper
checks the full SHA-256 and publishes the image in `<store>/.vm-imports`.
Set `vmImportMaxBytes` in the helper settings to lower the default 512 GiB limit.
`gpuServices` in the same file is for something else: see "GPU services" in [OPERATING.md](OPERATING.md).
On the receiver, `arca vm-import list` lists published images and
`arca vm-import remove linux.ext4` removes the import.

Use `service_create` with a tenant, service name, template `cloud-imported-vm`
and `settings.diskImage` set to the published name. Optional integer settings
`vcpu` and `memMib` default to 2 and 4096. Each VM receives its own persistent
writable copy. Inside a guest using systemd-networkd, configure eth0 with
`KeepConfiguration=static` and a default route with `Gateway=169.254.1.1` and
`GatewayOnLink=yes` to retain the kernel-assigned /32 address and reach the host
gateway. `service_logs` reads the latest 256 KiB of serial output for the current
boot. Stopping a VM asks its guest to shut down first and preserves its root disk and console: see
"Stopping a Firecracker workspace" in [OPERATING.md](OPERATING.md). Removing the service deletes both.

On nodes without Incus, `node_metrics` asks each distinct configured Firecracker helper for its store. Root helpers,
including those launched through `sudo -n`, always use `/etc/arca/firecracker.json`. Unprivileged helpers honor
`ARCA_FC_HELPER_SETTINGS` when set. If a helper fails to run or reply, the sampler reads only the system settings.
An absent system settings file selects the node's state filesystem. Unavailable settings or conflicting helper
results leave capacity unknown, as does a configured store directory that has vanished. Without configured Firecracker
pools, the sampler resolves the settings directly using its own effective user.

When a jail's files or its tap cannot be made, `jail-boot` and `jail-restore` remove the jail again.

A helper from before 0.153.0 refuses `--require-reflinks`, so the runner pools of a newer Arca take no job with it. Install
the helper of a release before that release of Arca:
[Install or update the root helper](#install-or-update-the-root-helper) has the steps, and what to expect in between.

`keep` takes
only plain files with no other name: a link the jail's user planted in its folder is refused, never followed. Every argument is checked against its
shape (a machine name that starts with the pool's name, a tap name of the pool, a `/30` inside the pool's subnet, a
key of 16 hex digits, a file name with no `/`, a subnet inside the private ranges, a slot the subnet holds) and
anything else is refused before any action:

| Command | What it does |
|---|---|
| `--version` | prints `arca-fc-helper <version>`, the release it is from. It reads no settings. A helper from before this command refuses it |
| `store` | reports the effective settings' store path as JSON, including when the store directory is absent. If the settings cannot be read or used, reports `missing_system_settings` or `unavailable` |
| `net-up <pool> <subnet> <range>` | reserves the pool's UID range, sets up its nftables table and IPv4 forwarding, and reports what on the host would drop forwarded packets |
| `net-down <pool>` | deletes the pool's table |
| `reconcile [<pool> ...]` | keeps the listed pools and retires the others |
| `key <pool> <kernel> <rootfs> <cpus> <mib> <boot>` | the class's snapshot key (`<boot>`: 16 hex digits of the launcher's boot settings), and whether the store has it |
| `jail-boot <pool> <name> <key> <kernel> <rootfs> <subnet> <slot> <range> [--require-reflinks]` | a jail with the kernel, a copy of the root file and the slot's tap, Firecracker started in it; for a class's snapshot. With `--require-reflinks`, which runner pools give, it first checks that `store` and `jails` are on one file system with reflinks, and makes nothing if they are not |
| `jail-restore <pool> <name> <key> <subnet> <slot> <range> [--require-reflinks]` | a jail with a copy of the class's frozen root (a reflink where the file system makes one), the snapshot's files linked and the slot's tap, Firecracker started in it. With `--require-reflinks` it fails where the root cannot be a reflink, and copies nothing in full |
| `keep <pool> <name> <key>` | moves a snapshot jail's root file and snapshot files into the store as the class's snapshot, synced to disk and with their sizes in `snapshot.json` |
| `prune <pool> <key>...` | deletes the pool's snapshots whose key is not listed |
| `end <pool> <name>` | kills the jail's cgroup, then deletes its tap, its jail and the job's disk; fails naming what is left |
| `list <pool>` | the pool's jails |
| `workspace wait <id>` | waits up to 30 seconds for the workspace's cgroup to empty. Exit 0 with empty output means it emptied. On timeout, exits 1 and reports `workspace <id> did not shut down in 30 seconds; its disk is still mapped` on stderr |
| `workspace kill <id>` | sends SIGKILL through a pidfd to the workspace's Firecracker process after checking its cgroup, chroot, executable and PID namespace |
| `workspace clean <id>` | waits for the workspace's cgroup to empty, removes the jail and tap, and verifies its data disk is unmapped |

Each jail runs in a cgroup of its own, `/sys/fs/cgroup/arca-fc/<name>`, which the helper makes before it starts the
jailer with `--parent-cgroup arca-fc/<name>`: jailer v1.18, with cgroup v2 and no `--cgroup` property, writes its own
pid into that folder's `cgroup.procs` when it exists (`Env::new` in its `env.rs`) and Firecracker inherits it. The
helper supports a host with one cgroup v2 tree, mounted at `/sys/fs/cgroup` and first among the `cgroup2` entries of
the mount table. On another layout the pinned jailer can skip the move into the jail's cgroup, so that layout is not
supported. Named
`arca-fc` alone, every jail's Firecracker sat in `arca-fc` itself, where ending one jail's cgroup reached none of them.
`end` writes `1` to that cgroup's `cgroup.kill`, waits up to 5 s for its `cgroup.events` to read `populated 0`, removes
it, then deletes the tap, and only then the jail; any error on the way (a missing `cgroup.kill`, the 5 s passing, a
slot mark it cannot read, a tap the host still lists in `/sys/class/net` after its delete) fails naming the file or the
tap, and the jail and its slot mark stay for the next `end`. A tap the host does not list is already gone, once
`/sys/class/net` itself is there and a folder (otherwise the end fails naming it), and a jail
with no slot mark never had one: a start writes the mark before it makes the tap. A start and an end of the same jail take an exclusive `flock`
on its folder: the start from making the folder until the jailer has exited and the jail's cgroup holds a process, the
end throughout. A start that fails once its jailer was spawned (the jailer's own failure, a cgroup left empty or that
cannot be read, a root it cannot give its mode) ends the jail under that lock and fails, naming the failure, that end's
failure too when there is one, and for an empty cgroup the pid the jailer wrote in the jail's root. A start makes the folder and takes its lock
while it holds a short lock on `<jails>/arca-fc-start.lock`, one file only root can open (0600, made when missing,
never removed), so no other start of the name can make it again meanwhile, and writes the jail's mark only once it
holds the lock, so an end in between ends nothing. That wait has no deadline: only root's helpers take this lock, and
each holds it until the new jail folder is locked. A host that ran a helper from before each jail had
a cgroup of its own may still hold a Firecracker directly in `arca-fc`, and the helper does not end it.

A slot is the job machine's `/30` in the pool's subnet: its tap's name and both addresses follow from it. Its jail's
user is `uidBase + uidRange × 16384 + slot`. The helper checks the pool's reservation before it creates a jail.
Runner UIDs occupy `uidBase` through `uidBase + 4194303`. Workspace microVMs use separate UIDs above those ranges.

Workspace Stop tries the guest first, then requests a graceful shutdown over the Firecracker API. If the VM
stays up, the helper verifies the process against the workspace's own jail before signaling it. Cleanup
removes an empty cgroup and verifies that the data disk is unmapped before Stop succeeds.
See [Stopping a Firecracker workspace](OPERATING.md#stopping-a-firecracker-workspace).

To retire a pool, let its jobs finish, remove it from the node configuration, and restart Arca. The helper ends any
remaining jails and removes their taps, then removes the pool's network rules and releases its UID range. If cleanup
fails, Arca logs the error and retries at the next restart. The pool keeps its reservation until cleanup succeeds.
To move a pool to a different range, retire it before adding it back with its new number.

The helper is a crate of its own
([`crates/arca-fc-helper`](../crates/arca-fc-helper)), four dependencies, built static. Keep the jail folder's path
short: a jail's sockets live in it and a Unix socket's path is at most 107 bytes.

The launcher itself reads only the jail's two sockets (Firecracker's API and the vsock) and, when a boot or a restore
fails, Firecracker's log. Nothing a microVM does can grow a file on the host:

- The jailer runs with `--daemonize`: Firecracker's standard input, output and error are `/dev/null`, and the guest
  boots with no serial console and no serial port (`8250.nr_uarts=0`).
- Firecracker's log (`--log-path /fc.log`, level Warning) is a FIFO the helper makes in the jail. Firecracker writes it
  without blocking, so it holds at most a pipe's 64 KiB and drops what does not fit. A failed class boot or restore
  quotes what it holds, read without waiting and without following a link.
- The jailer's own errors (before it hands the jail to its daemon) go to the helper through a pipe; a failed
  `jail-boot` or `jail-restore` quotes their first 64 KiB, and the rest is read and dropped.

A pool taken out of the configuration leaves its things on the host: its nftables table
(`nft delete table inet arca_fc_<tag>`), its snapshots (`<store>/<pool>/`, a root file and a memory file per class) and
IPv4 forwarding, which `net-up` turned on for the whole host. Delete them by hand while the launcher does not.

**Measured** (`crates/arca-runners/tests/suite/real_firecracker.rs`, ignored, run by hand as root with
`ARCA_REAL_FC_PROOF=1`): in a lab virtual machine of its own (nested KVM, 6 vCPUs, 16 GiB, its disks capped at 150 MB/s
read and 80 MB/s write, XFS with reflinks), Firecracker v1.18.0, kernel 6.18.65, the runner image's toolset as a 72 GiB
root file (55 GiB used), a class of 2 vCPUs and 4 GiB, on 2026-11-29, at the review's second round of fixes. The class's snapshot took 68 s once (boot to
Docker active, pause, a 4 GiB memory file). Ten restores, one at a time, each with a made-up runner configuration of
GitHub's shape, which the real `Runner.Listener` refuses at its key check:

| Step | Median | Range |
| --- | --- | --- |
| Restore call (the helper's jail with a reflinked root and the tap, the jailer, the snapshot load and resume) | 0.55 s | 0.45 to 0.72 s |
| Restore to a ready agent (the uniqueness steps included) | 0.34 s | 0.27 to 0.42 s |
| Ready to the runner's script started | 0.02 s | 0.01 to 0.03 s |
| Runner started to its first line of output (.NET's start) | 1.72 s | 1.48 to 2.49 s |
| Destroy | 0.01 s | 0.01 to 0.02 s |
| **Restore call to the runner's first log line** | **2.63 s** | 2.37 to 3.48 s |

That last line is the restore to the runner's first line of output, not to a runner connected to GitHub: the made-up
configuration is refused before any connection. One run of the ten went over 3 s (3.48 s, its .NET start 2.49 s). The
step comparable to the Incus launcher's `bootSeconds` (create to the runner started, 47.8 to 51.3 s) is the restore
call, the ready agent and the start together: 0.89 s median, 0.76 to 1.05 s. The ten ran one at a time, with the
host's page cache warm, the serial console off, the source filter on and Firecracker's log in its FIFO.

Then one restored machine pulled `alpine`, built an image and ran it (the build in 5.7 s), reached the internet, and
reached neither its gateway (the host) nor a private address the host reaches. It then sent from another slot's
address and from another MAC: a watch table of the test's own counted 5 packets of each coming in on its tap and none
leaving the host. The next restore found none of the
marker files (`$HOME`, `/tmp`) nor the image the first made, and had its own hostname and machine-id. Real GitHub jobs
on this launcher are measured after the merge, on a node with the GitHub connection.

### Install or update the root helper

A release has the helper as `arca-fc-helper-<version>-linux-x86_64`, one static program, with its checksum in
`SHA256SUMS`. There is none for aarch64, where Arca runs no Firecracker. Only root installs it, and only when asked:
Arca's updater and a normal run of `install.sh` leave it alone.

**The helper goes first, then Arca, right after it.** Choose a moment when no runner job is running, and no app, workspace or
GPU service is being started. On each host that has the helper, with the release you are going to:

```sh
v=0.0.0   # the release you are going to
curl -fsSL -O "https://github.com/automagik-si/arca/releases/download/v$v/install.sh"
less install.sh
sudo sh install.sh --fc-helper
```

Then upgrade Arca to the same release the way you always do. If Arca is that release already, because it was upgraded first,
the same commands put it right; `arca --version` says which release it is.

What to expect in between:

| | A newer helper, Arca still the older one | A newer Arca, the helper still the older one |
|---|---|---|
| What runs | goes on | goes on, but for what a restart of Arca always ends |
| Runner pools | Coming from a helper before 0.153.0, no new job starts until Arca restarts; jobs wait at GitHub. After the restart each class makes its snapshot once more and then takes jobs. From 0.153.0 on, nothing changes. | From Arca 0.153.0 on, with a helper before 0.153.0, no class takes a job. Once the helper is replaced, a class tries again by itself, after 15 minutes at most; a restart of Arca does it at once. |
| Apps and functions | start as before; the first start of each may take longer once, while its snapshot is made again | start as before |
| GPU services | none yet, if Arca is from before them | do not start with a helper from before them (0.151.0) |
| `gpuServices` in `/etc/arca/firecracker.json` | may be added now | with a helper from before 0.151.0, Arca does not start if its config has `workloads` or `gpuServices` |

A newer helper takes every command of an older Arca. It can be stricter about files: since 0.149.0 the kernels and root files
in the image folder must be root's, and nobody else may write them. The [changelog](../CHANGELOG.md) names such a change in
the release that has it, so read the sections between your release and the new one first.

The installer is the release's own, so it installs that release's helper. It refuses to put it over a newer one, unless you
name the version (`--fc-helper --version <version>`): an older helper can keep Arca from starting. It:

1. downloads the helper and `SHA256SUMS` beside the installed helper, and stops when the checksum is wrong or missing. That shows the
   file is the release's own, as for `arca` itself; it does not show who made the release;
2. makes the file `root:root`, mode 0755, and runs its `--version` once;
3. copies the helper before to `/usr/local/sbin/arca-fc-helper.previous`, in place of an older copy with that name;
4. renames the new one to `/usr/local/sbin/arca-fc-helper`, in one step, and prints the command that goes back.

The helper itself needs no restart, and no microVM stops: Arca starts the helper anew for each command. When the helper is already that
release's, nothing is replaced, and `.previous` stays what it was. To go back:

```sh
sudo mv -f /usr/local/sbin/arca-fc-helper.previous /usr/local/sbin/arca-fc-helper
```

Going back is the other way round: first Arca, then the helper. If the host uses GPU services, read
[Root's setting](OPERATING.md#roots-setting) before you go back: its key must leave the settings file first.

A helper in another folder is named with `sudo ARCA_INSTALL_FC_HELPER=/path/to/arca-fc-helper sh install.sh --fc-helper`.
The installer refuses a link, a second helper beside one it finds on root's `PATH`, a second run at the same time, and a folder
that others than root may write, or one inside such a folder. An older Debian can have `/usr/local/sbin` writable for the group
`staff`: the installer says so and names the command that closes it. On a new host this installs the program
alone: `/etc/arca/firecracker.json` and the sudo rule for Arca's user are yours to write.

At its start, Arca writes a line in its log for each helper of its config that is of an older release, with this command. An
upgrade with `install.sh` says so too. A helper that is older may still do all that is asked of it; the line says only that it
is not this release's. Arca waits five seconds for a helper's answer, then starts without the line.

A release whose `SHA256SUMS` does not list the helper is from before this, and has none to download: build it
at that release's tag with `cargo build --release --locked --target x86_64-unknown-linux-musl -p arca-fc-helper`.

## Size, budget and warm runners

- A pool reserves a **budget**: total CPUs and memory it may hold at once on this host. A runner of a class counts its
  full size from the moment its machine is created until it is deleted.
- **Demand.** Per class, `wanted = min(max, warm + TotalAssignedJobs)`. GitHub counts a job as assigned from the moment
  the scale set acquires it until it completes, so running jobs are in it. Each finished job's machine is deleted, so
  the count falls by itself.
- **Capacity.** The controller tells GitHub how many runners each class can still have (`X-ScaleSetMaxCapacity`), from
  the budget that is free, so GitHub does not hand a scale set more jobs than the pool can start.
- **Warm runners.** `warm` (default 0) keeps that many booted machines with a
  registered, idle runner. A job then starts in the time GitHub takes to hand it over, instead of a clone and a boot.
  Targets: queued to started, median 10 s or less, 95th percentile 30 s or less (a cold clone and boot when the warm
  machines are taken). Measured per job: queue time is `runnerAssignTime − queueTime` from the job messages.
- **Nothing when idle.** With `warm: 0` and an empty queue, the pool is one HTTPS long poll per class inside the
  kernel.

## Sign-in alert

Each pool reports its sign-in state to Arca's alerts on every listener pass. The rule `runner-signin` fires (critical)
when a pool's last GitHub exchange failed for a credential reason and has done so for 60 seconds:

- `401` from the token, registration or Actions service calls (bad key, revoked token): `bad-credentials`;
- the App not installed yet, uninstalled or deleted on GitHub, which the signer records as a revoked connection:
  `app-not-installed`;
- `403` for a missing permission, or an installation GitHub suspended: `forbidden`;
- the pool's `binding` naming no connection of the signer: `no-credential`.

A refusal of the request itself (a scale set outside the connection's runner group, labels outside its label sets) is
the pool's settings, not its sign-in: the machine's record carries the signer's words, and the class waits before it
tries again.

Its label is `pool`. It clears after 120 seconds of successful calls. A failure found at a runner configuration (the
App uninstalled or suspended after the pool connected) stays until a configuration is minted again, since the
listener's polls run on the earlier connection and keep working for up to an hour. Network errors and GitHub's own 5xx are not
sign-in failures: they keep the last state. `alerts_list` names the pool, never a token. The reason
(`bad-credentials`, `app-not-installed`, `forbidden`, `no-credential`) is in the kernel's log line for the pool; the
pool's status verb, a next slice, will show it.

The same board carries the classes whose jobs wait. The rule `runner-queue` (warning) fires for a class whose jobs have
waited more than five minutes, with the labels `pool`, `class` and `limit`, and resolves when no job of the class waits.
The `limit` is frozen once the five minutes pass, because an alert whose label changed would be a new alert that starts
its timer again. What each limit means is in [`OPERATING.md`](OPERATING.md), "Reading a pool". A node without pools has
an empty board, so the rule is quiet there, never unknown.

## What is recorded per job

One line per machine in `<state>/runners/<pool>/jobs.jsonl`: runner name, class, repository, workflow reference, run
id, job id, job name, event, result, queue time, assign time, start, finish, machine create and boot seconds, where its
logs are, and a note when something failed. A machine that never ran a job (a warm runner that was replaced, a failed
boot) writes a line too, with the job fields empty. From these: jobs per day, pass rate, queue time (median, p95), boot
time.

## How it is proven

- **Fake GitHub** (tests): an in-process server that speaks the calls above, holds a queue of jobs with labels, and
  plays GitHub's part: offers jobs, assigns them once acquired, starts them on a runner that registered with a JIT
  config it minted, completes them. It can answer 401, 404 and 403 to drive the alert.
- **Fake launcher** (tests): an in-memory machine per runner that "runs" a job when told.
- **Incus launcher** (tests): against the repository's fake Incus, a machine is a marked virtual machine of its
  class's size with the card above, and only the pool's marked machines are listed and destroyed. The pool's own
  bridge is made marked, with NAT and no IPv6, in a subnet clear of the service subnet, the reserved ranges and the
  host's networks, the same each time, and reused without a write; a taken first choice moves it; a hand-made network
  of its name stops the pool untouched; `network` puts the card on that bridge and closes its real prefix. A machine
  that a profile gives a second card is deleted and its create fails. The ACL holds no ingress rule and the job rules,
  is reused without a write, and is patched before a machine when the host gained an address. A hand-made ACL of its
  name is never taken over, and a gone pool's ACL and bridge are deleted, and nothing else. The rules themselves are
  checked against a model of Incus's weighing (`crates/arca-netproject/src/tenant.rs`): no address of the job's subnet
  or the service subnet on any protocol, no private, tailnet, link-local, loopback, multicast or host address, the
  internet, and no /24 assumed for a smaller bridge.
- **Real Incus** (`crates/arca-runners/tests/suite/real_incus_runner.rs`, ignored, run by hand with
  `ARCA_REAL_RUNNER_PROOF=1`): on a real Incus with the runner image, one machine at a time, with a JIT configuration
  of GitHub's shape that no runner can use (no GitHub credential and no call to GitHub). One test drives the launcher
  step by step: clone, agent ready, hand-over, the runner's refusal, the configuration gone from the machine, the logs
  (`runner.log` and `_diag`), destroy, nothing of the pool left and the image unchanged. The other runs a whole pool
  (fake GitHub, real launcher) and finds the refusal recorded as above, the logs stored 0600 in a 0700 folder, the
  runner removed and no machine left. Measured on a btrfs pool (Ubuntu 24.04 image, 2 vCPU, 4 GiB, two runs on
  2026-11-27):

  | Step | Time |
  | --- | --- |
  | Clone (copy-on-write copy of the image's snapshot, and the start) | 1.0 to 2.5 s |
  | Boot to a ready Incus agent | 24.2 to 24.3 s |
  | Hand-over (JIT file and `arca-job` written, the exec started) | 0.03 to 0.04 s |
  | Runner refuses the configuration (exit 2, tried twice, 5 s apart) | 5.9 to 6.2 s |
  | Destroy (force stop and delete) | 0.5 s |
  | Pool: from the class asking for a machine to the job record | 31.6 s |

  A third test proves the network from inside the pool's job machines on the pool's own bridge (made for the test and
  deleted after it, as the ACL is), in a project without `features.networks`. Besides two job machines it makes two
  throwaway machines with no rules of their own: the target, with a card on the pool's bridge and a card on the service
  bridge and a listener the host reaches on both addresses, and the relay, with one card on the pool's bridge, which
  must reach the target's service-bridge address through the host (the path a job would take) first. The gateway's
  8443 and a private address outside both bridges are checked from the host too. So each refusal below is the job's
  rules and nothing else's, and each must be a connect that timed out (exit 124); any other code fails the test. Run on
  2026-11-27 (two job machines of 2 vCPU and 2 GiB): DNS on the gateway answered both (udp and tcp) and a public https
  site answered; refused, each with exit 124: the target on the same bridge, the target into the job machine, the
  second job machine into the first, the target's service-bridge address (which the relay reached), the gateway's 8443
  and the private address. The machines, the bridge and the ACL are deleted on every exit path; the guard that deletes
  them is made before the first of them. The two tests above pass with the pool on its own bridge and the machine made
  stopped, checked, then started.

  The runner refuses the made-up configuration at its own key check, before it calls any server.
- **Dogfood** (our own organisation, one pool): a test workflow and one real CI job. Counted: jobs, pass rate, queue
  time, boot time. And the **state-leak test**: job N writes a marker file in `$HOME`, `/tmp`, `/opt` and the workspace,
  and builds a Docker image; job N+1 on the same class must find none of them.
- **Fingerprint test**: one job that prints the environment (`env`, `id`, groups, `ulimit -a`, sysctls, mounts, free
  space, `docker info`, services, tool versions), run on GitHub's `ubuntu-24.04` and on ours, diffed.

## Order of work

1. This note; the scale set client and listener, the controller, the launcher trait with the Incus VM launcher, the
   sign-in alert, all against the fake GitHub.
2. The kernel task: pools from the node's config, signing in through the signer's connection (no token of their own),
   logs and job records.
3. Dogfood on one class with the image from the image build: the first real job, the state-leak test, the fingerprint.
4. Next slices: one-click onboarding (the App's installation creates the runner group and scale sets), per-person
   project and network isolation, a Docker Hub pull-through mirror, placement across hosts.
5. The Firecracker launcher (below): a job machine restored from a memory snapshot instead of booted.

## Not in this design

- Windows, macOS, arm64 and GPU jobs.
- Release and publish jobs that need GitHub's own runners (npm provenance refuses self-hosted runners; GitHub tells
  every job whether its runner is self-hosted).
- Containers as the job machine.
