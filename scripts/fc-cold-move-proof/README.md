# Proof of a cold move

`proof.py` moves imported virtual machines between two real Arca nodes and cuts
the moves at every step. Each node is a disposable QEMU VM with nested KVM. The
daemon, the Link, the root helper, the jailer and Firecracker run inside it and
never on the host that runs the proof, so it needs `/dev/kvm` but no root. The
two nodes are joined by a private socket and nothing else.

The nodes have no Incus. They are paired over Arca Link, have service ranges
that differ (`10.219.0.0/24` on A, `10.217.0.0/24` on B), and trust one passkey,
which each run makes for itself. Moves are planned, proposed, approved with that
passkey and followed through the same verbs as on any other node.

## What it checks

A guest appends a number to a file, makes it durable and only then prints it. A
printed number is a confirmed write, and each one names the boot that wrote it.
After every case, and again after both nodes were restarted, the proof looks at
the processes and disks of both nodes. It does not ask Arca for any of this:

- at no moment did two Firecrackers hold the guest, on one node or on both;
- the guest runs on the node that the case names, writes there, and nowhere else;
- a complete disk is left: its file system is whole, a file with a known hash reads back, and its records have no gap;
- the disk that counts holds every confirmed write. Only a case whose trial on B was taken back gives up what the
  guest wrote in that trial, and `lost` in the table says so;
- nothing starts on the side that gave the guest away;
- after a finish, and after a failed way home, the side without the guest has no disk, mark or record of it.

The cases under `self/` break each of these rules by hand and want to see the
check fail. `guest-answers` does the same with the helper command of that name.
Every look at the processes waits for a pass of the watcher that began after the
question. A watcher that is dead fails the case.

## The cases

`cases.py` is the table, and `stories.py` has the cases that need more than one
move or call. `proof.py WORK --list` prints both, with the expected ends.

| Cases | What they do |
| --- | --- |
| `there-and-back`, `stopped`, `killed-guest`, `silent`, `holes`, `finished` | moves that end on the other node, or come home |
| `fixed-address` | a failed check on B: the guest keeps its old address, so A takes it back. If the guest did answer on the new address, or if a question of B about it, or a pause between two, took more than 5 s, it must be held. The proof notes this outside the daemon |
| `fixed-address/slow-boot` | the same, but like a whole system: until init sets the old address, the kernel has the one from Arca (`ip=`) and answers on it, so the machine is held |
| `network-after-trial` | the guest gets to the network 195 s after its start on B, just after the trial. If A takes it back, it must never have come up on B |
| `late-look/` | one question of B about a silent guest takes 8 s, so nobody can say that it was silent: held |
| `held/` | the guest may have worked on B, so both copies stay until the owner chooses |
| `one-of-two`, `one-into-a-new-tenant` | one machine leaves a shared tenant, into the same one on B or one of its own, while the other one goes on |
| `removed/` | `service_remove` and `tenant_remove` on either node, approved while a move is open: refused with that move's ID |
| `finish/on-the-way-home` | the first move's finish is called during the way home: nothing is deleted, and later only the way home is left to finish |
| `lost/` | B's record of the machine is taken away behind Arca's back, before or after the stop: A keeps or restarts the guest |
| `finish/one-of-a-batch` | two machines went in one move, and one is on its way home: the finish deletes the copy of the other one only |
| `home-fails/` | on the way home the guest's Firecracker is killed on A just after the guest was started in it, so the guest runs on B again. Then a new way home, or a finish of the first move |
| `stopped/planned-again` | a stopped machine whose move failed is planned again |
| `limits/` | the tenant's limit does not fit on B: a no-go, or a lower limit |
| `restart/` | both daemons restart, then both nodes lose power |
| `cut/WHAT/POINT` | `WHAT` is cut while the move is held at `POINT` |
| `cut/WHAT/finish-*` | the same inside a finish. The owner calls it again, and then A has no disk, no mark and no record, and B's guest was never stopped |

A move is held at a helper command: the daemon calls the helper through
`node/gate.sh`, which can wait before the command, in the middle of its output or
after it. In a `cut/` round every point has its own guest. Once all of them are
held, there is one cut, and each move must end as the table says. A copy that is
held in its middle is begun again just before the cut, because the target gives
up one that stands still for 120 s. While a finish removes a record, the daemon
lets nothing else write, so those points are cut one after the other at the end.

A case whose verb Arca does not know yet ends as `NOT IMPLEMENTED`, never as
passed.

## How to run it

The host needs QEMU, `mke2fs`, `mkfs.xfs`, `nft`, `openssl` and `setpriv`. `WORK`
needs a Debian 13 cloud image (`nocloud`) as `base.qcow2`, and `OVMF_CODE.fd` and
`OVMF_VARS.fd`. Build the daemon with `scripts/build-portable.sh`, or for this
host's libraries, which the payload then brings along:

    cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-helper
    cargo rustc -p arca --bin arca -- \
      -C link-arg=-Wl,--dynamic-linker,/payload/lib/ld-linux-x86-64.so.2 -C link-arg=-Wl,-rpath,/payload/lib
    ARCA=target/debug/arca HELPER=target/x86_64-unknown-linux-musl/release/arca-fc-helper \
      FIRECRACKER=<release folder> KERNEL=<guest vmlinux> BUSYBOX=<static busybox> \
      scripts/fc-cold-move-proof/payload.sh WORK
    scripts/fc-cold-move-proof/proof.py WORK

`--only REGEX` picks cases, such as `there-and-back`, `^self/`, `cut/node-b/` or
`cut/.*/last`. A single case takes 2 to 7 minutes, a round of `cut/` 7 to 10, and
the whole table 30 to 35 with three pairs. `--pairs N` says how many pairs of
nodes run at once; a pair takes up to 28 GiB of memory, but far less in practice,
and a few GiB under `WORK` until it is done. The exit code is 0 if everything
passed, 1 if something failed, and 2 if nothing failed but something is not
implemented yet. The nodes' logs of each failed case stay in a `run.*` folder
under `WORK`; `--keep` leaves the nodes' disks there too.
