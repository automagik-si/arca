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

`cases.py` is the table, `stories.py` has the cases that need more than one
move or call, and `faults.py` those that cut the network, the power or the
release of a whole node. `proof.py WORK --list` prints both, with the expected ends.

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
| `drop/` | a move fails before the stop, and A cannot tell B to forget the machine: the network is gone, or another helper on B holds the lock of the records. In two of them A or B also loses its power. B refuses to remove the machine and names the way out, and clears itself once it can be told |
| `word/power-cut` | A loses its power between the word for older releases (`<id>`) and the mark that is the fence (`<id>.moved`). `node/word.py` holds the helper there |
| `gone/source` | A is off: the owner ends the move on B with `instance_move_finish` and `keep: source`. The same card is refused for a machine that was handed over. Then A comes back after all |
| `gone/moved-again` | the machines of these cases move after all, and `service_remove` and `tenant_remove` work on B |
| `card/` | the same card on B while A is there and goes on: between two rounds, in a round, between two tries of a cut round, and after the stop |
| `older/` | A goes back to a release before the first move after the handover, during the trial, after the move, and while a machine is held. It starts a machine that never moved, and neither starts nor removes the others. Then A has this release again and every move ends |
| `cut/WHAT/POINT` | `WHAT` is cut while the move is held at `POINT` |
| `cut/WHAT/finish-*` | the same inside a finish. The owner calls it again, and then A has no disk, no mark and no record, and B's guest was never stopped |

A move is held at a helper command: the daemon calls the helper through
`node/gate.sh`, which can wait before the command, in the middle of its output or
after it. In a `cut/` round every point has its own guest. Once all of them are
held, there is one cut, and each move must end as the table says. A copy that is
held in its middle is begun again just before the cut, because the target gives
up one that stands still for 120 s. While a finish removes a record, the daemon
lets nothing else write, so those points are cut one after the other at the end.

### What the cases of `faults.py` must catch

Take one of these rules away, and the case must fail.

| Case | Rule |
| --- | --- |
| `drop/link` | `source.rs`, `spawn`: `tidy` at the end of a move |
| `drop/link-then-a-restarts` | `source.rs`, `recover`: `tidy` after a restart |
| `drop/link-then-b-restarts` | `source.rs`, `tidy`: the loop, which asks again after a try that failed |
| `drop/busy-helper` | `source.rs`, `drop_there`: only a confirmed request is written down as `dropped` |
| `drop/`, `gone/` | `target.rs`, `Saved::way`: the refusal names the node and the way out |
| `gone/moved-again` | `target.rs`, `forget`: `dropped` is saved, so B does not take the first move for open |
| `word/power-cut` | `records.rs`: `lift_stale`, and in `cas` the word before the mark |
| `gone/source` | `instance_move.rs`: the finish asks `arrivals` about a move of another node; `target.rs`, `end`: refused after the handover |
| `card/between-rounds` | `target.rs`, `stopping`: refused for a machine that is `dropped` |
| `card/in-a-round` | `target.rs`, `end`: the look at the disk before the approval is spent |
| `card/after-the-stop`, `card/during-the-copy` | `cold.rs`, `accept`: no round without an admission; `source.rs`, `round`: a round that gets nowhere ends |
| `older/` | `records.rs`: `bar`, the word in the ownership marker |
| `older/refused-removal` | also `source.rs`, `not_removed`: a removal that an older release refused does not stay in the record |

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
      OLD_ARCA=<arca 0.163.0> OLD_HELPER=<its arca-fc-helper> \
      scripts/fc-cold-move-proof/payload.sh WORK
    scripts/fc-cold-move-proof/proof.py WORK

The two `OLD_` files are built the same way from the tag `v0.163.0`. Without them
the cases under `older/` end as `NOT IMPLEMENTED`.

`--only REGEX` picks cases, such as `there-and-back`, `^self/`, `cut/node-b/` or
`cut/.*/last`. A single case takes 2 to 7 minutes and a round of `cut/` 7 to 10.
`card/after-the-stop` waits 10 minutes and `card/during-the-copy` 30, because Arca
does. The whole table takes about an hour with three pairs. `--pairs N` says how many pairs of
nodes run at once; a pair takes up to 28 GiB of memory, but far less in practice,
and a few GiB under `WORK` until it is done. The exit code is 0 if everything
passed, 1 if something failed, and 2 if nothing failed but something is not
implemented yet. A REGEX that matches nothing ends with 1. The nodes' logs of
each failed case stay in a `run.*` folder under `WORK`; `--keep` leaves the
nodes' disks there too.
