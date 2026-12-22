# Proof of a live move

`proof.py` moves a guest that never stops writing between two disposable
machines and cuts the move at every step. Both machines are QEMU VMs with nested
KVM, joined by a private socket and nothing else. The real root helper, jailer
and Firecracker run inside them and never on the host that runs the proof, so it
needs `/dev/kvm` but no root.

Only the paired Link is replaced, by `crates/arca-fc-migrate/examples/move_rig.rs`.
It carries the same frames over TCP and can hold the stream at one of them.
Where no frame shows a step, `strace` holds a helper just before or just after it
writes one of its records. The Link itself, `arca` and its commands are not part
of this proof.

## What it checks

The guest appends a number to a file, makes it durable and only then prints it.
A printed number is a confirmed write. For every step and every cut:

- no more than one host runs the guest or says that it may start it, and a host
  that may not refuses to boot it;
- doing what `status` says on each host, and nothing else, ends with one running
  guest and nothing left to do;
- no number is printed twice, on either host;
- the disk that counts holds every printed number, in order;
- a guest that stayed on the source can be moved by the next try.

| Cases | Where the move is cut |
| --- | --- |
| `HotStart/` to `Attempt/` | at a frame before the switch |
| `Proof:ready/` to `Proof:retired_ack/` | at a frame of the switch |
| `at:fence+/` to `at:retired+/` | before (`-`) or after (`+`) a record of the switch is written |
| `settle:aborted+/` to `settle:cleared-/` | the same while an earlier cut is being settled |

A record that is written (`+`) has its name but is not yet on the disk for good, so
a reset may still undo it. The helper goes on only once it is.

The cuts are the link, a helper (killed) and a machine (reset, so its page cache
is lost), each on the source, on the target and on both. `plain` moves the guest
there and back and prints both pauses. `refused` checks an arrival without
approval and clocks that differ. `unlike` checks that a target whose CPU differs,
as `--target-cpu` says, refuses while the guest goes on.

## How to run it

`WORK` needs a Debian 13 cloud image as `base.qcow2`, and `OVMF_CODE.fd` and
`OVMF_VARS.fd`, and the host needs `nft` and `strace` to copy into the machines.
Build the helper and the example for a static target, then:

    cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-helper
    cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-migrate --example move_rig
    TARGET=target/x86_64-unknown-linux-musl/release FIRECRACKER=<release folder> \
      KERNEL=<guest vmlinux> BUSYBOX=<static busybox> scripts/fc-move-proof/payload.sh WORK
    scripts/fc-move-proof/proof.py WORK

`--only REGEX` picks cases, such as `plain` or `Ready/`. `--tsc` makes the
machines keep time with the CPU's counter, as a real host does; without it they
use `kvm-clock`. `--memory-mib`, `--disk-mib` and `--fill-mib` set the size of the
guest, to see how the pause grows. All cases take about an hour. Each run leaves
its machines' disks and consoles in a `run.*` folder under `WORK`.
