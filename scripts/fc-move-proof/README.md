# Proof of a live move

`proof.py` moves a guest that never stops writing between two disposable
machines and cuts the move at every step. Both machines are QEMU VMs with nested
KVM, joined by a private socket and nothing else. The real root helper, jailer
and Firecracker run inside them and never on the host that runs the proof, so it
needs `/dev/kvm` but no root.

Only the paired Link is replaced, by `crates/arca-fc-migrate/examples/move_rig.rs`.
It carries the same frames over TCP and can hold the stream at one of them.
The Link itself, `arca` and its commands are not part of this proof.

## What it checks

The guest appends a number to a file, makes it durable and only then prints it.
A printed number is a confirmed write. For every step and every cut:

- no more than one host runs the guest, and one does once the move is settled;
- no number is printed twice, on either host;
- the disk that counts holds every printed number, in order.

The cuts are the link, each side's helper (killed) and each side's machine
(reset, so its page cache is lost). `plain` moves the guest there and back and
prints both pauses. `refused` checks an arrival without approval and clocks that
differ.

## How to run it

`WORK` needs a Debian 13 cloud image as `base.qcow2`, and `OVMF_CODE.fd` and
`OVMF_VARS.fd`. Build the helper and the example for a static target, then:

    cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-helper
    cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-migrate --example move_rig
    TARGET=target/x86_64-unknown-linux-musl/release FIRECRACKER=<release folder> \
      KERNEL=<guest vmlinux> BUSYBOX=<static busybox> scripts/fc-move-proof/payload.sh WORK
    scripts/fc-move-proof/proof.py WORK

`--only REGEX` picks cases, such as `plain` or `Ready/`. `--tsc` makes the
machines keep time with the CPU's counter, as a real host does; without it they
use `kvm-clock` and a moved guest's clock stays behind by the pause. Each run leaves its
machines' disks and consoles in a `run.*` folder under `WORK`.
