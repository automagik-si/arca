# Import a Linux VM

An operator installs a Linux executable and its digest-pinned manifest in
`$XDG_CONFIG_HOME/arca/import/plugins` (default `~/.config/arca/import/plugins`),
or selects a directory with `--plugin-dir`. The directory, executable and
manifest must belong to the current user or root, with group and other write
bits cleared. A plugin runs with the operator's filesystem and network access.
Install executables from a trusted publisher and check their provenance before
pinning a digest.

Build the reference adapters with `cargo build --release -p arca-import-plugins`.
Each executable prints its own JSON manifest. For example, from a release build:

```sh
plugins="${XDG_CONFIG_HOME:-$HOME/.config}/arca/import/plugins"
install -d -m 700 "$plugins"
for name in arca-import-kvm-block arca-import-ssh-linux; do
    install -m 755 "target/release/$name" "$plugins/$name"
    (umask 077; "$plugins/$name" --manifest > "$plugins/$name.json")
done
arca import plugins
```

The KVM adapter reads an operator-supplied JSON descriptor. Name the guest,
compute resources, and an immutable local disk or RBD snapshot.

```json
{"name":"linux","vcpu":2,"mem_mib":2048,"source":{"kind":"raw","path":"/images/linux.raw"}}
```

For qcow2, set `kind` to `qcow2` and supply `backing` as an ordered list
of absolute filenames, immediate parent first. Arca gives qemu-img an explicit
local graph. For Ceph use `{"kind":"rbd","snapshot":"pool/image@snapshot"}`
as the source and configure read access for the local RBD client.

The SSH adapter takes a remote destination, explicit identity and known-hosts
file references, and a disk capacity in bytes (a multiple of 4096). Give the
remote account read access to the files and attributes to migrate. The local
rsync receiver needs permissions to preserve their owners, ACLs and xattrs.

```json
{"name":"linux","host":"guest.example.org","identity_file":"/keys/import","known_hosts":"/keys/hosts","expected_bytes":8589934592}
```

SSH checks that the mounted data fits the single-root import before copying.
It accepts mounts that hold no other data: tmpfs, nsfs, snaps, bind mounts of
an ext or XFS root, and container layers (overlay) whose directories are all on
the root filesystem. It refuses any other mount and names it, for example a
second disk, NFS, FUSE or a Docker volume on its own disk. It also refuses a
btrfs root, because rsync skips nested subvolumes, and a machine whose LXD or
Docker snap has storage of its own, because the mount table does not show it.

It takes two rsync passes over the root filesystem with numeric owners,
hardlinks, ACLs, xattrs and sparse files preserved. It leaves out `/proc`,
`/sys`, `/dev`, `/run`, `/tmp` and separate disks at `/boot` and `/boot/efi`,
and builds ext4 offline. It refuses a disk, NFS or FUSE below `/dev`, `/run`,
`/tmp` or `/boot`, except the FUSE mounts of a login session in `/run/user`.

For the last copy, in this order:

1. Run `inspect` and `plan` while everything on the source still runs, just
   before you stop it. Docker unmounts a volume that has its own disk when the
   last container that uses it stops. Arca does not see that disk then.
2. Stop every service on the source that writes data, and leave the machine and
   SSH running. For Docker, run
   `systemctl stop docker.socket docker containerd`. This stops the containers
   too, unless `live-restore` is on. In that case stop the containers first.
3. Run `apply` with `--source-fenced`.

The plugin stops nothing and takes no snapshot. Its second pass follows the
first at once, so files that change during it, such as a database in
`/var/lib/docker/volumes`, can arrive damaged without an error. When files
disappear during the copy, a rehearsal goes on and says so in `copy.warnings`.
A last copy stops, because something on the source still writes. A disk that
appears at `/tmp`, `/boot` or `/boot/efi` after the plan was made needs a new
plan. Container mounts may come and go.

The image tools are e2fsprogs and sfdisk, plus qemu-img for qcow2. No pass
mounts a guest disk on the host.

```sh
arca import inspect --plugin arca-import-kvm-block --source source.json
arca import plan --plugin arca-import-kvm-block --source source.json --rehearsal --out rehearsal.json
arca import apply --plan rehearsal.json --dry-run
arca import apply --plan rehearsal.json --resume --peer destination --tenant abcdefgh --token-file peer.token
```

Dry-run extracts and verifies the source, normalizes a disposable copy, and
prints its path, SHA-256, byte count and native actions. A rehearsal masks
Tailscale and first-boot identity units on the copy. For a production cutover,
create a fresh plan without `--rehearsal`, fence the production source, then
pass `--source-fenced` to apply. The operator attests that the source will
stay fenced while the imported identity can be active.

Apply re-inspects with the pinned executable and compares the canonical plan.
Without `--resume` it makes a new copy and removes the earlier image of this
plan once the source has answered. With `--resume` a rehearsal continues
with the earlier copy and says how old it is. `--resume` with `--source-fenced`
is refused when there is an earlier copy: Arca cannot tell whether the source
was stopped before it. If the upload of a last copy fails, run apply again
without `--resume`. `copy` in the result says when the copy was begun
(`started_at`), its age, and whether an earlier apply made it (`reused`). An
apply that fails prints its folder.

A copy may take as long as it needs. It is stopped after 60 minutes in which no
data moves. Reading on the source counts too, also when the source sends
nothing yet: rsync there reads up to about 1,900 files for their checksums
before it reports them, which takes hours for a large database folder. The
source reports this reading over the same SSH connection. For that it needs
only `sh` and `/proc/<pid>/io`, which depends on a kernel option. If the source
lacks that file, such reading looks like silence: allow more with
`--max-silence <minutes>`.

After a copy that was stopped or failed, the SSH adapter keeps the files it
already has, and the next apply transfers only what is missing or different.
To be sure that no old content stays, its second pass then compares the
checksum of every file, so the source and this machine each read all their
files once more. At 200 MB/s that is about 9 minutes for 100 GB. If a mount on
the source now hides files that the earlier copy has, it starts from nothing.
When Arca ends, the processes of its copy on this machine end too. If one of
them is still there after 10 seconds, the next apply says that an earlier copy
is still ending. On a dead connection that takes about 5 minutes. Then run it
again. Arca ends no process on the source. After a lost connection rsync there
reads on until it next has something to send, which can take hours for a large
database folder, or until the SSH server there notices the loss, if that is
later. The next apply does not have to wait for it: the old rsync only reads
and cannot reach the new copy. Both read the source's disk, so the retry is
slower.
The kept files need as much disk space as the source uses, until the VM is
created on the peer or you remove the import directory.

The private staging area is
under `$XDG_STATE_HOME/arca/import` (default `~/.local/state/arca/import`).
The returned path identifies the normalized image. Preserve its enclosing
import directory for retries. Once finished, the operator can remove that
directory. Activation uses the peer's token and the native tenant rules. The
upload receipt must match the final disk name, length, and digest before Arca
can call `service_create` with the built-in `cloud-imported-vm` template.
Use a receiver with content-addressed image support. A reserved
`sha256-<digest>.ext4` reference binds the upload and the opened source disk
at adoption. A resume asks the receiver to revalidate a complete image or
continue the upload from the bytes it holds.

## Protocol for a new source

Name the manifest `<name>.json` or `<name>.toml`. Its fields are `name`,
`protocol` (`arca.import/v1`), `executable` (a sibling basename), `sha256`
and `capabilities` (all five method names below). Arca opens both files without
following symlinks. It checks ownership, modes and the digest, and executes a
sealed snapshot of the verified bytes. Its environment contains a fixed system
PATH and the C locale. Send one UTF-8 JSON-RPC 2.0 message per line. Echo the
integer request ID. Frames including the newline are limited to 2 MiB. Send
protocol data on stdout. Diagnostics and raw error payloads are discarded. One
error detail is shown to the operator: `"data":{"uncopied_mounts":["/data (ext4)"]}`
lists the filesystems that the import would miss, and
`"data":{"source_changed":true}` says that files disappeared during a last copy.
`"data":{"earlier_copy":true}` says that processes of an earlier copy still hold
its files.

While `extract` works, a plugin may send `{"jsonrpc":"2.0","method":"progress"}`
when data has moved. Each one starts the limit on silence again. The other
methods have 60 seconds in all. Before a new copy Arca empties the plugin's
folder, except for `snapshot/tree`. Keep only files there that the plugin
compares with the source again, never a finished artifact.

| Method | Parameters | Result |
| --- | --- | --- |
| inspect | `sourceRef`, a descriptor path or opaque source identifier | Inventory with a lower-case SHA-256 source fingerprint, OS, arch, vCPU, MiB of RAM, disks, mounts, units, services, capabilities, dependencies and warnings |
| plan | `inventory`, `options: {rehearsal}` | A typed ImportPlan. Its SHA-256 covers compact UTF-8 JSON with sorted object keys and array order preserved |
| extract | `planDigest`, `artifactId`, `cursor` (byte offset, initially 0) | `cursor`, `next_cursor`, standard base64 `data` (at most 1 MiB decoded), chunk `sha256`, and `final_sha256` (null until EOF) |
| verify | `receipt: {plan_digest, artifact_id, bytes, sha256}` | `{"ok":true}` when the extracted source matches, with optional `warnings: [{code}]` about the copy |
| rollback | `receipt` | `{"ok":true}` after cleaning plugin-owned temporary resources, except `snapshot/tree` |

The host can start a new session, repeat inspect and plan, and request any
previously checkpointed byte offset, including EOF. Return an empty final
chunk at EOF with its empty-chunk digest and the full artifact digest.
Scan source descriptors for changes at inspection time. Keep credentials in
operator-controlled files. Use opaque references in wire data. Use stable
warning codes. The host retains typed plan and receipt data.

The v1 native backend activates one VM with one ext4 artifact. An ext4
artifact may arrive as a partitioned source disk. The normalizer selects its
ext4 root and verifies its architecture offline. Other resource and artifact
kinds have wire representations for declarative planning. The backend refuses
unsupported actions before extraction. The independent plugin in the CLI
acceptance test implements the protocol in Python without linking Arca.
