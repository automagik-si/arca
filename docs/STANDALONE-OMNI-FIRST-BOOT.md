# The first real boot of a standalone Omni, on Arca OS 2

A checklist for the first host that runs [the standalone Omni](STANDALONE-OMNI.md). Until now only the image has run, in
Docker, and Arca's part only against a stand-in for Firecracker. Do the steps in order, stop at the first one that fails, and
use no real data before step 12.

Arca OS 2 has no shell and no SSH. So `arca` and the workload rootfs come in the OS image, and every `arca call` here and in
STANDALONE-OMNI.md is a call of that verb from another machine, over MCP. Set that access up first.

## 1. Close the gaps in Arca OS 2

At arca-os `61421165`, no Firecracker app can start on Arca OS 2. In an arca-os checkout, change the image so that:

- [ ] **The image folder can be written.** `os2/mkosi.extra/usr/lib/arca-os2/firecracker.json` names
  `/usr/share/arca/firecracker`, which is read-only. The helper puts each app's image in that folder and fails with
  `Read-only file system`. Set `images` to `/var/lib/arca-engine/images`, and copy `vmlinux`, `workload.ext4` and `empty.ext4`
  there from `/usr/share/arca/firecracker` at every boot, before `arca.service`. It must be on the file system of the jails.
- [ ] **The Omni template is there.** Nothing else can install one without a shell. At boot, copy it to
  `/var/lib/arca/templates/omni.json`, owner `arca`, with the image's digest filled in. The workflow publishes the image from
  `dev` only.

Two more gaps stay open, and steps 9 and 10 stop at them: Arca OS 2 cannot update itself yet
([#599](https://github.com/automagik-si/arca/issues/599)), and nothing can copy an app's volume off the machine.

## 2. Build

On an x86_64 Linux machine, in a checkout of Arca at the commit under test. The released 0.148.0, which Arca OS 2 carries today,
will not do: it does not keep Omni running, and its rootfs stops Omni, NATS and PostgreSQL all at once.

```sh
scripts/build-portable.sh                     # prints where the `arca` binary is
cargo build --release --target x86_64-unknown-linux-musl -p arca-fc-helper -p arca-fc-agent
# workload.ext4: a copy of the one the last Arca OS 2 image was built from. Only its agent and settings are replaced, and
# SOURCE is not read then. With no such file, SOURCE is the runner image's root file system, and it is built from scratch.
sudo ARCA_WORKLOAD_ROOTFS=1 images/firecracker/rootfs.sh SOURCE workload.ext4 \
  target/x86_64-unknown-linux-musl/release/arca-fc-agent
```

- [ ] Put `arca`, `arca-fc-helper`, `arca-fc-agent`, `workload.ext4`, and the last image's `vmlinux` and `empty.ext4` in one
  folder, with `ARCA_COMMIT` (the full commit) and `SHA256SUMS` over them all.
- [ ] In the arca-os checkout, set `scripts/arca/arca.commit`, and in `scripts/arca/arca.SHA256SUMS` the line of
  `arca-<version>-linux-x86_64`, to this build. The image build refuses any other. Do not commit that.
- [ ] Build the image as arca-os's `os2/README.md` says, with that folder as `--artifacts` and the test CA.
- [ ] In the first-boot seed, add to `node.json`, with the host's own LAN address, and open its port in `ingress-ports.nft`:

```json
"workloads": {"listen": "192.0.2.10:8088", "app": {"name": "apps", "settings": {
  "subnet": "10.218.0.0/24", "uidRange": 21, "dns": ["1.1.1.1", "8.8.8.8"], "egress": [], "publicEgress": true,
  "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4",
  "helper": ["sudo", "-n", "/usr/local/sbin/arca-fc-helper"], "maxInstances": 8}}}
```

The seed is read at the first boot only. The router answers plain HTTP to private addresses, so test on a network you trust.

## 3 to 12. Run

| Step | Do | It passes when |
| --- | --- | --- |
| 3. Boots | Create Omni and add a private route as in STANDALONE-OMNI.md, with a hostname that your computer resolves to the host. Note how long the start takes. | `service_status` goes from `starting` to `running`, and `/api/v2/info` answers. |
| 4. Stops in order | Claim it. Approve `instance_stop`, wait for `stopped`, then `instance_start`. | `stopped` comes within 25 seconds. The new start's `service_logs` has PostgreSQL's `database system was shut down at`, not `was not properly shut down`. The owner is still there. |
| 5. Several at once | Check that the host has about 12 GiB of free memory for three Omnis; with less, the keeper leaves some `idle`. Create two more, so three run. Restart Arca. On Arca OS 2 that takes a reboot of the host, a clean one. | All three logs have `database system was shut down at`. That is the proof that all stopped inside the 25 seconds. |
| 6. Comes back | After step 5, call nothing but `service_status`. | All three are `running` within 5 minutes, with no `instance_start`. |
| 7. Host reboot | Reboot cleanly once more, then once by cutting the power. | As in step 6. After the power cut PostgreSQL says `automatic recovery in progress`, and Omni works. |
| 8. Failed restart | Block the host's way to the internet, not to you, and approve `instance_restart`. Unblock it once the restart has failed. | The restart fails, and the state is `idle`, not `stopped`. Omni then runs again within 5 minutes, with no call. |
| 9. Arca's own update | On Arca OS 2 it comes with a new OS image, so wait for #599. On any other Linux host, run `install.sh` of a newer release with three Omnis up: Arca's own updater installs nothing without a signing key. | As in steps 5 and 6. |
| 10. Backup and restore | On another Linux host, follow STANDALONE-OMNI.md: back up, change a setting, restore. On Arca OS 2 there is no way yet. | Omni starts from the restored file, with its owner and the old setting. |
| 11. Full disk | On a test host with a small disk, let a throwaway app write to its volume until the host's disk is full. Then remove that app and restart Omni. | Arca still answers while the disk is full. Afterwards Omni runs, with its owner and settings. |
| 12. WhatsApp | Only when the steps above pass **and** a backup works on this host: pair a number you can afford to lose. | It sends and receives, and still does after one more step 5. |

Remove the two extra Omnis at the end, and keep the times of steps 3 to 6: they replace the estimates in the docs.
