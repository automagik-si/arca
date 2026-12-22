# A standalone Omni in a microVM

One Firecracker microVM with a whole [Omni](https://github.com/automagik-si/omni) in it: the messaging gateway, its
PostgreSQL and its NATS. It needs no other service and no link. It is a new Omni: nothing is copied from another one.

`templates/omni-api.json` is something else: Omni's API alone, in an Incus container, linked to a PostgreSQL and a NATS
service. Firecracker apps have no links, so that template cannot run here.

## What you need

- An Arca node with a Firecracker app pool (`workloads.app`, [OPERATING.md](OPERATING.md), "Firecracker apps and
  functions") with `publicEgress: true`: WhatsApp is reached over the internet, on port 443.
- An Arca release that starts apps by itself (`autostart` for Firecracker apps). An older one leaves Omni off after
  each restart of Arca, until someone runs `instance_start`.
- 2 CPUs, 4 GiB of memory, and disk. The volume may grow to 100 GiB and takes only what is used. **Its size cannot be
  changed later**, and Omni deletes no media by itself, so set `data.size` for the years ahead before you create it.
- The published image's digest, from the job summary of the `arca-omni-app image` workflow on `dev`.

`arca call` below needs a `doctor` token: add `--token-file <file>`. A call to `action_propose` puts a card on Arca's
approval page, and what it names happens once the owner approves it there.

## Create

Install the template on the node, with the digest filled in. `STATE` is the node's `stateDir`.

```sh
jq --arg digest "sha256:..." '.digest = $digest' images/omni-app/omni.json > "$STATE/templates/omni.json"
```

Create it stopped, give it a key of your own, and start it. Omni takes the key at its first start and keeps it: a later
`service_secret_set` does not change it.

```sh
arca call action_propose --args '{"action":"service_create","args":{"name":"omni","template":"omni","start":false}}'
# Approve the card, then:
umask 077
printf 'omni_sk_%s' "$(openssl rand -hex 32)" > omni.key
jq -n --rawfile value omni.key '{name:"omni",key:"OMNI_API_KEY",value:$value}' > omni.args
arca call service_secret_set --args-file omni.args && rm omni.args
arca call service_status --args '{"name":"omni"}'     # its "project" and "instance" are used below
arca call instance_start --args '{"project":"<project>","instance":"<instance>"}'
```

Keep `omni.key` in a password manager: it is full access to this Omni, and Arca never shows it.

Give it an address on this machine. The answer's `url` is the address, for example `http://omni.localhost:8088`:

```sh
arca call route_add --args '{"hostname":"omni.localhost","instance":"omni","port":8882}'
```

**From other devices**, on a node with Arca's edge: propose the same `route_add` with `"reach":"tailnet"` or
`"reach":"public"` and a hostname of yours. Then tell Omni its address, which passkeys need, and restart it:

```sh
omni settings set server.public_url https://omni.example.com
arca call action_propose --args '{"action":"instance_restart","args":{"project":"<project>","instance":"<instance>"}}'
```

## Claim

On a computer that reaches the address, with Omni's CLI:

```sh
omni auth login --api-url http://omni.localhost:8088 --api-key-stdin < omni.key
omni claim
```

Without the CLI: `arca call service_logs --args '{"name":"omni","lines":200}'` right after a start has the line `This Omni
has no owner yet`, with a path. Open that path at Omni's address. Whoever opens it first owns the Omni, so claim it before you
make it public.

**Automagik ID.** Nobody can own or sign in to an Omni with an Automagik ID yet, and Arca has no such sign-in for a service
either. Omni can only link the whole install to an account, for the Automagik model gateway: `omni pair`, after the claim.
The owner signs in with a passkey, a code on WhatsApp, or the key above.

## Pair a WhatsApp number

```sh
omni instances create --name personal --channel whatsapp-baileys
omni instances qr <id>        # scan it in WhatsApp, under Linked devices
omni instances status <id>    # says whether it is connected
```

A number can be linked to two Omnis at once, and both would answer. Turn the old one's instance off first.

## Back up

**There is no scheduled backup, and Arca has no snapshot of a Firecracker app's volume.** Until it does, a backup is a copy of
the volume file while Omni is stopped. It holds everything: messages, media, settings, the owner and the WhatsApp login. So keep
it as safe as the key, on another machine. As root on the node, with `store` from `/etc/arca/firecracker.json`, `POOL` the name
of the app pool, and the volume that `service_status` shows under `data`:

```sh
arca call action_propose --args '{"action":"instance_stop","args":{"project":"<project>","instance":"<instance>"}}'
# Approve the card, then, once service_status says it is stopped:
sudo cp --sparse=always "<store>/.workload-data/$POOL/<volume>" /path/to/backup/omni.ext4
arca call instance_start --args '{"project":"<project>","instance":"<instance>"}'
```

To restore, stop it, copy the file back over the volume, which keeps the volume's owner and mode, and start it:

```sh
sudo cp --sparse=always /path/to/backup/omni.ext4 "<store>/.workload-data/$POOL/<volume>"
```

Never run a restored copy next to the original: both would use the same WhatsApp login.

## Update

Make a backup first. Omni changes its database at the first start of a new version, and Arca's rollback of a failed update puts
back the image, not the data.

```sh
arca call action_propose --args '{"action":"service_update","args":{"name":"omni","digest":"sha256:..."}}'
```

## Remove

This deletes the volume, and with it every message and login. In WhatsApp, also remove the device under Linked devices.

```sh
arca call action_propose --args '{"action":"service_remove","args":{"name":"omni"}}'
```

## What to know

- Arca starts Omni again after a restart of Arca or of the machine, and when a request to it fails. A guest that dies between
  requests is noticed at the next request, so point an uptime check at `/api/v2/info`.
- On a disk that is very busy, Omni can start without some of its listeners, and then misses messages or logins while it looks
  healthy. Its log says `NatsError: TIMEOUT` right after the start. Restart it once the disk is calm.
- A power cut can lose the events of the last 10 seconds that Omni had not yet stored in its database.
- Each start asks the registry for the image's manifest. Without internet Omni stays off, and Arca keeps trying, at most five
  minutes apart.
- `instance_stop` keeps it off, also after a restart, until `instance_start`.
