# Standalone Omni image

One Firecracker guest with the whole of [Omni](https://github.com/automagik-si/omni): its API on TCP 8882, and
PostgreSQL 18 and NATS with JetStream on loopback. Arca cannot link one Firecracker app to another, so an Omni in a
microVM of its own carries its database and its message bus. How to run it is in
[docs/STANDALONE-OMNI.md](../../docs/STANDALONE-OMNI.md); `omni.json` is its Arca template, without the image digest.

The guest needs uid and gid `1000`, a writable `/data` volume of that owner, a writable `/tmp`, and the file
`/run/arca-secrets/OMNI_API_KEY`. The root can be read-only. Without the key file the image refuses to start: Omni would
make a key of its own and print it.

| On `/data` | What it is |
| --- | --- |
| `postgres`, `.postgres-password` | The database: messages, settings, the owner, and each channel's login, WhatsApp's too. |
| `nats` | JetStream, flushed to the disk every 10 seconds, 20 GB at most. |
| `media` | Received and sent files. |
| `home`, `packages`, `update` | Omni's own files. |

- **When a service ends,** the entrypoint stops all three and starts them again, after 1 second, then 2, up to 60. Nothing
  else in the guest would: Arca starts the entrypoint once.
- **A stop** ends Omni, then NATS, then PostgreSQL, inside the guest's 10 seconds. The guest must signal the entrypoint
  alone (`KillMode=mixed` in `crates/arca-fc-agent`), and the smoke test stops the image as that file says. After a power
  cut PostgreSQL repairs itself from its log, and events of the last 10 seconds that Omni had not yet stored are lost.
- **The log** says when Omni has no owner, without the token of the link that makes its reader the owner: every viewer of
  Arca can read the log.
- **Updates** come as a new image. Omni changes its database at the first start of a new version, and an older version may
  not read it. Omni's own update check is off, and so are its error reports to its makers (set `SENTRY_DSN` to have them).

`/health` turns 503 when Omni has work for its owner, such as old undelivered events, so the template checks
`/api/v2/info` instead: a start or an update must not fail for that.

The three upstream images are pinned by digest in the `Dockerfile`. To move Omni, take the digest of an image of
`ghcr.io/automagik-si/omni-api` (Omni builds one on request, not for each release) and run the smoke test:

```sh
docker build -t arca-omni-app images/omni-app
images/omni-app/smoke-test.sh arca-omni-app
```

The workflow `arca-omni-app-image.yml` runs it on each pull request that changes this directory or the guest agent's stop. On `dev` it also publishes
the image by commit, signs it, and writes its digest in the job summary.
