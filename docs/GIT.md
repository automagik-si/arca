# Landing changes without a hosting site

`arca git` keeps a repository's main branch on your own machine and is the only thing that moves it. An agent or a person sends
a change; the Lander merges it, tests the merged result, and moves the branch with a signed receipt. A hosting site can still
hold a copy, but nothing depends on it.

**Status: first version.** One program, one machine, one user account. Read [What it does not do](#what-it-does-not-do) first.

## What happens to a change

1. `alex-serve land` sends a git bundle (contract `alex.land.v1`). Git checks every object of it in a separate, temporary
   repository. Nothing of a refused change enters the real one.
2. The Lander merges the change with the branch as it is now. A conflict goes back with the files and their three versions.
3. It reads the policy, `.arca/land.json`, from the **branch**, never from the change. A change cannot loosen its own checks.
4. It runs every check on the **merged** result, in a sealed box (bubblewrap): no network, no home folder, no other processes.
   Only the `prepare` steps have a network, to fetch dependencies.
5. If the change touches a protected path, it waits for a person: `arca git approve <repo> <id>`. The approval covers exactly
   that patch.
6. It writes one commit and a signed receipt, and moves the branch, the ledger (`refs/arca/ledger`) and the change's own ref in
   one step, only if the branch is still where the tests started.
7. It pushes the copies you named and runs your `after_land` command. If either fails, the landing stands and
   `arca git verify` shows the problem.

One change lands at a time per repository. Sending the same change id again returns the first answer.

## Set it up

You need Linux with bubblewrap (`bwrap`), git 2.45 or later, `arca`, and `alex-serve` from an Alex release to send changes. `arca git`
needs no Arca node: no config, no token of one, no Incus.

```bash
arca git init myrepo --from https://example.org/me/myrepo.git --branch dev
arca git token myrepo --out ~/.local/state/arca-git/myrepo.token
arca git serve          # http://127.0.0.1:7790; run it as a user service
```

After an Arca update, restart `arca git serve`. A landing in progress is finished first.

The repository needs `.arca/land.json` on the branch before its first landing:

```json
{
  "toolchain": "rustc --version",
  "prepare": [{ "name": "fetch", "run": "cargo fetch --locked" }],
  "checks": [{ "name": "test", "run": "cargo test --locked", "timeout_s": 900 }],
  "keep": ["target"],
  "protected": ["scripts/release.sh"]
}
```

- `keep` names the untracked folders that stay between runs. They, and `/cache`, are deleted after a run that did not land, so
  a refused change cannot leave anything for the next one.
- `protected` paths need a person. `.arca/` always does.
- `toolchain` prints versions. A result is reused only for the same tree, policy and versions.

The host's own settings are in `~/.local/state/arca-git/repos/<repo>.json`. A change cannot reach them.

| Setting | What it is |
|---|---|
| `expose` | host folders that the box may read, for toolchains outside `/usr` |
| `path` | the box's `PATH` |
| `work_dir` | where checkouts and build output go |
| `base` | the repository to get updates from: `url` and `branch` |
| `backups` | copies to push after each landing: `url`, and optionally `refspecs` and `credential_helper` |
| `after_land` | a command to run once after each landing, in order, with `ARCA_LAND_BASE` and `ARCA_LAND_COMMIT` set |

Send a change from any clone:

```bash
alex-serve land --repo myrepo --base arca/dev --endpoint http://127.0.0.1:7790 --token-file ~/.local/state/arca-git/myrepo.token
```

## Arca's own checks

Arca's `.arca/land.json` runs what its CI runs, except two release builds: the aarch64 one, and the static root
helper of Firecracker microVMs. The host needs:

- the Rust toolchain that `rust-toolchain.toml` names, in `expose` and first in `path`, followed by `/usr/sbin`;
- the packages `busybox-static`, `e2fsprogs`, `fdisk`, `attr`, `jq`, `rsync`, `python3`, `openssl`, `nftables` and a C compiler;
- the libraries of Playwright's Chromium: `npx playwright install-deps chromium` in `packages/arca-ui` installs them;
- a `work_dir` on ext4 or tmpfs. On ZFS, tests that count a sparse file's empty parts fail.

**On Ubuntu 26.04 the checks do not pass yet.** Its AppArmor profile for `bwrap` refuses to start a program that exists only in
memory, which is how Arca starts a verified plugin. The plugin tests fail there with `Permission denied`.

A change to a file that only decides how these checks run, such as `.cargo/`, waits for a person. A change to a test does not: the
checks prove what the tests ask, so read those changes yourself.

Run `arca-git`'s own sandbox tests outside the box too, on the machine that will do the landing. Inside it they prove less: where
the box cannot open another box, they skip themselves and still count as passed, and where it can, the outer box already hides
some of what they look for. Outside, a sandbox that does not work is a failure:
`ARCA_REQUIRE_BWRAP=1 cargo nextest run -p arca-git`.

## Check it

`arca git verify <repo>` walks from the branch back to the import. Every commit must have a receipt signed by this Lander, in an
unbroken chain. It fails if anything else moved the branch.

## Copy a repository and get its updates

A copy is yours: you change it, and `arca git` offers you what is new in the original, its *base*.

```bash
arca git init mine --from https://example.org/them/theirs.git --follow
```

Once a day, and when you run `arca git update mine`, the Lander fetches the base. If there is something new, it merges it with your
branch and runs **your** checks on the result. Then it waits: nothing from the base lands without a person.

```bash
arca git waiting mine          # what is offered
arca git approve mine <id>     # take it; needs a terminal
arca git refuse mine <id>      # leave it
```

- An update brings everything that is new in the base, not single commits. A refused update is not offered again, but the next
  one holds its changes too. To drop a part, take the update and revert that part.
- When the base does not answer, your own changes still land. A change that could be the base's waits for you.
- An update is a merge, so the next one brings only what is new.
- When an update and your own changes touch the same lines, or a check fails, nothing changes. To take it anyway, fetch and merge
  `refs/base/branch` from the Lander's repository in a clone, fix it, commit and land that. It still waits for a person.
- For a repository you already have, set `"base": { "url": "...", "branch": "dev" }` in its settings.

## Keep a second copy

Without a hosting site, a copy on another machine is what saves you when this one is lost. Make a bare repository there, copy
`lander.pub` beside it, and add it to `backups` with the receipts:

```json
{ "url": "ssh://me@other-machine/home/me/copies/myrepo.git",
  "refspecs": ["refs/heads/dev:refs/heads/dev", "refs/arca/*:refs/arca/*"] }
```

Each landing then goes there too. `arca git verify` says when a copy is behind; the next landing sends everything it missed.

If the machine is lost, run `arca git init` on another one with `--from` the copy. The new Lander has its own key and starts its
own ledger. The old receipts stay in the copy, and `lander.pub` is enough to check them.

## What it does not do

- **It does not stop a program that runs as you.** The key, the settings and the repository belong to your user account. Such a
  program can change them. It protects against mistakes, not against a hostile agent. For that, run the Lander as another user or
  on another machine.
- **Approval is a typed word at a terminal**, not a passkey. A program that runs as you can type it.
- **It does not check who made an update.** It takes what the base's URL serves, tests it, and shows it to you.
- **The box shares the host's kernel.** It is not a virtual machine.
- **It listens on this machine only.** There is no TLS.
- **It makes no tags.** `init` imports those that exist, and the checks see them. Fetch or push later ones into the Lander's
  repository yourself.
- **A copy holds only the branch**, unless you ask for the receipts too: see [Keep a second copy](#keep-a-second-copy).
- **Issues, reviews and releases** are not part of it.
