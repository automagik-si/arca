# A Void space in its own microVM

Runs one [Void](https://github.com/automagik-si/void) practice world as an Arca service in a Firecracker microVM, on a
private test Arca that exists only for that space. It does not use, change or need any other Arca on the machine, except
to copy the installed runtime in `/opt/arca-fc-runtime`.

```sh
sudo tools/void-space/root.sh install "$USER"     # once per machine
tools/void-space/space.py start --template <void>/deploy/arca/void-node.json --kernel <static void-kernel>
tools/void-space/space.py restart                 # a new microVM on the same data disk
tools/void-space/space.py remove
sudo tools/void-space/root.sh remove              # takes the root half away again
```

`start` prints the kernel's address, `http://void-space.localhost:7888`, and the file that holds its token. Build the
kernel with `cargo build --release --locked --target x86_64-unknown-linux-musl`.

Give an actor a login into the space, from the Void repository, with the two values `start` printed:

```sh
bun scripts/practice-space.mjs --dir <folder> --actor <id> \
  --kernel-url http://void-space.localhost:7888 --kernel-token-file <tokenFile>
```

Use the name, not `127.0.0.1`: Arca's router finds the space by the host name and answers 404 to an address.

| Part | What it does |
|---|---|
| `root.sh` | Gives the test Arca its own root helper settings, folders and jail users, and a sudo rule for the pool `void-space` only |
| `image.py` | Packs the kernel binary as a local OCI image. Nothing is pushed to a registry |
| `space.py` | Makes the test Arca, creates the service, and approves the cards with a throwaway owner passkey of that Arca |

**Why a separate helper setup.** When an Arca starts it runs the helper's `reconcile` with its own pools, and the helper
ends the machines of every other pool in the same settings. Two Arcas on one `/etc/arca/firecracker.json` would end each
other's machines.

**Who can reach the space.** Only this machine: Arca's router listens on loopback, the pool's rules drop connections from
elsewhere, and the kernel asks for its token on every path but `/health`. The space can call nothing: the one address its
rules allow is a documentation address where nothing answers.

**What stays.** The world is on the service's data disk and survives `restart`. `remove` deletes it with everything else.
