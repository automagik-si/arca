#!/usr/bin/env python3
"""One Void space in its own Firecracker microVM, on a private test Arca made for it and deleted with it.

    space.py start --template FILE --kernel BINARY   make the test Arca and the space, print how to reach it
    space.py restart                                 stop the microVM and boot a new one on the same data disk
    space.py status
    space.py remove                                  end the space and delete the test Arca

FILE is the Void repository's deploy/arca/void-node.json and BINARY a static void-kernel. `sudo root.sh install <user>`
comes first, once per machine.

The test Arca is separate from any other Arca on the machine: its own state folder, sockets, tokens, root helper settings
(see root.sh), network and jail users. Arca asks its owner to approve what this does, so the test Arca gets an owner
passkey made here in software. The key lives in the state folder, no other Arca knows it, and `remove` deletes it.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True  # leave no __pycache__ in the repository
import image

# The same three values as root.sh.
POOL = "void-space"
SUBNET = "10.219.0.0/28"
RANGE = 0
# A documentation address (RFC 5737): Arca wants one DNS server in the pool's allowlist, and a space calls nobody.
NOWHERE = "192.0.2.53"
# Classic sudo where Ubuntu keeps it beside sudo-rs: sudo-rs 0.2.13 now and then misses that its command ended and waits
# for ever, which stops the test Arca in the middle of a start. Both read the same sudo rule.
SUDO = "/usr/bin/sudo.ws" if os.path.exists("/usr/bin/sudo.ws") else "/usr/bin/sudo"
HELPER = [SUDO, "-n", os.environ.get("VOID_SPACE_HELPER", "/opt/arca-void-space/helper")]

ARCA = os.environ.get("ARCA_BIN", "/opt/arca-fc-runtime/arca")
HOME = Path(os.environ.get("VOID_SPACE_HOME", Path.home() / ".local/state/void-space"))
STATE = HOME / "state"
CONFIG = HOME / "node.json"
UNIT = os.environ.get("VOID_SPACE_UNIT", "void-space-arca")
KERNEL_PORT = 7888
HOST = "void-space.localhost"
URL = f"http://{HOST}:{KERNEL_PORT}"
NODE = "void-space-test"
# The owner passkey answers for a page that does not exist (RFC 2606): this Arca serves no approval page.
OWNER_SITE = "owner.void-space.invalid"
ORIGIN = f"https://{OWNER_SITE}"
SERVICE = "space"
# Arca's own project for services, and the file it keeps the template's void_node_token in.
PROJECT = "arcak-svc"
TOKEN_NAME = "void-node-token"


class Failed(Exception):
    pass


def run(args, **more):
    try:
        out = subprocess.run([str(a) for a in args], capture_output=True, text=True, **more)
    except subprocess.TimeoutExpired as error:
        raise Failed(f"no answer in {error.timeout:.0f} seconds from {' '.join(str(a) for a in args[:3])}") from None
    if out.returncode != 0:
        said = (out.stderr.strip() or out.stdout.strip())[-1500:]
        raise Failed(f"{Path(str(args[0])).name} {' '.join(str(a) for a in args[1:4])}: {said}")
    return out.stdout


def private(path: Path, text: str) -> None:
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        file.write(text)


def until(what: str, seconds: float, check):
    """Calls `check` until it gives something, and says what was awaited if it never does."""
    end, last = time.monotonic() + seconds, None
    while time.monotonic() < end:
        try:
            found = check()
            if found:
                return found
        except (Failed, OSError) as error:
            last = error
        time.sleep(0.2)
    raise Failed(f"{what} did not happen in {seconds:.0f} seconds" + (f": {last}" if last else ""))


# --- the test Arca's owner: a P-256 passkey in a file, answering as a browser's would


def unpadded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_owner() -> None:
    key = HOME / "owner.pem"
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key])
    key.chmod(0o600)
    public = subprocess.run(
        ["openssl", "ec", "-in", key, "-pubout", "-outform", "DER"], capture_output=True, check=True
    ).stdout
    credential = unpadded(secrets.token_bytes(20))
    private(HOME / "owner.credential", credential)
    private(
        HOME / "owner-passkeys",
        f'owner namespaces="arca-kernel-approve" rp="{OWNER_SITE}" origin="{ORIGIN}" alg="ES256" '
        f'cred="{credential}" key="{base64.b64encode(public).decode()}" throwaway-test-owner\n',
    )


def approval_of(card: dict) -> str:
    """The owner's answer to one waiting card: the statement Arca checks, and the passkey's signature over it."""

    def utc(seconds: float) -> str:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    now = int(time.time())
    statement = json.dumps(
        {
            "action": card["action"],
            "expiresAt": utc(now + 240),
            "host": NODE,
            "issuedAt": utc(now),
            "nonce": secrets.token_hex(16),
            "paramsDigest": card["argsDigest"],
            "target": card["id"],
        },
        separators=(",", ":"),
    )
    challenge = hashlib.sha256(b"arca-kernel-approval/v1\narca-kernel-approve\n" + statement.encode()).digest()
    client = json.dumps(
        {"type": "webauthn.get", "challenge": unpadded(challenge), "origin": ORIGIN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    # The relying party's hash, then the flags (user present 0x01, user verified 0x04) and a sign count of 0.
    data = hashlib.sha256(OWNER_SITE.encode()).digest() + bytes([0x05, 0, 0, 0, 0])
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(HOME / "owner.pem")],
        input=data + hashlib.sha256(client).digest(),
        capture_output=True,
        check=True,
    ).stdout
    proof = json.dumps(
        {
            "alg": "ES256",
            "authenticatorData": unpadded(data),
            "clientDataJSON": unpadded(client),
            "credentialId": (HOME / "owner.credential").read_text(),
            "kind": "webauthn",
            "signature": unpadded(signature),
            "v": 1,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return ".".join(base64.b64encode(part.encode()).decode() for part in (statement, proof))


# --- the test Arca


def call(verb: str, args: dict, seconds: float | None = None) -> dict:
    file = HOME / "call.json"
    private(file, json.dumps(args))
    try:
        command = [ARCA, "call", verb, "--config", CONFIG, "--token-file", HOME / "doctor.secret", "--args-file", file]
        out = run(command, timeout=seconds)
    finally:
        file.unlink()
    return json.loads(out)


def approved(action: str, args: dict) -> dict:
    card = call("action_propose", {"action": action, "args": args})
    return call("action_approve", {"plan": card["id"], "approval": approval_of(card)})["result"]


def write_config() -> None:
    pool = {
        "subnet": SUBNET,
        "uidRange": RANGE,
        "dns": [NOWHERE],
        "egress": [NOWHERE],
        "kernel": "vmlinux",
        "supervisor": "workload.ext4",
        "scratch": "empty.ext4",
        "helper": HELPER,
        "maxInstances": 1,
    }
    config = {
        "stateDir": str(STATE),
        "listen": {"unix": str(HOME / "arca.sock")},
        "tokens": {"hashDir": str(HOME / "tokens")},
        "kernel": {"droiddProjects": []},
        "approvalHost": NODE,
        "approval": {"trustOwnerKeysFrom": [str(HOME / "owner-passkeys")], "origins": [ORIGIN]},
        "update": {"automatic": False},
        "workloads": {
            "listen": f"127.0.0.1:{KERNEL_PORT}",
            "localOciDir": str(HOME / "image"),
            "app": {"name": POOL, "settings": pool},
        },
    }
    private(CONFIG, json.dumps(config, indent=2))


def serving() -> bool:
    return subprocess.run(["systemctl", "--user", "is-active", "--quiet", UNIT]).returncode == 0


def serve() -> None:
    run(
        ["systemd-run", "--user", "--quiet", "--collect", f"--unit={UNIT}"]
        + ["--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin", "--property=UMask=0077"]
        # A start that is still waiting for its space holds a stop back, and purge ends the microVM anyway.
        + ["--property=TimeoutStopSec=5"]
        + [ARCA, "serve", "--config", CONFIG]
    )

    def answers():
        if not serving():
            log = run(["journalctl", "--user", "-u", UNIT, "-n", "8", "--no-pager", "-o", "cat"])
            sys.exit(f"space.py: the test Arca stopped:\n{log}")
        return call("arca_status", {})

    until("the test Arca's first answer", 30, answers)


# --- the space


def token_file() -> Path:
    found = list((STATE / "secrets").glob(f"*/{TOKEN_NAME}"))
    if len(found) != 1:
        raise Failed(f"expected one {TOKEN_NAME}, found {len(found)}")
    return found[0]


def ask(path: str, token: str | None) -> tuple[int, dict]:
    request = urllib.request.Request(URL + path)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=5) as answer:
            return answer.status, json.load(answer)
    except urllib.error.HTTPError as error:
        return error.code, {}


def boot() -> None:
    # Two or three seconds when all is well. Arca waits many minutes for a kernel that ended, and does not say so.
    call("instance_start", {"project": PROJECT, "instance": SERVICE}, seconds=30)
    until("the space's health answer", 60, lambda: ask("/health", None)[0] == 200)
    if ask("/world", None)[0] not in (401, 403):
        raise Failed("the space answers /world without its token")
    status, node = ask("/node", token_file().read_text().strip())
    if status != 200 or node.get("mode") != "practice":
        raise Failed(f"the space is not in practice mode: /node answered {status}, mode {node.get('mode')!r}")


def describe() -> None:
    print(
        json.dumps(
            {
                "kernelUrl": URL,
                "tokenFile": str(token_file()),
                "state": call("service_status", {"name": SERVICE}).get("state"),
                "arca": {"unit": UNIT, "home": str(HOME)},
            },
            indent=2,
        )
    )


def start(options) -> None:
    if HOME.exists():
        sys.exit(f"space.py: {HOME} is already there: a space exists. Use status, restart or remove.")
    ready = subprocess.run([*HELPER, "store"], capture_output=True, text=True)
    if ready.returncode != 0:
        sys.exit("space.py: the root half is missing. Run once: sudo tools/void-space/root.sh install $USER")
    HOME.mkdir(parents=True, mode=0o700)
    try:
        for folder in (STATE, STATE / "templates", HOME / "tokens"):
            folder.mkdir(mode=0o700)
        template = json.loads(Path(options.template).read_text())
        template["digest"] = image.build(Path(options.kernel), HOME / "image")
        private(STATE / "templates" / f"{template['name']}.json", json.dumps(template, indent=2))
        make_owner()
        write_config()
        minted = ["token", "mint", "--scope", "doctor", "--id", "void-space", "--out", HOME / "doctor.secret"]
        run([ARCA, *minted, "--hash-dir", HOME / "tokens"])
        serve()
        approved("service_create", {"name": SERVICE, "template": template["name"]})
        approved("route_add", {"hostname": HOST, "instance": SERVICE, "port": template["ports"][0]})
        boot()
    except BaseException:
        if not options.keep:
            clear()
        raise
    describe()


def restart(_options) -> None:
    if not serving():
        serve()
    approved("instance_stop", {"project": PROJECT, "instance": SERVICE})
    boot()
    describe()


def status(_options) -> None:
    if not HOME.exists():
        print('{"state": null}')
    else:
        describe()


def clear() -> list[str]:
    """Ends whatever is there, in any state it was left in, and names what could not be taken away."""
    if serving():
        run(["systemctl", "--user", "stop", UNIT])
    run([*HELPER, "purge"])
    shutil.rmtree(HOME, ignore_errors=True)
    left = [str(HOME)] if HOME.exists() else []
    if json.loads(run([*HELPER, "list", POOL])):
        left.append("a microVM")
    tag = hashlib.sha256(POOL.encode()).hexdigest()[:7]
    left += [f"network device {tap}" for tap in os.listdir("/sys/class/net") if tap.startswith(f"fc{tag}")]
    left += [f"cgroup {name}" for name in cgroups() if name.startswith(f"{POOL}-")]
    return left


def cgroups() -> list[str]:
    try:
        return os.listdir("/sys/fs/cgroup/arca-fc")
    except FileNotFoundError:
        return []


def remove(_options) -> None:
    if not HOME.exists():
        print("There is no space.")
        return
    # The ordinary way first: the owner approves the removal, and Arca ends the microVM and deletes its disk.
    try:
        if not serving():
            serve()
        approved("service_remove", {"name": SERVICE})
        refused = None
    except Failed as error:
        refused = error
    left = clear()
    if left:
        sys.exit("space.py: left behind: " + ", ".join(left))
    if refused:
        sys.exit(f"space.py: everything is gone, but Arca's own removal failed and the root helper cleaned up: {refused}")
    print("Removed: the microVM, its disk, its network and the test Arca.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    made = commands.add_parser("start")
    made.add_argument("--template", required=True)
    made.add_argument("--kernel", required=True)
    made.add_argument("--keep", action="store_true", help="leave a failed start in place, to look at it")
    made.set_defaults(run=start)
    for name, command in (("restart", restart), ("status", status), ("remove", remove)):
        commands.add_parser(name).set_defaults(run=command)
    options = parser.parse_args()
    try:
        options.run(options)
    except Failed as error:
        sys.exit(f"space.py: {error}")


if __name__ == "__main__":
    main()
