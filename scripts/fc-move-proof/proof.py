#!/usr/bin/env python3
"""Move a guest that never stops writing between two disposable machines.

Each machine is a QEMU VM with nested KVM. The real root helper, jailer and
Firecracker run inside it, never on this host. Only the paired Link between the
helpers is replaced, by examples/move_rig.rs, so that the stream can be cut at
any frame. See README.md for what has to be in WORK.

usage: proof.py WORK [--only REGEX] [--memory-mib N] [--ballast-mib N] [--tsc]
"""
import argparse, base64, json, pathlib, re, shutil, socket, subprocess, sys, tempfile, time

DISKS = "/var/lib/arca-fc/store/.workspace-data"
HELPER = "/payload/arca-fc-helper"
CLOCK = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
PEER = {"a": "a" * 64, "b": "b" * 64}
HOLDS = [
    "HotStart", "Accepted", "RoundDone", "PreCopyDone", "ExtentHeader:2", "VmState", "Ready",
    "Attempt", "Proof:ready", "Proof:activate", "Proof:resumed", "Proof:retired_ack",
]
CUTS = ["link", "source-helper", "target-helper", "source-host", "target-host"]


def run(*words):
    subprocess.run([str(word) for word in words], check=True)


class Machine:
    def __init__(self, name, number, options, scratch):
        self.name, self.dir, self.buffer = name, scratch / name, b""
        self.tsc, work = options.tsc, options.work
        self.dir.mkdir()
        payload = self.dir / "payload.img"
        run("mke2fs", "-q", "-t", "ext4", "-d", work / "payload", payload, "300M")
        run("qemu-img", "create", "-q", "-f", "qcow2", "-b", (work / "base.qcow2").resolve(),
            "-F", "qcow2", self.dir / "system.qcow2")
        # Sparse, and big enough for a few guests, their memory and their copies.
        run("truncate", "-s", "16G", self.dir / "data.img")
        run("mke2fs", "-q", "-t", "ext4", self.dir / "data.img")
        shutil.copy(work / "OVMF_VARS.fd", self.dir / "vars.fd")
        unit = f"""[Unit]
Description=proof
After=multi-user.target
[Service]
Environment=HOST_NUMBER={number}
KillMode=process
ExecStart=/bin/sh -c 'mkdir -p /payload && {{ mountpoint -q /payload || mount -o ro /dev/disk/by-id/virtio-payload /payload; }} && exec sh /payload/node.sh'
"""
        nothing = "[Service]\nExecStart=\nExecStart=/bin/true\n"
        credentials = {
            "systemd.extra-unit.proof.service": unit,
            "systemd.unit-dropin.multi-user.target": "[Unit]\nWants=proof.service\n",
            "systemd.unit-dropin.systemd-firstboot.service": nothing,
        }
        link = f"stream,id=link,server={'on' if number == 1 else 'off'},addr.type=unix,addr.path={scratch}/link.sock"
        words = [
            "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host,+invtsc", "-smp", "4", "-m", "4G",
            "-display", "none", "-monitor", f"unix:{self.dir}/monitor,server,nowait",
            "-serial", f"file:{self.dir}/serial.log",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={(work / 'OVMF_CODE.fd').resolve()}",
            "-drive", f"if=pflash,unit=1,format=raw,file={self.dir}/vars.fd",
            "-drive", f"if=virtio,format=qcow2,file={self.dir}/system.qcow2,cache=writeback",
            "-drive", f"if=none,id=p,format=raw,readonly=on,file={payload}",
            "-device", "virtio-blk-pci,drive=p,serial=payload",
            "-drive", f"if=none,id=d,format=raw,file={self.dir}/data.img,cache=writeback,discard=unmap",
            "-device", "virtio-blk-pci,drive=d,serial=data",
            "-chardev", f"socket,id=proof,path={self.dir}/proof,server=on,wait=off",
            "-device", "virtio-serial-pci", "-device", "virtserialport,chardev=proof,name=proof",
            "-netdev", link, "-device", f"virtio-net-pci,netdev=link,mac=52:54:00:00:00:0{number}",
        ]
        for key, text in credentials.items():
            value = base64.b64encode(text.encode()).decode()
            words += ["-smbios", f"type=11,value=io.systemd.credential.binary:{key}={value}"]
        self.process = subprocess.Popen(words)
        self.port = self.connect("proof")

    def connect(self, name):
        for _ in range(100):
            try:
                port = socket.socket(socket.AF_UNIX)
                port.connect(str(self.dir / name))
                return port
            except OSError:
                time.sleep(0.1)
        raise SystemExit(f"{self.name}: no {name} socket")

    def line(self, limit):
        self.port.settimeout(limit)
        while b"\n" not in self.buffer:
            self.buffer += self.port.recv(1 << 20)
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode().strip("\0")

    def ready(self, limit=180):
        while not self.line(limit).startswith("READY"):
            pass
        if self.tsc:
            self.sh(f"echo tsc > {CLOCK} && grep -qx tsc {CLOCK}")

    def run(self, script, limit=60):
        self.port.sendall(base64.b64encode(script.encode()) + b"\n")
        code, _, body = self.line(limit).partition(" ")
        return int(code), base64.b64decode(body).decode(errors="replace")

    def sh(self, script, limit=60, check=True):
        code, text = self.run(script, limit)
        if check and code:
            raise RuntimeError(f"{self.name}: {script[:200]}\nexit {code}: {text[-1500:]}")
        return text

    def power_cut(self):
        """Reset the machine. Its page cache and every process are gone."""
        monitor = self.connect("monitor")
        monitor.sendall(b"system_reset\n")
        time.sleep(0.3)
        monitor.close()
        self.buffer = b""

    def stop(self):
        self.process.kill()
        self.process.wait()


class Guest:
    def __init__(self, number, options):
        self.id = f"svc_{number:032x}"
        self.jail = "ws-" + self.id[4:]
        self.address = f"10.98.0.{number % 200 + 2}"
        self.network = json.dumps({"address": self.address, "dns": "169.254.1.1", "standalone": True,
                                   "ingress": [], "egress": []})
        self.options = options
        self.seen = {}  # record number -> set of (host, guest boot)
        self.times = []

    def helper(self, host, *words, **options):
        quoted = " ".join("'" + word + "'" for word in words)
        return host.sh(f"{HELPER} workspace {quoted}", **options)

    def create(self, host):
        image = f"{self.id[4:]}.ext4"
        host.sh(f"""set -e; cd /var/lib/arca-fc/store/.vm-imports
cp --sparse=always /payload/guest.ext4 {image}; mkdir -p /run/guest; mount -o loop {image} /run/guest
echo {self.address} > /run/guest/etc/address
head -c {self.options.ballast_mib}M /dev/urandom > /run/guest/etc/ballast
umount /run/guest; chmod 0600 {image}""", limit=120)
        size = host.sh(f"stat -c %s /var/lib/arca-fc/store/.vm-imports/{image}").strip()
        self.helper(host, "adopt-image", self.id, image, size)
        host.sh(f"rm /var/lib/arca-fc/store/.vm-imports/{image}")
        self.boot(host)

    def boot(self, host):
        """A cold boot, as arca does it: clean the old jail, then start."""
        self.helper(host, "clean", self.id, "local")
        mib = self.options.memory_mib
        root = json.loads(self.helper(host, "boot-imported", self.id, "vmlinux", self.network, str(mib)))["root"]
        tap = host.sh(f"ip -4 -o route show {self.address}/32").split()[2]
        calls = [
            ("/machine-config", {"vcpu_count": 2, "mem_size_mib": mib, "smt": False, "track_dirty_pages": True}),
            ("/boot-source", {"kernel_image_path": "vmlinux", "boot_args": "console=ttyS0 reboot=k panic=1 pci=off nomodule root=/dev/vda rw quiet init=/init"}),
            ("/drives/rootfs", {"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": True, "is_read_only": False, "cache_type": "Writeback"}),
            ("/network-interfaces/eth0", {"iface_id": "eth0", "host_dev_name": tap, "guest_mac": "06:00:0a:d9:00:02"}),
            ("/vsock", {"guest_cid": 3, "uds_path": "v.sock"}),
            ("/entropy", {}),
            ("/actions", {"action_type": "InstanceStart"}),
        ]
        host.sh("set -e\n" + "\n".join(
            f"/payload/move_rig api {root} PUT {path} '{json.dumps(body)}'" for path, body in calls))

    def state(self, host):
        text = host.sh(f"/payload/move_rig api /var/lib/arca-fc/jails/firecracker/{self.jail}/root GET /", limit=30, check=False)
        found = re.search(r'"state":\s*"([^"]+)"', text)
        return found.group(1) if found else "none"

    def log(self, host):
        """Collect this host's confirmed records. A log only ever grows."""
        text = host.sh(f"cat {DISKS}/{self.id}.console 2>/dev/null; true")
        if "WRITE FAILED" in text:
            raise AssertionError("the guest could not write")
        rows = re.findall(r"^REC (\d+) (\w+) (\d+) ([\d.]+) ([01-])\r?$", text, re.M)
        for number, boot, *_ in rows:
            self.seen.setdefault(int(number), set()).add((host.name, boot))
        return [(int(n), boot, int(wall), float(up), net) for n, boot, wall, up, net in rows]

    def last(self):
        return max(self.seen, default=0)

    def grows(self, host, limit=60, more=5):
        """The guest confirms new writes on this host."""
        start, until = self.last(), time.time() + limit
        while time.time() < until:
            rows = self.log(host)
            if rows and rows[-1][0] >= start + more:
                return rows
            time.sleep(0.3)
        raise AssertionError(f"the guest does not write on {host.name} (state {self.state(host)})")

    def move(self, source, target, hold="none"):
        self.helper(target, "hot-prepare", self.id, PEER[source.name], self.network, "-")
        self.connect(source, target, hold, "hot-send")

    def connect(self, source, target, hold, verb):
        target.sh(f"""rm -f /run/proof/listen
setsid /payload/move_rig listen 0.0.0.0:7000 {HELPER} workspace hot-receive {self.id} {PEER[source.name]} </dev/null >/run/proof/listen 2>/run/proof/listen.err &
for i in $(seq 100); do grep -q LISTENING /run/proof/listen 2>/dev/null && exit 0; sleep 0.05; done; exit 1""")
        address = "10.99.0.1" if target.name == "a" else "10.99.0.2"
        source.sh(f"""rm -f /run/proof/relay
setsid /payload/move_rig relay {address}:7000 {hold} {HELPER} workspace {verb} {self.id} {PEER[target.name]} </dev/null >/run/proof/relay 2>/run/proof/relay.err &""")

    def relay(self, source, limit=180):
        """What the source's side printed: held at a frame, or its result."""
        until = time.time() + limit
        while time.time() < until:
            text = source.sh("cat /run/proof/relay 2>/dev/null; true")
            if "HELD" in text:
                return "held", None
            found = re.search(r'^\{.*"result":(\{.*\})\}$', text, re.M)
            if found:
                return "result", json.loads(found.group(1))
            if "exit" in text or "signal" in text:
                break
            time.sleep(0.1)
        return "lost", source.sh("cat /run/proof/relay /run/proof/relay.err; true")

    def settle(self, source, target):
        self.connect(source, target, "none", "hot-settle")
        kind, result = self.relay(source, 60)
        if kind != "result":
            raise AssertionError(f"settle: {kind} {result}")
        return result

    def end(self, source, target):
        """Stop everywhere, check the one disk that counts, and clean up."""
        owner = [host for host in (source, target) if self.state(host) == "Running"]
        if len(owner) != 1:
            raise AssertionError(f"{len(owner)} copies run")
        self.log(owner[0])
        for host in (source, target):
            self.helper(host, "kill", self.id, check=False)
            self.helper(host, "wait", self.id, check=False)
        self.log(owner[0])
        self.helper(owner[0], "clean", self.id, "local")
        disk = f"{DISKS}/ws-{self.id}.img"
        records = owner[0].sh(f"set -e; mkdir -p /run/guest; mount -o loop {disk} /run/guest; cat /run/guest/records; umount /run/guest").split()
        if records[: self.last()] != [str(n) for n in range(1, self.last() + 1)]:
            raise AssertionError(f"confirmed writes are missing: {self.last()} confirmed, {len(records)} on disk")
        twice = [n for n, where in self.seen.items() if len(where) > 1]
        if twice:
            raise AssertionError(f"records {twice[:5]} were confirmed twice: {self.seen[twice[0]]}")
        other = target if owner[0] is source else source
        if owner[0] is target:
            # The move ended there, so the source's old copy may go now.
            self.helper(source, "hot-finish", self.id)
        # What stays are the small records that keep an old copy from running.
        left = other.sh(f"ls -d /var/lib/arca-fc/jails/firecracker/{self.jail}; find {DISKS} -name '*{self.id}*' -size +64k; true 2>/dev/null")
        left = "\n".join(line for line in left.splitlines() if "No such file" not in line and ".console" not in line)
        if left.strip():
            raise AssertionError(f"{other.name} kept: {left}")
        self.helper(owner[0], "remove", self.id, "local")
        for host in (source, target):
            host.sh(f"rm -f {DISKS}/{self.id}.console")
        return len(records)


def plain(a, b, guest):
    """Move there and back, and report what the guest and the owner see."""
    guest.create(a)
    guest.grows(a, more=100)
    for source, target in ((a, b), (b, a)):
        guest.move(source, target)
        kind, result = guest.relay(source)
        if kind != "result" or "Ok" not in result:
            raise AssertionError(f"{kind}: {result}")
        receipt = result["Ok"]
        rows = guest.grows(target, more=50)
        if guest.state(source) != "none":
            raise AssertionError("the source still has a guest")
        cut_off = [row[3] for row in rows if row[4] != "1"]
        offline = round(cut_off[-1] - rows[0][3], 2) if cut_off else 0
        now = int(target.sh("date +%s"))
        behind = now - rows[-1][2]
        if guest.options.tsc and abs(behind) > 1:
            raise AssertionError(f"the guest's clock is {behind} seconds behind")
        print(json.dumps({
            "move": f"{source.name}->{target.name}",
            "pauses_ms": [receipt["initial_snapshot_pause_ms"], receipt["switchover_pause_ms"]],
            "total_ms": receipt["total_ms"], "memory_sent": receipt["memory_bytes"], "disk_sent": receipt["disk_bytes"],
            "same_boot": len({boot for where in guest.seen.values() for _, boot in where}) == 1,
            "clock_behind_s": behind, "network_after_s": offline,
        }), flush=True)
        guest.helper(source, "hot-finish", guest.id)
    # end() expects a finished copy on the other side only after a one-way move.
    return a, b


def refused(a, b, guest):
    """What must be refused in clear words while the guest goes on."""
    guest.create(a)
    guest.grows(a)
    guest.connect(a, b, "none", "hot-send")
    kind, result = guest.relay(a)
    assert kind == "result" and "not approved" in result["Err"]["cause"], result
    guest.helper(b, "hot-prepare", guest.id, PEER["a"], guest.network, "-")
    b.sh("date -s '+90 seconds'")
    guest.connect(a, b, "none", "hot-send")
    kind, result = guest.relay(a)
    b.sh("date -s '-90 seconds'")
    assert kind == "result" and "clocks" in result["Err"]["cause"], result
    print(json.dumps({"refused": result["Err"]["cause"]}), flush=True)
    guest.grows(a)


def cut(a, b, guest, hold, how):
    guest.create(a)
    guest.grows(a, more=20)
    guest.move(a, b, hold)
    kind, result = guest.relay(a)
    if kind != "held":
        raise AssertionError(f"never reached {hold}: {kind} {result}")
    # Read both logs before a reset can lose their tail.
    guest.log(a), guest.log(b)
    host, other = (a, b) if how.startswith("source") else (b, a)
    if how.endswith("helper"):
        host.sh("pkill -KILL -f 'arca-fc-helper workspace hot-'", check=False)
    elif how.endswith("host"):
        host.power_cut()
        host.ready()
    # A lost peer looks like a closed stream to the other side.
    for each in (host, other):
        each.sh("pkill -KILL move_rig", check=False)
    for _ in range(40):
        states = [guest.state(a), guest.state(b)]
        if states.count("Running") > 1:
            raise AssertionError("two copies run")
        busy = [host for host in (a, b) if host.sh("pgrep -f 'workspace hot-'; true").strip()]
        if not busy:
            break
        time.sleep(0.5)
    outcome = "source went on by itself"
    if guest.state(a) != "Running" or guest.state(b) == "Running":
        answer = guest.settle(a, b)
        if "Err" in answer and "start it there" in answer["Err"]:
            # The target owns the guest and lost power. Its owner starts it.
            guest.boot(b)
            guest.grows(b)
            answer = guest.settle(a, b)
        if "Err" in answer and "no move to settle" in answer["Err"] and how == "source-host":
            guest.boot(a)
            outcome = "source booted again, no move was open"
        elif "Err" in answer:
            raise AssertionError(f"settle: {answer}")
        else:
            outcome = "settled: " + ("moved" if answer["Ok"]["moved"] else "returned")
            if answer["Ok"]["source_state"] == "stopped" and not answer["Ok"]["moved"]:
                guest.boot(a)
    if guest.state(b) == "Running":
        guest.grows(b)
        return outcome
    guest.grows(a)
    # Whatever the cut left behind must not stand in the way of the next try.
    guest.move(a, b)
    kind, result = guest.relay(a)
    if kind != "result" or "Ok" not in result:
        raise AssertionError(f"the next try after '{outcome}': {kind} {result}")
    guest.grows(b)
    return f"{outcome}, then moved"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=pathlib.Path)
    parser.add_argument("--only", default="")
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--ballast-mib", type=int, default=8)
    parser.add_argument("--tsc", action="store_true", help="keep time with the CPU's counter, as a real host does")
    parser.add_argument("--keep", action="store_true")
    options = parser.parse_args()
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="run.", dir=options.work))
    print(f"scratch {scratch}", flush=True)
    failures, number = [], 0
    a = Machine("a", 1, options, scratch)
    b = Machine("b", 2, options, scratch)
    try:
        a.ready(), b.ready()
        cases = [("plain", plain), ("refused", refused)]
        cases += [(f"{hold}/{how}", (hold, how)) for hold in HOLDS for how in CUTS]
        for name, case in cases:
            if options.only and not re.search(options.only, name):
                continue
            number += 1
            guest, started = Guest(number, options), time.time()
            try:
                if callable(case):
                    outcome = "ok"
                    case(a, b, guest)
                else:
                    outcome = cut(a, b, guest, *case)
                records = guest.end(a, b)
                print(f"PASS {name}: {outcome}, {records} records, {time.time() - started:.0f}s", flush=True)
            except (AssertionError, RuntimeError, OSError) as error:
                failures.append(name)
                print(f"FAIL {name}: {error}", flush=True)
                if not isinstance(error, TimeoutError):
                    for host in (a, b):
                        print(host.sh("tail -c 700 /run/proof/listen* /run/proof/relay* 2>/dev/null; true", check=False), flush=True)
                if options.keep:
                    break
                # The next case starts on machines that forgot this one's processes.
                for host in (a, b):
                    host.power_cut()
                    host.ready()
    finally:
        a.stop(), b.stop()
    print(f"{number - len(failures)} of {number} passed", flush=True)
    sys.exit(bool(failures))


main()
