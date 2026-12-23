"""Two disposable machines, each a node without Incus, paired over Arca Link.

Each machine is a QEMU VM with nested KVM. The real daemon, Link, root helper,
jailer and Firecracker run inside it, never on this host.
"""
import base64, concurrent.futures, itertools, json, pathlib, shlex, shutil, socket, subprocess, threading, time

import owner

ENGINE = "/var/lib/arca-engine"
CONFIG = "/etc/arca/node.json"
# A token may propose 30 actions in ten minutes, and a round of cuts needs more. The first one is the node's only admin.
TOKENS = [f"/var/lib/arca/proof-{number}.token" for number in range(4)]
RANGES = {"a": "10.219.0.0/24", "b": "10.217.0.0/24"}
TOOLS = ["tenant_create", "tenant_list", "service_create", "service_list", "service_remove", "instance_start",
         "instance_stop", "action_propose", "action_approve", "instance_move_plan", "instance_move_status"]


class Refused(Exception):
    """Arca said no. The words are its own."""
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


class Gone(Exception):
    """The machine was reset while it worked on this."""


def node_config(name, limits):
    """The settings of a node with tenants and virtual machine workspaces."""
    other = "b" if name == "a" else "a"
    app = {
        "subnet": {"a": "10.218.0.0/24", "b": "10.218.1.0/24"}[name], "uidRange": 21, "dns": ["192.0.2.53"], "egress": ["192.0.2.53"],
        "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4", "helper": ["/usr/local/bin/helper-gate"], "maxInstances": 4,
    }
    return {
        "stateDir": "/var/lib/arca", "identityPhones": [], "approvalOrigin": owner.ORIGIN, "approvalHost": f"node-{name}",
        "approval": {"pages": [owner.ORIGIN]},
        "listen": {"unix": "/run/arca/arca.sock"}, "tokens": {"hashDir": "/var/lib/arca/tokens"},
        "link": {"name": f"node-{name}", "port": 7000, "peers": {f"node-{other}": [f"10.99.0.{2 if name == 'a' else 1}:7000"]}},
        "kernel": {
            "projects": [], "scratch": False, "droiddProjects": [], "reservedCidrs": [], "serviceCidr": RANGES[name],
            "workspaceMicrovm": {"rootfs": "workload.ext4"},
            "tenants": {
                "createRate": {"count": 1000, "perSeconds": 60}, "maxTenants": 30, "capacity": limits,
                "defaultCaps": {"instances": 4, "containers": 0, "virtualMachines": 4, "cpu": 4, "memory": "2GiB", "disk": "8GiB"},
            },
        },
        "workloads": {"listen": "127.0.0.1:8088", "app": {"name": "apps", "settings": app}},
    }


class Node:
    def __init__(self, name, folder: pathlib.Path, work: pathlib.Path, memory):
        self.name, self.dir = name, folder / name
        self.number = 1 if name == "a" else 2
        self.answers, self.numbers, self.proposals, self.sending = {}, itertools.count(1), itertools.count(), threading.Lock()
        self.boots, self.booted = 0, threading.Condition()
        self.events, self.pulled, self.pulling = [], 0, threading.Lock()
        self.dir.mkdir()
        self.start(folder, work, memory)

    def start(self, folder, work, memory):
        def tool(*words):
            subprocess.run([str(word) for word in words], check=True, stdout=subprocess.DEVNULL)

        tool("qemu-img", "create", "-q", "-f", "qcow2", "-b", (work / "base.qcow2").resolve(), "-F", "qcow2", self.dir / "system.qcow2")
        # Sparse. XFS shares blocks between copies, as the engine volume of a real node does.
        tool("truncate", "-s", "200G", self.dir / "data.img")
        tool("mkfs.xfs", "-q", self.dir / "data.img")
        shutil.copy(work / "OVMF_VARS.fd", self.dir / "vars.fd")
        unit = f"""[Unit]
Description=proof
After=multi-user.target
[Service]
Environment=NODE_NUMBER={self.number}
KillMode=process
ExecStart=/bin/sh -c 'mkdir -p /payload && {{ mountpoint -q /payload || mount -o ro /dev/disk/by-id/virtio-payload /payload; }} && exec sh /payload/node/setup.sh'
"""
        credentials = {
            "systemd.extra-unit.proof.service": unit,
            "systemd.unit-dropin.multi-user.target": "[Unit]\nWants=proof.service\n",
            "systemd.unit-dropin.systemd-firstboot.service": "[Service]\nExecStart=\nExecStart=/bin/true\n",
        }
        words = [
            "setpriv", "--pdeathsig", "KILL", "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host,+invtsc", "-smp", "6", "-m", memory,
            "-display", "none", "-monitor", f"unix:{self.dir}/monitor,server,nowait", "-serial", f"file:{self.dir}/serial.log",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={(work / 'OVMF_CODE.fd').resolve()}",
            "-drive", f"if=pflash,unit=1,format=raw,file={self.dir}/vars.fd",
            "-drive", f"if=virtio,format=qcow2,file={self.dir}/system.qcow2,cache=writeback",
            "-drive", f"if=none,id=p,format=raw,readonly=on,file={work / 'payload.img'}", "-device", "virtio-blk-pci,drive=p,serial=payload",
            "-drive", f"if=none,id=d,format=raw,file={self.dir}/data.img,cache=writeback,discard=unmap", "-device", "virtio-blk-pci,drive=d,serial=data",
            "-chardev", f"socket,id=proof,path={self.dir}/proof,server=on,wait=off",
            "-device", "virtio-serial-pci", "-device", "virtserialport,chardev=proof,name=proof",
            "-netdev", f"stream,id=link,server={'on' if self.number == 1 else 'off'},addr.type=unix,addr.path={folder}/link",
            "-device", f"virtio-net-pci,netdev=link,mac=52:54:00:00:00:0{self.number}",
        ]
        for key, text in credentials.items():
            words += ["-smbios", f"type=11,value=io.systemd.credential.binary:{key}={base64.b64encode(text.encode()).decode()}"]
        self.process = subprocess.Popen(words)
        self.port = self.connect("proof")
        threading.Thread(target=self.read, daemon=True).start()

    def connect(self, name):
        until = time.time() + 20
        while True:
            try:
                port = socket.socket(socket.AF_UNIX)
                port.connect(str(self.dir / name))
                return port
            except OSError:
                if time.time() > until:
                    raise
                time.sleep(0.1)

    def receive(self):
        try:
            return self.port.recv(1 << 20)
        except OSError:
            return b""  # The machine was stopped.

    def read(self):
        """Hand each answer to whoever waits for it. A new boot ends the waits of the one before."""
        buffer = b""
        while data := self.receive():
            *lines, buffer = (buffer + data).split(b"\n")
            for line in lines:
                words = line.decode(errors="replace").strip("\0").split(" ")
                if words[0].endswith("READY"):
                    for number in list(self.answers):
                        if waits := self.answers.pop(number, None):
                            waits.set_exception(Gone(self.name))
                    with self.booted:
                        self.boots += 1
                        self.booted.notify_all()
                elif waits := self.answers.pop(words[0], None):
                    waits.set_result((int(words[1]), base64.b64decode(words[2]).decode(errors="replace")))

    def wait_boot(self, boot, limit=180):
        with self.booted:
            if not self.booted.wait_for(lambda: self.boots >= boot, limit):
                raise TimeoutError(f"{self.name} did not come up; see {self.dir}/serial.log")
        self.sync_clock()

    def sync_clock(self):
        before = time.time()
        there = float(self.sh("date +%s.%N"))
        self.offset = (before + time.time()) / 2 - there

    def run(self, script, limit=60):
        number, waits = str(next(self.numbers)), concurrent.futures.Future()
        self.answers[number] = waits
        with self.sending:
            self.port.sendall(f"{number} {base64.b64encode(script.encode()).decode()}\n".encode())
        try:
            return waits.result(limit)
        except concurrent.futures.TimeoutError:
            self.answers.pop(number, None)
            raise TimeoutError(f"{self.name}: no answer in {limit} s: {script[:200]}") from None

    def sh(self, script, limit=60):
        code, text = self.run(script, limit)
        if code:
            raise RuntimeError(f"{self.name}: {script[:300]}\nexit {code}: {text[-1500:]}")
        return text

    def put(self, path, text, who="arca", mode="0600"):
        data = base64.b64encode(text.encode()).decode()
        self.sh(f"umask 077; echo {data} | base64 -d > {path}.new && chown {who}: {path}.new && chmod {mode} {path}.new && mv -f {path}.new {path}")

    def arca(self, *words, limit=60):
        return self.sh("runuser -u arca -- /usr/local/bin/arca " + " ".join(shlex.quote(word) for word in words), limit)

    def call(self, verb, limit=120, **args):
        """One call of a verb, as any client makes it."""
        number = next(self.numbers)
        file, token = f"/run/proof/args-{number}", TOKENS[next(self.proposals) % len(TOKENS) if verb == "action_propose" else 0]
        self.put(file, json.dumps(args))
        code, text = self.run(f"runuser -u arca -- /usr/local/bin/arca call {verb} --config {CONFIG} --token-file {token} "
                              f"--args-file {file}; code=$?; rm -f {file}; exit $code", limit)
        return read_answer(verb, code, text)

    def helper(self, *words, limit=60):
        return self.sh("/usr/local/sbin/arca-fc-helper workspace " + " ".join(shlex.quote(str(word)) for word in words), limit)

    def configure(self, limits, person):
        self.put(CONFIG, json.dumps(node_config(self.name, limits)), "root", "0644")
        self.put("/var/lib/arca/owner-passkeys", person.line + "\n")
        for number, token in enumerate(TOKENS):
            self.arca("token", "mint", "--scope", "operator" if number else "admin", "--tools", ",".join(TOOLS), "--id", f"proof-{number}", "--out", token, "--config", CONFIG)
        self.sh("systemctl enable --quiet arca arca-link && systemctl start arca arca-link")
        self.wait_arca()

    def wait_arca(self, limit=60):
        """Until the daemon answers and the Link runs."""
        until = time.time() + limit
        while True:
            try:
                self.sh("systemctl is-active --quiet arca-link")
                return self.call("service_list", limit=10)
            except (RuntimeError, TimeoutError, Refused, Gone) as error:
                if time.time() > until:
                    raise TimeoutError(f"arca does not answer on {self.name}: {error}") from None
                time.sleep(0.5)

    def watch(self):
        """What the watcher in the machine saw of Firecracker, in this host's time, up to a look that began after this call."""
        with self.pulling:
            awake, _, text = self.sh(f"python3 /payload/node/watched.py {self.pulled}").partition("\n")
            if awake != "awake":
                raise AssertionError(f"the watcher on {self.name} sleeps")
            text = text[: text.rfind("\n") + 1]
            self.pulled += len(text.encode())
            for line in text.splitlines():
                event = json.loads(line)
                event["at"] += self.offset
                self.events.append(event)
            return list(self.events)

    def monitor(self, commands):
        monitor = self.connect("monitor")
        monitor.sendall(commands.encode())
        time.sleep(0.3)
        monitor.close()

    def cable(self, plugged):
        """Pull this machine's network cable, or put it back. That outlives a power cut."""
        self.monitor(f"set_link link {'on' if plugged else 'off'}\n")

    def power_on(self):
        """Switch a machine on again that power_cut left off."""
        self.monitor("cont\n")

    def power_cut(self, stays_off=False):
        """Reset the machine. Its page cache and every process are gone. It boots at once, or it stays off."""
        self.watch()
        boot = self.boots + 1
        self.monitor("stop\nsystem_reset\n" if stays_off else "system_reset\n")
        now, up = time.time(), {}
        for event in self.events:
            up[event["id"], event["pid"]] = event["up"]
        with self.pulling:
            self.events += [{"id": guest, "pid": pid, "up": False, "at": now} for (guest, pid), alive in up.items() if alive]
            self.pulled = 0
        return boot

    def stop(self):
        if process := getattr(self, "process", None):
            process.kill()
            process.wait()


def read_answer(verb, code, text):
    try:
        answer = json.loads(text[text.index("{"):])
    except ValueError:
        if "not one the node answers" in text:
            raise Refused("no_such_verb", f"{verb}: {text.strip()}") from None
        raise RuntimeError(f"{verb}: exit {code}: {text[-1500:]}") from None
    if code:
        raise Refused(str((answer.get("data") or {}).get("refusal") or answer.get("code")), str(answer.get("message")))
    return answer


class Pair:
    """Node A and node B with everything between them."""
    def __init__(self, folder, work, person, memory="8G", limits=None, started=None, keep=False):
        folder.mkdir()
        self.keep = keep
        self.dir, self.person, self.nodes = folder, person, {}
        if started is not None:
            started.append(self)  # So that it is stopped even if this never ends.
        roomy = {"instances": 200, "cpu": 200, "memory": "400GiB", "disk": "1500GiB"}
        limits = limits or {}
        for name in "ab":
            self.nodes[name] = Node(name, folder, work, memory)
        self.a, self.b = self.nodes["a"], self.nodes["b"]
        for node in self.nodes.values():
            node.wait_boot(1)
            node.configure({**roomy, **limits.get(node.name, {})}, person)
        said = self.a.arca("link", "pair", "--config", CONFIG)
        link = json.loads(said[said.index("{"):])["link"]
        self.b.arca("link", "join", link, "--config", CONFIG)

    def approve(self, node, verb, limit=300, **args):
        """Propose an action, approve its card with the owner's passkey, and answer what it did."""
        card = node.call("action_propose", action=verb, args=args)
        approval = self.person.approve(f"node-{node.name}", card)
        return node.call("action_approve", limit, plan=card["id"], approval=approval)["result"]

    def stop(self):
        """Stop both machines. Their disks go at once, because a whole run has many pairs."""
        for node in self.nodes.values():
            node.stop()
            for disk in [] if self.keep else [*node.dir.glob("*.img"), node.dir / "system.qcow2", node.dir / "vars.fd"]:
                disk.unlink(missing_ok=True)
