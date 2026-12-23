"""What must hold for a guest after every case, seen from outside: from the processes and the disks, never from Arca.

Each check raises Broken. The cases under self/ break each rule by hand and want
to see its check fail.
"""
import json, re

from rig import ENGINE

CLOCKS = 0.3  # How far two machines' times may differ after they were compared.


class Broken(AssertionError):
    pass


class NotYet(Exception):
    """Arca does not know this verb, or not here, or not with this argument; or the payload lacks what a case needs."""


class Guest:
    """One imported machine and all that it ever confirmed."""
    def __init__(self, pair, number, project, name, kind, running):
        self.pair, self.id, self.project, self.name, self.kind, self.running = pair, number, project, name, kind, running
        self.printed = {}  # (node, boot) -> the last number that was confirmed
        self.end = None  # How its last step ended, once that was checked.

    @property
    def ref(self):
        return {"project": self.project, "name": self.name}

    def read_console(self):
        """Collect the confirmed records. A console keeps only its newest part, so this runs often."""
        for node in self.pair.nodes.values():
            text = node.sh(f"cat {ENGINE}/store/.workspace-data/{self.id}.console 2>/dev/null; true")
            if "WRITE FAILED" in text:
                raise Broken("the guest could not write")
            for number, boot in re.findall(r"^REC (\d+) ([0-9a-f]{8})\r?$", text, re.M):
                key = node.name, boot
                self.printed[key] = max(self.printed.get(key, 0), int(number))

    def disks(self, node, *more):
        return json.loads(node.sh(f"python3 /payload/node/disk.py {self.id} {' '.join(more)}", 180))

    def alive(self, since=0):
        """The times in which a Firecracker held this guest: [node, pid, from, to]."""
        spans = []
        for node in self.pair.nodes.values():
            open_spans = {}
            for event in node.watch():
                if event["id"] != self.id:
                    continue
                if event["up"]:
                    open_spans[event["pid"]] = event["at"]
                elif event["pid"] in open_spans:
                    spans.append([node.name, event["pid"], open_spans.pop(event["pid"]), event["at"]])
            spans += [[node.name, pid, start, float("inf")] for pid, start in open_spans.items()]
        return sorted((span for span in spans if span[3] > since), key=lambda span: span[2])


def one_firecracker(guest, since=0):
    """At no time did two Firecrackers hold this guest, on one machine or on both."""
    spans = guest.alive(since)
    for at, first in enumerate(spans):
        for second in spans[at + 1:]:
            both = min(first[3], second[3]) - second[2]
            if both > (0 if first[0] == second[0] else CLOCKS):
                raise Broken(f"two Firecrackers for {both:.1f} s: process {first[1]} on {first[0]}, process {second[1]} on {second[0]}")
    return spans


def now_on(guest):
    """The nodes on which a Firecracker holds this guest now."""
    return {span[0] for span in guest.alive() if span[3] == float("inf")}


def runs_on(guest, want):
    """A Firecracker holds this guest now on exactly these nodes."""
    now = now_on(guest)
    if now != want:
        raise Broken(f"a Firecracker runs on {' and '.join(sorted(now)) or 'no node'}, not on {' and '.join(sorted(want)) or 'no node'}")


def one_disk(guest, owner=None):
    """There is a complete disk, and the node that owns the guest has one. Answers the disks of each node."""
    disks = {node.name: guest.disks(node) for node in guest.pair.nodes.values()}
    whole = {name: [disk for disk in here if disk["complete"]] for name, here in disks.items()}
    if not any(whole.values()):
        raise Broken(f"no complete disk is left: {disks}")
    # A copy that was never handed over has another name, and nothing boots it.
    if owner and not any(disk["path"].startswith("ws-") for disk in whole[owner]):
        raise Broken(f"node {owner} owns the guest and has no complete disk: {disks[owner]}")
    return whole


def counter(guest, owner, disk, lost=()):
    """The disk that counts holds every record that the guest confirmed, in order and once.

    `lost` names the nodes whose records a case gives up: a trial that was taken back. The console must have been read
    before the disk was, or a guest that runs is ahead of the disk.
    """
    held = {boot: last for boot, _, last in disk["records"]}
    missing = []
    for (node, boot), last in guest.printed.items():
        if held.get(boot, 0) < last and not (node in lost and node != owner):
            missing.append(f"boot {boot} on {node} confirmed {last}, the disk has {held.get(boot, 'none of it')}")
    if missing:
        raise Broken("the counter went back: " + "; ".join(missing))


def stays_down(guest, node, since):
    """No Firecracker started for this guest on the fenced side since then."""
    late = [span for span in guest.alive() if span[0] == node and span[2] > since]
    if late:
        raise Broken(f"a Firecracker started on {node}, which had given the guest away")


def same_disk(first, second):
    """Two whole disks have the same hash, and the holes of the first are holes in the second."""
    first, second = first[0], second[0]
    if first["sum"] != second["sum"]:
        raise Broken("the two disks differ")
    if abs(first["used"] - second["used"]) > first["bytes"] // 50:
        raise Broken(f"the holes did not stay: {first['used']} and {second['used']} bytes in use, of {first['bytes']}")
    return f"{second['used'] >> 20} of {second['bytes'] >> 20} MiB in use on both, same hash"
