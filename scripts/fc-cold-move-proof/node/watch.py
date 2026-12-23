"""See every Firecracker of this machine come and go, without asking Arca.

A process belongs to a guest if it carries the guest's jail name or holds a disk
of the guest open. One JSON line for each change goes to /run/proof/watch, and
/run/proof/watching says when its last look began. watched.py waits for the next
one, so a dead watcher shows, and an old look is never taken for a new one.
"""
import glob, json, os, re, time

DISKS = "/var/lib/arca-engine/store/.workspace-data"


def disks():
    found = {}
    for path in glob.glob(f"{DISKS}/*svc_*"):
        name = re.search(r"svc_[0-9a-f]{32}", path)
        try:
            stat = os.stat(path)
        except OSError:
            continue
        if stat.st_size > 1 << 20:
            found[stat.st_dev, stat.st_ino] = name.group(0)
    return found


def guests(pid, inodes):
    with open(f"/proc/{pid}/comm") as file:
        if not file.read().startswith("firecracker"):
            return set()
    with open(f"/proc/{pid}/cmdline") as file:
        found = {"svc_" + name for name in re.findall(r"ws-([0-9a-f]{32})", file.read())}
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            stat = os.stat(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        found |= {inodes[key] for key in [(stat.st_dev, stat.st_ino)] if key in inodes}
    return found


seen = {}
with open("/run/proof/watch", "a", buffering=1) as log:
    while True:
        now, here, inodes = time.time(), {}, disks()
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                for guest in guests(pid, inodes):
                    here[guest, int(pid)] = now
            except OSError:
                continue
        for (guest, pid) in here.keys() - seen.keys():
            print(json.dumps({"id": guest, "pid": pid, "up": True, "at": now}), file=log)
        for (guest, pid), last in seen.items():
            if (guest, pid) not in here:
                print(json.dumps({"id": guest, "pid": pid, "up": False, "at": last}), file=log)
        seen = here
        with open("/run/proof/watching.new", "w") as file:
            file.write(str(now))
        os.replace("/run/proof/watching.new", "/run/proof/watching")
        time.sleep(0.05)
