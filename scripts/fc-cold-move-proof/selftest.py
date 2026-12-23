"""Cases that need no move: the helper's guest-answers on a real tap, and every outside check seen failing.

A check that never failed proves nothing. Each case under self/ breaks one rule
by hand, wants its check to say so, repairs it, and wants the check to pass.
"""
import json, time

import cases, checks
from checks import Broken
from rig import ENGINE

DISKS = f"{ENGINE}/store/.workspace-data"
NOBODY = {"arp": False, "ssh": False}
BOTH = {"arp": True, "ssh": True}


def fails(words, check, *args):
    """The check must fail, and for this reason."""
    try:
        check(*args)
    except Broken as error:
        if words in str(error):
            return
        raise Broken(f"the check failed for another reason than {words!r}: {error}") from None
    raise Broken(f"the check did not see it: {words}")


def answers(guest, node=None):
    return json.loads((node or guest.pair.a).helper("guest-answers", guest.id, guest.address))


def expect(what, got, want):
    if got != want:
        raise Broken(f"{what}: guest-answers says {got}, not {want}")


def firecracker(guest):
    """The process that runs the guest on A."""
    return guest.pair.a.sh(f"pgrep -f 'id ws-{guest.id[4:]}'").split()[0]


def kill(guest):
    """Kill the guest's Firecracker, and wait until the process is gone."""
    process = firecracker(guest)
    guest.pair.a.sh(f"kill -9 {process}; for _ in $(seq 200); do grep -q . /proc/{process}/cmdline 2>/dev/null || exit 0; sleep 0.05; done; exit 1")


def guest_answers(lab):
    """guest-answers on a real tap: true for a guest that runs, false once it is frozen, killed or stopped, false for one that is silent, and no firewall rule changes."""
    node = lab.pair.a
    plain, silent, fixed = lab.guest("plain"), lab.guest("silent"), lab.guest("fixed")
    rules = lambda: [line for line in node.sh("nft -s list ruleset").splitlines() if plain.address in line or silent.address in line]
    before = rules()
    lab.until(lambda: answers(plain) == BOTH and answers(fixed) == BOTH, 20, "a guest that runs never answered")
    for _ in range(20):
        expect("a guest that runs", answers(plain), BOTH)
    expect("a guest that is silent", answers(silent), NOBODY)
    expect("the guest seen from the other node", answers(plain, lab.pair.b), NOBODY)
    if rules() != before:
        raise Broken("guest-answers changed the firewall rules")
    process = firecracker(plain)
    node.sh(f"kill -STOP {process}")
    expect("a frozen guest", answers(plain), NOBODY)
    node.sh(f"kill -CONT {process}")
    expect("the guest after it thawed", answers(plain), BOTH)
    node.call("instance_stop", tenant=plain.tenant, service=plain.name, confirm=True)
    expect("a stopped guest", answers(plain), NOBODY)
    node.call("instance_start", tenant=plain.tenant, service=plain.name)
    lab.until(lambda: answers(plain) == BOTH, 20, "the guest never answered after its second start")
    kill(plain)
    expect("a killed guest", answers(plain), NOBODY)
    forget(lab, plain)
    return "running true, 20 of 20; silent, frozen, stopped and killed false; rules unchanged"


def second_by_name(lab):
    """A second Firecracker with the guest's name, started by hand on B, breaks the rule of one Firecracker."""
    guest = home(lab)
    lab.pair.b.sh(f"setsid firecracker --id ws-{guest.id[4:]} --api-sock /run/proof/{guest.id}.sock < /dev/null > /dev/null 2>&1 & sleep 1.5")
    fails("two Firecrackers", checks.one_firecracker, guest)
    fails("a Firecracker runs on a and b", checks.runs_on, guest, {"a"})
    lab.pair.b.sh(f"pkill -9 -f 'id ws-{guest.id[4:]}'")
    forget(lab, guest)


def second_by_disk(lab):
    """A nameless Firecracker that holds the guest's disk open, started by hand on A, breaks the rule of one Firecracker."""
    guest, node = home(lab), lab.pair.a
    config = {"boot-source": {"kernel_image_path": f"{ENGINE}/images/vmlinux", "boot_args": "console=ttyS0 root=/dev/vda ro init=/bin/none panic=0"},
              "drives": [{"drive_id": "rootfs", "path_on_host": f"{DISKS}/ws-{guest.id}.img", "is_root_device": True, "is_read_only": True}],
              "machine-config": {"vcpu_count": 1, "mem_size_mib": 128}}
    file = f"/run/proof/{guest.id}.json"
    node.put(file, json.dumps(config), "root")
    node.sh(f"setsid firecracker --no-api --config-file {file} < /dev/null > /dev/null 2>&1 & sleep 1.5")
    fails("two Firecrackers", checks.one_firecracker, guest)
    node.sh(f"pkill -9 -f -- '--config-file {file}'")
    forget(lab, guest)


def disk_gone(lab):
    """With the guest's only disk taken away, or damaged, no complete disk is left."""
    guest, node = home(lab), lab.pair.a
    stop(guest)
    disk, kept = f"{DISKS}/ws-{guest.id}.img", f"{ENGINE}/proof/{guest.id}.kept"
    lab.check(guest, cases.HOME)
    node.sh(f"mv {disk} {kept}")
    fails("no complete disk is left", checks.one_disk, guest)
    node.sh(f"cp --reflink=always -p {kept} {disk} && dd if=/dev/zero of={disk} bs=1M seek=4 count=24 conv=notrunc status=none")
    fails("no complete disk is left", checks.one_disk, guest)
    # The same inode comes back: Arca links it into the guest's jail.
    node.sh(f"mv -f {kept} {disk}")
    fails("node b owns the guest", checks.one_disk, guest, "b")
    lab.check(guest, cases.HOME)


def counter_back(lab):
    """With an older copy of the disk put back, the guest's counter goes back."""
    guest, node = home(lab), lab.pair.a
    disk, old = f"{DISKS}/ws-{guest.id}.img", f"{ENGINE}/proof/{guest.id}.old"
    node.sh(f"mkdir -p {ENGINE}/proof && cp --reflink=always {disk} {old}")
    guest.read_console()
    seen = sum(guest.printed.values())
    lab.until(lambda: guest.read_console() or sum(guest.printed.values()) > seen + 20, 30, "the guest does not write")
    stop(guest)
    lab.check(guest, cases.HOME)
    node.sh(f"cp --reflink=always {disk} {disk}.kept && cat {old} > {disk} && rm {old}")
    fails("the counter went back", lab.check, guest, cases.HOME)
    node.sh(f"cat {disk}.kept > {disk} && rm {disk}.kept")
    lab.check(guest, cases.HOME)


def fenced_start(lab):
    """A Firecracker started by hand on the side without the guest breaks the rule that nothing starts there."""
    guest, since = home(lab), time.time()
    checks.stays_down(guest, "b", since)
    lab.pair.b.sh(f"timeout 1 firecracker --id ws-{guest.id[4:]} --api-sock /run/proof/{guest.id}.sock < /dev/null > /dev/null 2>&1; sleep 0.3; true")
    fails("a Firecracker started on b", checks.stays_down, guest, "b", since)
    forget(lab, guest)


def nothing_runs(lab):
    """A guest that hangs, or whose Firecracker is gone, does not count as running."""
    guest, node = home(lab), lab.pair.a
    process = firecracker(guest)
    node.sh(f"kill -STOP {process}")
    fails("the guest does not write", lab.check, guest, cases.HOME)
    node.sh(f"kill -CONT {process}")
    lab.check(guest, cases.HOME)
    kill(guest)
    fails("a Firecracker runs on no node", lab.check, guest, cases.HOME)
    forget(lab, guest)


def disks_differ(lab):
    """One changed byte, or holes that were filled, show when two disks are compared."""
    guest, node = home(lab, "holes"), lab.pair.a
    stop(guest)
    twin = checks.Guest(guest.pair, "svc_" + guest.id[:3:-1], "", "", "", False)
    disk, other = f"{DISKS}/ws-{guest.id}.img", f"{DISKS}/ws-{twin.id}.img"
    compare = lambda: checks.same_disk(guest.disks(node, "sums"), twin.disks(node, "sums"))
    node.sh(f"cp --reflink=always {disk} {other}")
    compare()
    node.sh(f"printf x | dd of={other} bs=1 seek=400000000 conv=notrunc status=none")
    fails("the two disks differ", compare)
    node.sh(f"rm {other}; cp --reflink=never --sparse=never {disk} {other}")
    fails("the holes did not stay", compare)
    node.sh(f"rm {other}")


def something_left(lab):
    """A machine's disk, its record or its mark that stays on a node breaks the rule that nothing of it is left there."""
    guest, node = home(lab), lab.pair.a
    disk, mark = f"{DISKS}/ws-{guest.id}.img", f"{ENGINE}/jails/arca-workspace-disks/{guest.id}.moved"
    fails(f"ws-{guest.id}.img", lab.gone, guest, "a")
    stop(guest)
    node.sh(f"mv {disk} {disk}.kept")
    fails("'record': 'one'", lab.gone, guest, "a")
    node.sh(f"mv {disk}.kept {disk}")
    lab.pair.approve(node, "service_remove", tenant=guest.tenant, name=guest.name)
    lab.gone(guest, "a")
    node.sh(f"touch {mark}")
    fails(".moved", lab.gone, guest, "a")
    node.sh(f"rm {mark}")
    forget(lab, guest)


def home(lab, kind="plain"):
    guest = lab.guest(kind)
    lab.check(guest, cases.HOME)
    return guest


def stop(guest):
    """Cut the guest's power, then tell Arca that it stays off. A whole stop takes up to 35 s, one after the other."""
    kill(guest)
    guest.pair.a.call("instance_stop", tenant=guest.tenant, service=guest.name, confirm=True)
    guest.running = False


def forget(lab, guest):
    """What was done by hand stays in what the watcher saw, so later cases leave this guest out."""
    lab.guests.remove(guest)


CASES = {
    "guest-answers": guest_answers,
    "self/second-firecracker-by-name": second_by_name,
    "self/second-firecracker-by-disk": second_by_disk,
    "self/disk-gone": disk_gone,
    "self/counter-back": counter_back,
    "self/start-on-the-fenced-side": fenced_start,
    "self/nothing-runs": nothing_runs,
    "self/disks-differ": disks_differ,
    "self/something-left": something_left,
}
