#!/usr/bin/env python3
"""Prove the cold move of an imported virtual machine between two real Arca nodes.

usage: proof.py WORK [--only REGEX] [--pairs N] [--list] [--keep]

Exit code: 0 all passed, 1 something failed, 2 nothing failed but something is
not implemented yet. README.md says what has to be in WORK.
"""
import argparse, collections, concurrent.futures, itertools, json, os, pathlib, re, shlex, shutil, signal, sys, tempfile, threading, time, traceback

import cases, checks, faults, owner, selftest, stories
from checks import Broken, NotYet
from rig import ENGINE, Gone, Pair, Refused

HOLD = "/run/proof/hold"
MIDDLE = {"cold-send-running": 2 << 20, "cold-send-last": 256 << 10}  # Bytes of the stream before a hold in its middle.
MOVE_LIMIT = 600
SENDS = "[a]rca-fc-helper workspace cold-send"
RECEIVES = "[a]rca-fc-helper workspace hot-receive"
SETTLE = 12  # Seconds in which a node that came back starts what it wants to start.


def console(guest):
    return f"{ENGINE}/store/.workspace-data/{guest.id}.console"


def ask(node, verb, **args):
    try:
        return node.call(verb, **args)
    except Refused as error:
        raise not_yet(error) from None


def not_yet(error):
    missing = error.code == "substrate_absent" or re.search(r"unknown field|not one the node answers|does not know the", error.message)
    return NotYet(str(error)) if missing else error


class Report:
    def __init__(self, folder):
        self.folder, self.rows, self.lock = folder, {}, threading.Lock()

    def add(self, name, verdict, seconds, why=""):
        with self.lock:
            self.rows[name] = verdict
            why = " ".join(str(why).split())
            print(f"{verdict:15} {name:34} {seconds:4.0f} s  {why[:600]}".rstrip(), flush=True)

    def run(self, name, work, pair=None):
        """Do one case and write down how it ended."""
        began = time.time()
        try:
            note = work()
            self.add(name, "PASS", time.time() - began, note or "")
        except NotYet as error:
            self.add(name, "NOT IMPLEMENTED", time.time() - began, error)
        except Exception as error:  # A case that breaks in any way did not pass.
            self.add(name, "FAIL", time.time() - began, error if isinstance(error, (Broken, Refused)) else f"{type(error).__name__}: {error}")
            self.keep(name, pair)

    def keep(self, name, pair):
        text = traceback.format_exc()
        for node in pair.nodes.values() if pair else ():
            try:
                text += f"\n==== node {node.name}\n" + node.sh("journalctl -u arca -u arca-link --no-pager -o short-precise | grep -v 'pam_unix' | tail -n 6000", 30)
                text += json.dumps(node.call("instance_move_status"), indent=1)
            except Exception as error:
                text += f"\n(no journal: {error})"
        (self.folder / (name.replace("/", ".") + ".log")).write_text(text)

    def end(self):
        count = collections.Counter(self.rows.values())
        print()
        for verdict in ("FAIL", "NOT IMPLEMENTED"):
            names = sorted(name for name, one in self.rows.items() if one == verdict)
            if names:
                print(f"{verdict}: {', '.join(names)}")
        print(f"{count['PASS']} passed, {count['FAIL']} failed, {count['NOT IMPLEMENTED']} not implemented yet")
        return 1 if count["FAIL"] or not self.rows else 2 if count["NOT IMPLEMENTED"] else 0


class Lab:
    """One pair with guests in it, and what a case does to them."""
    def __init__(self, pair):
        self.pair, self.numbers, self.guests = pair, itertools.count(), []
        self.planning, self.making = threading.RLock(), threading.Lock()

    def tenant(self, memory=None):
        with self.making:
            number = next(self.numbers)
            name = "t" + "".join(chr(97 + number // 26 ** place % 26) for place in range(7))
            if memory:
                caps = {"instances": 4, "containers": 0, "virtualMachines": 4, "cpu": 4, "memory": memory, "disk": "8GiB"}
                self.pair.approve(self.pair.a, "tenant_create", id=name, caps=caps)
            else:
                self.pair.a.call("tenant_create", id=name)
        return name

    def guest(self, kind, name="one", tenant=None, running=True, memory=None):
        """Import a disk on A as a virtual machine of a tenant."""
        tenant, node = tenant or self.tenant(memory), self.pair.a
        image = f"{tenant}-{name}.ext4"
        node.sh(f"cp --sparse=always /payload/guests/{kind}.ext4 {ENGINE}/store/.vm-imports/{image} && chmod 0600 {ENGINE}/store/.vm-imports/{image}")
        node.call("service_create", tenant=tenant, name=name, template="cloud-imported-vm", start=running,
                  settings={"diskImage": image, "vcpu": 1, "memMib": 512})
        node.sh(f"rm {ENGINE}/store/.vm-imports/{image}")
        found = self.service(node, tenant, name)
        guest = checks.Guest(self.pair, found["id"], f"arcak-t-{tenant}", name, kind, running)
        guest.tenant, guest.address = tenant, found["ipv4"]
        self.guests.append(guest)
        if running:
            self.until(lambda: guest.read_console() or guest.printed, 60, "the imported guest does not write")
        return guest

    def service(self, node, tenant, name):
        found = [one for one in node.call("service_list", tenant=tenant)["services"] if one["name"] == name]
        if not found:
            raise Broken(f"node {node.name} has no record of {tenant}/{name}")
        return found[0]

    def until(self, true, limit, why):
        """Wait for something. A machine that goes down in between only takes longer."""
        end = time.time() + limit
        while True:
            try:
                if found := true():
                    return found
            except (Gone, TimeoutError, RuntimeError, Refused) as error:
                why = f"{why.split(' (last: ')[0]} (last: {str(error)[-300:]})"
            if time.time() > end:
                raise Broken(why)
            time.sleep(0.5)

    # What a case does.

    def plan(self, guest, step, others=()):
        ref = guest.ref | ({"tenant": {"label": step.into}} if getattr(step, "into", None) else {})
        more = {"lowerLimits": True} if getattr(step, "lower", False) else {}
        return ask(self.pair.nodes[step.source], "instance_move_plan", instances=[ref, *(one.ref for one in others)], target=f"node-{step.target}", **more)

    def start(self, guest, step, hold=None, others=()):
        """Plan, propose and approve the move of a guest, and of others with it. Answers its number."""
        source = self.pair.nodes[step.source]
        # A second plan before the target took the first would count on the same room.
        with self.planning:
            plan = self.plan(guest, step, others)
            if not plan["go"]:
                raise Broken(f"no-go: {plan['message']}")
            try:
                begun = self.pair.approve(source, "instance_move", plan=plan["digest"], instances=[one.ref for one in (guest, *others)], target=f"node-{step.target}")
            except Refused as error:
                raise not_yet(error) from None
            if not hold or hold.name != "taken":
                self.until(lambda: self.taken(step, guest), 60, "the target never took the machine")
        return begun["move"]

    def taken(self, step, guest):
        """The target's own disk records know the machine, or the move is over already."""
        node = self.pair.nodes[step.target]
        return node.run(f"ls {ENGINE}/store/.workspace-data/.ws-{guest.id}.cold {ENGINE}/store/.workspace-data/ws-{guest.id}.img 2>/dev/null | grep -q .")[0] == 0

    def arrived(self, guest):
        """The target has the whole disk, so the move sends nothing any more."""
        return self.pair.b.run(f"test -e {ENGINE}/store/.workspace-data/ws-{guest.id}.img")[0] == 0

    def status(self, step, move):
        return ask(self.pair.nodes[step.source], "instance_move_status", move=move)["moves"][0]

    def result(self, step, move, end, limit=MOVE_LIMIT):
        """Wait until the move is over, and compare it with what the table says."""
        seen = {}

        def over():
            now = self.status(step, move)
            seen.update(now["instances"][0])
            return seen if now.get("endedAt") else None

        try:
            row = self.until(over, limit, f"the move did not end in {limit} s")
        except Broken as error:
            raise Broken(f"{error}; its status says {seen.get('phase')}, stop {seen.get('stop')}, reason {seen.get('reason')}, note {seen.get('note')}") from None
        if row["result"] != end.result:
            raise Broken(f"ended as {row['result']}, not {end.result}: {row.get('reason')}")
        if end.stop and row.get("stop") != end.stop:
            raise Broken(f"the guest's stop reads {row.get('stop')}, not {end.stop}")
        if end.result == "held" and [one["keep"] for one in row.get("choices", [])] != ["source", "target"]:
            raise Broken(f"a held machine offers {row.get('choices')}")
        return row

    def hold(self, guest, point):
        middle = MIDDLE.get(point.command, "") if point.when == "middle" else ""
        self.pair.nodes[point.node].put(f"{HOLD}/{guest.id}.{point.command}.{point.when}", str(middle))

    def held(self, guest, point, limit=240):
        name = f"{guest.id}.{point.command}.{point.when}"
        self.until(lambda: self.pair.nodes[point.node].run(f"test -e /run/proof/held/{name}")[0] == 0, limit, f"never came to the point: {point.says}")

    def die(self, guest, point):
        """Kill the held helper at this point."""
        self.pair.nodes[point.node].sh(f"printf die > {HOLD}/{guest.id}.{point.command}.{point.when}")

    def release(self, guest, point):
        self.pair.nodes[point.node].sh(f"rm -f {HOLD}/{guest.id}.{point.command}.{point.when}")

    def into_the_middle(self, copies):
        """Begin the held copies again, so that each is in its middle now. B gives up one that stands still for 120 s."""
        a, b = self.pair.a, self.pair.b
        for guest, point in copies:
            a.sh(f"rm -f /run/proof/held/{guest.id}.{point.command}.{point.when}; pkill -9 -f '[w]orkspace cold-send {guest.id}'; true")
        for guest, point in copies:
            self.held(guest, point)
        for node, what in [(a, SENDS), (b, RECEIVES)] if copies else ():
            for guest, point in copies:
                if node.run(f"pgrep -f '{what} {guest.id}'")[0]:
                    raise Broken(f"{point.says}: no helper on {node.name} copies {guest.id}")

    def aside(self, name, script):
        """Run a script beside everything else on this node."""
        self.pair.nodes[name].sh(f"systemd-run --quiet --collect timeout 900 sh -c {shlex.quote(script)}")

    def listen(self, guest, name, words):
        """Keep what the guest says on this node's console, which goes away with the copy."""
        self.aside(name, f"tail -n +1 -F {console(guest)} 2>/dev/null | grep --line-buffered '{words}' > /run/proof/looks/{guest.id}.said")

    def init_first(self, guest, name):
        """Hold this node's first question until the guest's init has set its address. It says BOOT after that."""
        point = cases.Point("init", name, "guest-answers", "before", "before the first question")
        self.hold(guest, point)
        self.aside(name, f"until grep -qs '^BOOT' {console(guest)}; do sleep 0.05; done; rm -f {HOLD}/{guest.id}.{point.command}.{point.when}")

    def stillborn(self, guest, name):
        """Kill the guest's next Firecracker on this node when it has just begun to run. That is long before its kernel has an address."""
        # boot-imported starts the process, the daemon starts the guest in it, and then it looks with inspect.
        born, look = f"{guest.id}.boot-imported.after", f"{guest.id}.inspect.before"
        self.pair.nodes[name].put(f"{HOLD}/{born}", "")
        self.aside(name, f"cd /run/proof; until [ -e held/{born} ]; do sleep 0.02; done; touch hold/{look}; rm hold/{born}; "
                         f"until [ -e held/{look} ]; do sleep 0.02; done; pkill -9 -f '[i]d ws-{guest.id[4:]}' && touch looks/{guest.id}.stillborn; rm hold/{look}")

    def doubt(self, guest, name):
        """Why nobody can say that the guest was silent on the target since its trial began. None if it was."""
        looks = [line.split(None, 2) for line in self.pair.nodes[name].sh(f"cat /run/proof/looks/{guest.id}").splitlines()]
        trial = looks[max(at for at, look in enumerate(looks) if look[0] == "cold-begin"):]
        times = [float(look[1]) for look in trial]
        for time, look in zip(times, trial):
            if look[0] == "answered" and '"arp":true' in look[-1]:
                return f"the guest answered on its new address {time - times[0]:.1f} s after its trial began"
        # The longest pause between two questions, or the longest question.
        gap = max((later - before for before, later in zip(times, times[1:])), default=0.0)
        return f"the target did not look for {gap:.1f} s" if gap > cases.UNSEEN else None

    def finish(self, move, node="a", **choice):
        """The owner's second card: the source's copy goes, or, with a choice, one copy of a held machine."""
        # The address that it frees changes every plan that is not taken yet.
        with self.planning:
            try:
                return self.pair.approve(self.pair.nodes[node], "instance_move_finish", move=move, **choice)
            except Refused as error:
                raise not_yet(error) from None

    # What must hold after it.

    def files(self, guest, name):
        """The disk and mark files that this node has of a machine, with inode and size."""
        # The lock file of a copy that came here once says nothing about the machine.
        return self.pair.nodes[name].sh(f"cd {ENGINE} && stat -c '%n %i %s' store/.workspace-data/ws-{guest.id}.img store/.workspace-data/.ws-{guest.id}.cold "
                        f"$(ls jails/arca-workspace-disks/{guest.id}* 2>/dev/null | grep -v 'transfer$') 2>/dev/null; true").splitlines()

    def left(self, guest, name):
        """What this node has of a machine: its files, and its record in the list of services."""
        node = self.pair.nodes[name]
        known = any(tenant["id"] == guest.tenant for tenant in node.call("tenant_list")["tenants"])
        services = node.call("service_list", tenant=guest.tenant)["services"] if known else []
        return {"files": self.files(guest, name), "record": next((one["name"] for one in services if one["id"] == guest.id), None)}

    def gone(self, guest, name):
        """No disk, no mark and no record of the machine is left on this node."""
        left = self.left(guest, name)
        if left["files"] or left["record"]:
            raise Broken(f"node {name} still has {left}")

    def check(self, guest, end):
        """Every rule, from outside."""
        checks.one_firecracker(guest)
        checks.runs_on(guest, {end.owner} if guest.running and end.owner else set())
        guest.read_console()
        whole = checks.one_disk(guest, end.owner)
        if end.owner:
            checks.counter(guest, end.owner, whole[end.owner][0], end.lost)
        else:
            # Either copy may be chosen, so both must be there. The target's has all.
            for name in "ab":
                if not whole[name]:
                    raise Broken(f"the machine is held and node {name} has no complete disk")
            checks.counter(guest, "b", whole["b"][0])
            checks.counter(guest, "a", whole["a"][0], ("b",))
        if guest.running and end.owner:
            self.writes(guest, end.owner)
        guest.end = end

    def writes(self, guest, name):
        """The guest confirms new records on its owner, or, if no console is left to say so, its disk grows."""
        node = self.pair.nodes[name]

        def count():
            return sum(last for _, _, last in guest.disks(node)[0]["records"][-1:])

        before = count()
        self.until(lambda: count() > before, 30, f"the guest does not write on {name}")

    def restart_all(self, how):
        """Restart both nodes in one way, then look at every guest: the owner's runs, and the fenced side starts nothing."""
        since = time.time()
        for node in self.pair.nodes.values():
            for guest in self.guests:
                guest.read_console()
        if how == "power":
            boots = {node: node.power_cut() for node in self.pair.nodes.values()}
            since = time.time()
            for node, boot in boots.items():
                node.wait_boot(boot)
        else:
            for node in self.pair.nodes.values():
                node.sh("systemctl restart arca arca-link", 120)
        for node in self.pair.nodes.values():
            node.wait_arca()
        time.sleep(SETTLE)

        def wrong(guest):
            try:
                for name in {"a", "b"} - {guest.end.owner}:
                    checks.stays_down(guest, name, since)
                self.check(guest, guest.end)
            except Broken as error:
                return f"{guest.kind} {guest.tenant}/{guest.name}: {error}"

        # Where a case failed on the way, nobody knows what its machine should do.
        guests = [guest for guest in self.guests if guest.end]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            if found := [why for why in pool.map(wrong, guests) if why]:
                raise Broken("; ".join(found))
        return f"{len(guests)} machines"


def quiet_case(lab, case):
    """One guest, from its import to the last step of its case."""
    tenant = lab.tenant(case.memory)
    guest = lab.guest(case.guest, tenant=tenant, running=case.running)
    mate = lab.guest("plain", "two", tenant) if case.mate else None
    for one in filter(None, (guest, mate)):
        lab.check(one, cases.HOME)
    move, notes = None, []
    for step in case.steps:
        before, guest.end = guest.end, None
        try:
            move = quiet_step(lab, guest, step, move, before, notes)
        except NotYet:
            guest.end = before
            raise
    if mate:
        if len(spans := mate.alive()) != 1:
            raise Broken(f"the other machine of the tenant was restarted: {spans}")
        lab.check(mate, cases.HOME)
    return "; ".join(notes)


def quiet_step(lab, guest, step, move, before, notes):
    if isinstance(step, cases.Move):
        return one_move(lab, guest, step, notes)
    if isinstance(step, cases.Refuse):
        plan = lab.plan(guest, step)
        if plan["go"] or step.words not in plan["message"].lower():
            raise Broken(f"the plan says go={plan['go']}: {plan['message']}")
        notes.append(plan["message"][:200])
        lab.check(guest, before)
    elif isinstance(step, cases.Keep):
        lab.finish(move, keep=step.copy)
        lab.result(cases.Move("a", "b", step.end), move, step.end)
        lab.check(guest, step.end)
    elif isinstance(step, cases.Finish):
        lab.finish(move)
        lab.gone(guest, "a")
        lab.check(guest, before)
    return move


def one_move(lab, guest, step, notes):
    point = cases.Point("same-disk", step.target, "cold-begin", "before", "before the trial")
    if step.same_disk:
        lab.hold(guest, point)
    if step.init_first:
        lab.init_first(guest, step.target)
    if step.never:
        lab.listen(guest, step.target, step.never)
    move = lab.start(guest, step)
    if step.same_disk:
        lab.held(guest, point)
        notes.append(checks.same_disk(*(guest.disks(lab.pair.nodes[name], "sums") for name in (step.source, step.target))))
        lab.release(guest, point)
    if step.late:
        make_late(lab, guest, step)
    end = step.end
    try:
        row = lab.result(step, move, end)
    except Broken:
        if not step.doubt or not (why := lab.doubt(guest, step.target)):
            raise
        end = step.doubt
        row = lab.result(step, move, end)
        notes.append(f"{end.result}, because {why}")
    else:
        if step.doubt and (why := lab.doubt(guest, step.target)):
            raise Broken(f"ended as {row['result']}, although {why}: it must be {step.doubt.result}")
        if end.result == "held":
            why = lab.doubt(guest, step.target)
            notes.append(f"held: {why}")
            if step.late and "did not look" not in (why or ""):
                raise Broken(f"held, but not for the late look: {why}")
    if step.never and end.result == "rolled_back" and (said := lab.pair.nodes[step.target].sh(f"cat /run/proof/looks/{guest.id}.said 2>/dev/null; true").split("\n")[0].strip()):
        raise Broken(f"ended as {row['result']}, but the guest said {said!r} on {step.target}")
    if row.get("oldAddress"):
        notes.append(f"{row['oldAddress']} to {row.get('newAddress')}, stop: {row.get('stop')}")
    if step.into:
        found = [one["id"] for one in lab.pair.nodes[step.target].call("tenant_list")["tenants"] if one.get("label") == step.into]
        if len(found) != 1 or found == [guest.tenant]:
            raise Broken(f"the machine is in no tenant {step.into!r} of its own: {found}")
        guest.project = f"arcak-t-{found[0]}"
        lab.service(lab.pair.nodes[step.target], found[0], guest.name)
    elif step.target == "a" and step.end.owner == "a":
        # At home it is in its first tenant again, whatever tenant it had on B.
        guest.project = f"arcak-t-{guest.tenant}"
        lab.service(lab.pair.a, guest.tenant, guest.name)
    lab.check(guest, end)
    return move


def make_late(lab, guest, step):
    """Let one question of the target's daemon take long, after its first look at the running guest."""
    command, when = step.late
    point = cases.Point("late", step.target, command, when, f"{command} during the trial")
    seen = lambda: lab.pair.nodes[step.target].run(f"grep -q answered /run/proof/looks/{guest.id}")[0] == 0
    lab.until(seen, 300, "the target never looked at the guest")
    lab.hold(guest, point)
    lab.held(guest, point)
    time.sleep(cases.LATE)
    lab.release(guest, point)


def cut(lab, how, held):
    """Cut once, for every move of the round. The helpers die one by one."""
    pair = lab.pair
    for guest, _, _ in held:
        guest.read_console()
    lab.into_the_middle([(guest, point) for guest, point, _ in held if point.when == "middle"])
    if how.startswith("node-"):
        node = pair.nodes[how[-1]]
        node.wait_boot(node.power_cut())
        node.wait_arca(120)
    elif how.startswith(("daemon-", "link-")):
        unit = "arca" if how.startswith("daemon-") else "arca-link"
        pair.nodes[how[-1]].sh(f"systemctl kill --signal=KILL --kill-whom=main {unit}")
    elif how == "cable":
        pair.a.sh("nic=$(ls /sys/class/net | grep ^en | head -1); ip link set $nic down; sleep 20; ip link set $nic up", 60)
    for guest, point, name in held:
        node = pair.nodes[point.node]
        if how != "helper":
            lab.release(guest, point)
        elif name.startswith("cut/receiver/"):
            pair.b.sh(f"pkill -9 -f '{RECEIVES} {guest.id}'")
            lab.release(guest, point)
        elif point.when == "middle":
            node.sh(f"pkill -9 -f '{SENDS} {guest.id}'")
            lab.release(guest, point)
        else:
            lab.die(guest, point)


def cut_round(lab, report, how, points):
    """Many moves, each held at its own point; one cut; then each must end as the table says."""
    began, pool = time.time(), concurrent.futures.ThreadPoolExecutor(len(points))
    finishes, answers = {}, {}  # The calls of a finish that are cut, and what came back.

    def prepare(guest, point):
        """Start the move of a guest and wait until it is held."""
        step = cases.Move("a", "b", cases.end_of(how, point))
        if not point.finish:
            lab.hold(guest, point)
        move = lab.start(guest, step, point)
        if point.finish:
            lab.result(step, move, cases.THERE)
        if point.alone:
            return step, move
        if point.finish:
            hold_finish(guest, point, move)
        else:
            lab.held(guest, point)
        return step, move

    def hold_finish(guest, point, move):
        def call():
            try:
                # Not through Lab.finish: others are held at the same time, and nobody plans any more.
                answers[guest] = lab.pair.approve(lab.pair.a, "instance_move_finish", move=move)
            except Exception as error:  # A cut takes the answer away. What the finish did is checked after it.
                answers[guest] = f"{type(error).__name__}: {error}"

        lab.hold(guest, point)
        finishes[guest] = threading.Thread(target=call, daemon=True)
        finishes[guest].start()
        try:
            lab.held(guest, point)
        except Broken as error:
            raise Broken(f"{error}; the finish answered: {answers.get(guest, 'nothing yet')}") from None

    def cut_alone(guest, point, step, move, name):
        hold_finish(guest, point, move)
        cut(lab, how, [(guest, point, name)])
        return follow(guest, step, point, move)

    def follow(guest, step, point, move):
        row = lab.result(step, move, step.end)
        if point.finish:
            finish_again(guest, step, move)
        if how.startswith("node-") and step.end.owner:
            # A node that lost its power starts its guests one after the other.
            lab.until(lambda: step.end.owner in checks.now_on(guest), 90, f"node {step.end.owner} did not start the guest again")
        lab.check(guest, step.end)
        return f"{point.says}; {row.get('reason') or step.end.result}"

    def finish_again(guest, step, move):
        """After a cut finish the owner calls it again, if it is still on offer. Then A has nothing of the machine."""
        finishes[guest].join(310)
        if lab.status(step, move)["finish"]["available"]:
            answer = lab.finish(move)
            if answer["kept"]:
                raise Broken(f"the second finish answered {answer}; node a has {lab.left(guest, 'a')}")
        lab.gone(guest, "a")
        there = [span for span in guest.alive() if span[0] == "b"]
        if how != "node-b" and len(there) != 1:
            raise Broken(f"the guest was stopped on b: {there}")

    def imported(point):
        return lab.guest("fixed" if point is cases.FIXED else "plain")

    guests = {name: pool.submit(imported, point) for name, point in points}
    waits = {}
    for turn in sorted({point.turn for _, point in points}):
        for name, wait in waits.items():
            lab.until(lambda: wait.done() or lab.arrived(guests[name].result()), 300, f"{name} neither came to its point nor to the target")
        waits |= {name: pool.submit(prepare, guests[name].result(), point) for name, point in points if point.turn == turn}
    ready = {}
    for name, point in points:
        try:
            ready[name] = (guests[name].result(), point, *waits[name].result())
        except Exception as error:
            def again(error=error):
                raise error
            report.run(name, again, lab.pair)
    if not ready:
        return
    together = {name: one for name, one in ready.items() if not one[1].alone}
    print(f"                cut/{how}: {len(together)} moves are held after {time.time() - began:.0f} s; {cases.CUTS[how]}", flush=True)
    cut(lab, how, [(guest, point, name) for name, (guest, point, _, _) in together.items()])
    jobs = [pool.submit(report.run, name, lambda one=one: follow(one[0], one[2], one[1], one[3]), lab.pair) for name, one in together.items()]
    concurrent.futures.wait(jobs)
    for name, (guest, point, step, move) in ready.items():
        if point.alone:
            report.run(name, lambda: cut_alone(guest, point, step, move, name), lab.pair)
    report.run(f"cut/{how}/then-restart", lambda: lab.restart_all("daemon"), lab.pair)


AFTER_STORIES = "stories/then-restart"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("work", type=pathlib.Path)
    parser.add_argument("--only", default="", help="run only the cases whose name matches")
    parser.add_argument("--pairs", type=int, default=3, help="how many pairs of machines run at once")
    parser.add_argument("--list", action="store_true", help="print the table and stop")
    parser.add_argument("--keep", action="store_true", help="keep the machines' disks")
    options = parser.parse_args()
    wanted = lambda name: re.search(options.only, name)

    rounds = {how: [(name, point) for name, point in cases.points_of(how) if wanted(name)] for how in cases.CUTS}
    quiet = [case for case in cases.QUIET if wanted(case.name)]
    selves = {name: work for name, work in selftest.CASES.items() if wanted(name)}
    told = {name: work for name, work in stories.CASES.items() if wanted(name)}
    restarts = [name for name in ("restart/daemons", "restart/power") if wanted(name) or quiet]
    groups = {name: [case for case in group.cases if wanted(case)] for name, group in faults.GROUPS.items()}
    if not any((quiet, selves, told, restarts, *rounds.values(), *groups.values())):
        print(f"no case matches {options.only!r}; --list shows them all", file=sys.stderr)
        return 1
    if options.list:
        for name, work in (selves | told).items():
            print(f"{name:34} {' '.join(work.__doc__.split())}")
        if told:
            print(f"{AFTER_STORIES:34} every machine of the cases above is where it was, and nothing starts on the other side")
        for case in quiet:
            ends = [f"{type(step).__name__.lower()}: {getattr(step, 'end', cases.HOME).result if hasattr(step, 'end') else getattr(step, 'words', 'done')}" for step in case.steps]
            print(f"{case.name:34} {case.guest} guest; {', '.join(ends)}")
        for name in restarts:
            print(f"{name:34} every machine of the cases above is where it was, and nothing starts on the other side")
        for group, names in groups.items():
            for name in names:
                print(f"{name:34} {' '.join(faults.GROUPS[group].cases[name].__doc__.split())}")
            for name in faults.GROUPS[group].last if names else ():
                print(f"{name:34} {' '.join(faults.GROUPS[group].last[name].__doc__.split())}")
        for how, points in rounds.items():
            for name, point in points:
                print(f"{name:34} {point.says}; {cases.CUTS[how]}: {cases.end_of(how, point).result}")
        return 0

    folder = pathlib.Path(tempfile.mkdtemp(prefix="run.", dir=options.work))
    report, person, pairs, began = Report(folder), owner.Owner(folder), [], time.time()
    print(f"machines and logs: {folder}", flush=True)

    def stopped(*_):
        # The cases run in threads of their own, which would go on.
        for one in pairs:
            one.stop()
        print("stopped before the end", flush=True)
        os._exit(1)

    signal.signal(signal.SIGTERM, stopped)
    signal.signal(signal.SIGINT, stopped)

    def pair(name, memory):
        made = Pair(folder / name, options.work, person, memory, cases.LIMITS if name == "quiet" else None, pairs, options.keep)
        return Lab(made)

    known = concurrent.futures.Future()  # Why no move can be planned at all, as a verdict and a reason, or None.

    def quiet_pair():
        lab = None
        try:
            lab = pair("quiet", "14G")
            guest = lab.guest("plain", "probe")
            try:
                plan = lab.plan(guest, cases.Move("a", "b", cases.THERE))
                known.set_result(None if plan["go"] else ("FAIL", f"no-go: {plan['message']}"))
            except NotYet as error:
                known.set_result(("NOT IMPLEMENTED", error))
            jobs = {name: (lambda work=work: work(lab)) for name, work in selves.items()}
            side_by_side(lab, jobs | {case.name: (lambda case=case: quiet_case(lab, case)) for case in quiet})
            for name in restarts:
                report.run(name, lambda: lab.restart_all(name.split("/")[1]), lab.pair)
        finally:
            if not known.done():
                known.set_result(None)
            if lab:
                lab.pair.stop()

    def side_by_side(lab, jobs):
        with concurrent.futures.ThreadPoolExecutor(max(1, len(jobs))) as pool:
            concurrent.futures.wait([pool.submit(report.run, name, work, lab.pair) for name, work in jobs.items()])

    def story_pair():
        """A node takes 30 tenants, and 30 proposals in ten minutes. So the stories have a pair of their own."""
        if never := known.result():
            for name in told:
                report.add(name, never[0], 0, never[1])
            return
        lab = pair("stories", "14G")
        try:
            side_by_side(lab, {name: (lambda work=work: work(lab)) for name, work in told.items()})
            report.run(AFTER_STORIES, lambda: lab.restart_all("daemons"), lab.pair)
        finally:
            lab.pair.stop()

    def cut_pair(how, points):
        if never := known.result():
            for name, _ in points:
                report.add(name, never[0], 0, never[1])
            return
        lab = pair(how, "14G")
        try:
            cut_round(lab, report, how, points)
        finally:
            lab.pair.stop()

    def fault_pair(name, names):
        """These cut the network, the power or the release of a whole node, so they have a pair of their own."""
        group = faults.GROUPS[name]
        if never := known.result():
            for one in [*names, *group.last]:
                report.add(one, never[0], 0, never[1])
            return
        lab = pair(name, "14G")
        try:
            group.run(lab, report, {one: group.cases[one] for one in names})
            for one, work in group.last.items():
                report.run(one, lambda: work(lab), lab.pair)
        finally:
            lab.pair.stop()

    def guarded(name, names, work, *args):
        """A pair that breaks fails its cases. They must not vanish from the summary."""
        try:
            work(*args)
        except Exception as error:
            traceback.print_exc()
            for one in names:
                if one not in report.rows:
                    report.add(one, "FAIL", 0, f"the pair {name} broke: {error}")

    try:
        with concurrent.futures.ThreadPoolExecutor(options.pairs) as pool:
            jobs = [pool.submit(guarded, "quiet", [*selves, *(case.name for case in quiet), *restarts], quiet_pair)]
            # The one with the longest wait comes first.
            jobs += [pool.submit(guarded, name, [*names, *faults.GROUPS[name].last], fault_pair, name, names) for name, names in groups.items() if names]
            if told:
                jobs.append(pool.submit(guarded, "stories", [*told, AFTER_STORIES], story_pair))
            jobs += [pool.submit(guarded, how, [name for name, _ in points], cut_pair, how, points) for how, points in rounds.items() if points]
            concurrent.futures.wait(jobs)
    finally:
        for one in pairs:
            one.stop()
        if not options.keep:
            (folder / "test-owner").unlink(missing_ok=True)
    code = report.end()
    print(f"{(time.time() - began) / 60:.1f} minutes")
    return code


if __name__ == "__main__":
    sys.exit(main())
