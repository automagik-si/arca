"""Cases that cut the network, the power or the release of a whole node, or that wait long.

They would disturb every case beside them, so each group has a pair of its own. README.md says for each case which
rule of Arca it must catch if that rule is taken away.
"""
import concurrent.futures, time, typing

import cases, checks, stories
from checks import Broken, NotYet, now_on
from rig import ENGINE, Refused

MARKS = f"{ENGINE}/jails/arca-workspace-disks"
AWAY, MOVED, HELD = stories.AWAY, cases.THERE, cases.HELD
# Nothing of the guest ever ran on B, so nothing is given up.
STAYED = cases.End("rolled_back", "a")
STAYS = cases.Move("a", "b", STAYED)
# A asks B again after 5 s, then 10 s, up to 5 minutes. So this is longer than the longest pause and one more try.
CLEARED = 400
# How long A goes on with a round that gets nowhere (source.rs: LAST_PATIENCE, COPY_PATIENCE), and some more.
LAST_ROUND, COPY = 11 * 60 + 120, 31 * 60 + 120
OLD_SAYS = "invalid workspace disk ownership marker"
COPYING, COPIED, STOPPED, LAST, HANDED = (stories.POINTS[name] for name in ("copying", "copied", "stopped", "last", "handed"))
TRYING, STARTED = stories.POINTS["trying"], stories.POINTS["started"]


def nothing_on_b(lab, guest):
    """No file, no record and no tenant of the machine is left on B."""
    lab.gone(guest, "b")
    if any(one["id"] == guest.tenant for one in lab.pair.b.call("tenant_list")["tenants"]):
        raise Broken(f"node b still has the tenant {guest.tenant}")


def clears_itself(lab, guest):
    """B gets rid of the machine without any call of the owner."""
    def clear():
        try:
            nothing_on_b(lab, guest)
            return True
        except Broken as error:
            seen[:] = [str(error)]
            return False

    seen, began = ["it never answered"], time.time()
    try:
        lab.until(clear, CLEARED, "b did not clear itself")
    except Broken as error:
        raise Broken(f"{error} in {CLEARED} s: {seen[0]}") from None
    return f"b was clear after {time.time() - began:.0f} s"


def never_stopped(guest, before):
    """The guest's Firecracker on A is the one from before, and none ever ran on B."""
    if (now := guest.alive()) != before or len(before) != 1:
        raise Broken(f"the guest was stopped or started: {before}, then {now}")


def never_on_b(guest):
    if ran := [span for span in guest.alive() if span[0] == "b"]:
        raise Broken(f"the guest ran on b: {ran}")


def refused(work, what, *words):
    """The call must say no, with one of these words if there are any."""
    try:
        answer = work()
    except Refused as error:
        if words and not any(word in str(error) for word in words):
            raise Broken(f"{what} was refused for another reason: {error}") from None
        return str(error)
    raise Broken(f"{what} was done: {str(answer)[:300]}")


def removals(guest):
    return ("service_remove", {"tenant": guest.tenant, "name": guest.name}), ("tenant_remove", {"id": guest.tenant})


def not_removed(lab, guest, move):
    """B refuses to remove a machine that may still come. Answers what it said."""
    return [refused(lambda: lab.pair.approve(lab.pair.b, verb, **args), f"{verb} on b", move) for verb, args in removals(guest)]


def told_the_way(said):
    """Each refusal names the node that has the move, and how the move ends without that node."""
    for why in said:
        if missing := [word for word in ("InstanceMoving", "node-a", "instance_move_finish") if word not in why]:
            raise Broken(f"the refusal on b does not name {missing}: {why}")


def end_there(lab, guest, move):
    """The owner's card on B that ends a move whose source is gone. Then B has nothing of the machine."""
    answer = lab.finish(move, node="b", keep="source")
    if len(answer["deleted"]) != 1 or not answer["deleted"][0].endswith(f"/{guest.name}") or answer["kept"]:
        raise Broken(f"the card on b answered {answer}")
    nothing_on_b(lab, guest)


def goes_and_is_removed(lab, guest):
    """Move the machine again, finish that move, and remove the machine and its tenant from B."""
    move = lab.start(guest, AWAY)
    lab.result(AWAY, move, MOVED)
    lab.check(guest, MOVED)
    lab.finish(move)
    lab.gone(guest, "a")
    lab.check(guest, MOVED)
    # The owner wants it gone. From here on it is no machine that the checks could look for.
    lab.guests.remove(guest)
    # Arca does one removal after the other, and each stop takes 35 s. All at once would pass the limit of a call.
    with lab.planning:
        for verb, args in removals(guest):
            if lab.pair.approve(lab.pair.b, verb, **args).get("removed") is not True:
                raise Broken(f"{verb} on b did not remove it")
    nothing_on_b(lab, guest)


def restarted(lab):
    """both nodes lose power: every machine of the cases above is where it was, and nothing starts on the other side"""
    if not any(guest.end for guest in lab.guests):
        raise NotYet("no machine of these cases got this far")
    return lab.restart_all("power")


# ---- drop/: A tells B to forget a machine that stays on A, and B does not hear it. One after the other.

def lost_drop(lab, how, restart=None):
    """The move fails before the stop, because A's helper is killed, and at that moment B cannot be told."""
    guest, a, b = lab.guest("plain"), lab.pair.a, lab.pair.b
    lab.hold(guest, COPIED)
    move = lab.start(guest, STAYS)
    lab.held(guest, COPIED)
    before, busy = guest.alive(), f"{guest.id}.busy"
    if how == "link":
        a.cable(False)
    else:
        # As another machine's helper would: all machines whose IDs begin alike share this lock.
        b.sh(f"touch /run/proof/hold/{busy}")
        lab.aside("b", f"flock {MARKS}/{guest.id[4:6]}.lock sh -c 'touch /run/proof/held/{busy}; while [ -e /run/proof/hold/{busy} ]; do sleep 0.05; done'")
        lab.until(lambda: b.run(f"test -e /run/proof/held/{busy}")[0] == 0, 30, "the lock on b was never taken")
    try:
        lab.die(guest, COPIED)
        lab.result(STAYS, move, STAYED)
        never_stopped(guest, before)
        there = lab.left(guest, "b")
        if not there["files"] or not there["record"]:
            raise Broken(f"b has only {there}, so the request got through and this case shows nothing")
        said = not_removed(lab, guest, move)
        if restart:
            node = lab.pair.nodes[restart]
            node.wait_boot(node.power_cut())
            node.wait_arca(120)
            if (after := lab.left(guest, "b")) != there:
                raise Broken(f"b had {there}, and {after} after the restart of {restart}, although nobody could tell it anything")
    finally:
        a.cable(True) if how == "link" else b.sh(f"rm -f /run/proof/hold/{busy}")
    note = clears_itself(lab, guest)
    if restart == "a":
        # It started its machines again after the power cut.
        lab.until(lambda: now_on(guest) == {"a"}, 90, "a did not start the guest again")
        never_on_b(guest)
    else:
        never_stopped(guest, before)
    lab.check(guest, STAYED)
    # Last, so that a wrong word does not hide what B did.
    told_the_way(said)
    return note


def drop_lost_by_link(lab):
    """the network is gone when the move fails: B keeps what it has, refuses to remove it and names the way out; with the network back it clears itself"""
    return lost_drop(lab, "link")


def drop_lost_restart_a(lab):
    """the same, and A loses its power before the network is back"""
    return lost_drop(lab, "link", "a")


def drop_lost_restart_b(lab):
    """the same, and B loses its power before the network is back"""
    return lost_drop(lab, "link", "b")


def drop_lost_by_helper(lab):
    """another helper on B holds the lock of the machine's records for longer than B waits: B clears itself once the lock is free"""
    return lost_drop(lab, "helper")


# ---- word/

def cut_before_the_mark(lab):
    """A loses its power in the handover, after the word for older releases was written and before the mark that is the fence: the machine runs on A, and the word is gone"""
    guest, a = lab.guest("plain"), lab.pair.a
    lab.hold(guest, LAST)
    move = lab.start(guest, STAYS)
    lab.held(guest, LAST)
    lab.into_the_middle([(guest, LAST)])
    lab.aside("a", f"python3 /payload/node/word.py {guest.id} > /run/proof/looks/{guest.id}.word 2>&1")
    held = lambda what: a.run(f"test -e /run/proof/held/{guest.id}.{what}")[0] == 0
    lab.until(lambda: held("watched"), 30, "nothing watches the folder of the marks")
    # At its next boot the node shall wait, so that the files can be seen as the power cut left them.
    a.sh("systemctl disable --quiet arca arca-link; sync")
    try:
        lab.release(guest, LAST)
        lab.until(lambda: held("word"), 60, "the word was never there without the mark")
        a.wait_boot(a.power_cut())
        found = a.sh(f"cat {MARKS}/{guest.id}; test ! -e {MARKS}/{guest.id}.moved || echo ' and the mark'").strip()
        if found != "moved":
            raise Broken(f"after the power cut the marker reads {found!r}, so this case shows nothing")
        if now_on(guest):
            raise Broken("the guest runs before its node does")
    finally:
        a.sh("systemctl enable --quiet arca arca-link && systemctl start arca arca-link", 120)
    a.wait_arca(120)
    lab.result(STAYS, move, STAYED)
    lab.until(lambda: now_on(guest) == {"a"}, 90, "a did not start the guest again")
    never_on_b(guest)
    lab.check(guest, STAYED)
    if left := a.sh(f"cd {MARKS}; ls {guest.id} {guest.id}.moved 2>/dev/null; true").split():
        raise Broken(f"node a still has {left}, so an older release would not start this machine")
    return clears_itself(lab, guest)


# ---- gone/

def source_gone(lab):
    """A is off for good, once before the stop, once after it and once after the handover: the card on B clears the first two and is refused for the third, which runs on B. Then A comes back after all: the first two run on A"""
    a, b = lab.pair.a, lab.pair.b
    points = {"copied": COPIED, "stopped": STOPPED, "handed-over": TRYING}
    guests = {name: lab.guest("plain", name) for name in points}
    steps = {name: AWAY if name == "handed-over" else STAYS for name in points}
    moves, said = {}, []
    for name, guest in guests.items():
        lab.hold(guest, points[name])
        moves[name] = lab.start(guest, steps[name])
    for name, guest in guests.items():
        lab.held(guest, points[name])
        guest.read_console()
    boot = a.power_cut(stays_off=True)
    try:
        for name in ("copied", "stopped"):
            guest, move = guests[name], moves[name]
            said += not_removed(lab, guest, move)
            refused(lambda: b.call("instance_move_status", move=move), "the status of the move on b", "node-a")
            end_there(lab, guest, move)
            refused(lambda: lab.finish(move, node="b", keep="source"), "a second card on b", "no such machine")
            # Its names are free for what comes from elsewhere.
            b.call("tenant_create", id=guest.tenant)
            lab.pair.approve(b, "tenant_remove", id=guest.tenant)
            nothing_on_b(lab, guest)
        guest, move = guests["handed-over"], moves["handed-over"]
        before = lab.left(guest, "b")
        refused(lambda: lab.finish(move, node="b", keep="source"), "the card for a machine that was handed over", "handed over")
        if (after := lab.left(guest, "b")) != before or not before["record"]:
            raise Broken(f"the refused card changed node b: {before}, then {after}")
        lab.release(guest, TRYING)
    finally:
        a.power_on()
    a.wait_boot(boot)
    a.wait_arca(120)
    for name, guest in guests.items():
        end = steps[name].end
        lab.result(steps[name], moves[name], end)
        lab.until(lambda: now_on(guest) == {end.owner}, 90, f"{name}: node {end.owner} did not start the guest")
        lab.check(guest, end)
        if end is STAYED:
            never_on_b(guest)
            nothing_on_b(lab, guest)
    told_the_way(said)


def moved_again(lab):
    """every machine above that stayed on A moves to B after all, the move is finished, and service_remove and tenant_remove work on B"""
    guests = [guest for guest in lab.guests if guest.end == STAYED]
    if not guests:
        raise NotYet("no machine of these cases got this far")
    with concurrent.futures.ThreadPoolExecutor(len(guests)) as pool:
        for done in [pool.submit(goes_and_is_removed, lab, guest) for guest in guests]:
            done.result()
    return f"{len(guests)} machines"


def one_by_one(lab, report, works):
    for name, work in works.items():
        report.run(name, lambda: work(lab), lab.pair)


# ---- card/: the owner ends the move on B, and A is there all the time. Side by side.

def card_between_rounds(lab):
    """the card on B when the copy is done and nothing was stopped: B is clear, A's guest is never stopped, and the machine can move again"""
    guest = lab.guest("plain")
    lab.hold(guest, COPIED)
    move = lab.start(guest, STAYS)
    lab.held(guest, COPIED)
    before = guest.alive()
    end_there(lab, guest, move)
    lab.release(guest, COPIED)
    lab.result(STAYS, move, STAYED)
    never_stopped(guest, before)
    lab.check(guest, STAYED)
    nothing_on_b(lab, guest)
    move = lab.start(guest, AWAY)
    lab.result(AWAY, move, MOVED)
    lab.check(guest, MOVED)


def card_in_a_round(lab):
    """the card on B while a round comes in: refused, nothing changes, and the move ends on B"""
    guest = lab.guest("plain")
    lab.hold(guest, COPYING)
    move = lab.start(guest, AWAY)
    lab.held(guest, COPYING)
    with lab.planning:
        lab.into_the_middle([(guest, COPYING)])
        before = lab.left(guest, "b")
        why = refused(lambda: lab.finish(move, node="b", keep="source"), "the card while a round comes in", "in progress")
        if (after := lab.left(guest, "b")) != before or not before["record"]:
            raise Broken(f"the refused card changed node b: {before}, then {after}")
    lab.release(guest, COPYING)
    lab.result(AWAY, move, MOVED)
    lab.check(guest, MOVED)
    return why


def card_after_the_stop(lab):
    """the card on B when A has stopped the guest and did not send the last round: no round gets in, and after 10 minutes A starts the guest again"""
    guest = lab.guest("plain")
    lab.hold(guest, STOPPED)
    move = lab.start(guest, STAYS)
    lab.held(guest, STOPPED)
    end_there(lab, guest, move)
    lab.release(guest, STOPPED)
    lab.result(STAYS, move, STAYED, LAST_ROUND)
    never_on_b(guest)
    lab.check(guest, STAYED)
    nothing_on_b(lab, guest)
    first, second = guest.alive()
    return f"the guest was off for {second[2] - first[3]:.0f} s"


def card_during_the_copy(lab):
    """the card on B between two tries of a round that was cut: A's guest is never stopped, and after 30 minutes A gives up"""
    guest, a, b = lab.guest("plain"), lab.pair.a, lab.pair.b
    pause = COPYING._replace(when="before", says="before the next try of the round")
    lab.hold(guest, COPYING)
    move = lab.start(guest, STAYS)
    lab.held(guest, COPYING)
    before = guest.alive()
    lab.hold(guest, pause)
    a.sh(f"pkill -9 -f '[w]orkspace cold-send {guest.id}'; true")
    lab.release(guest, COPYING)
    lab.held(guest, pause)
    lab.until(lambda: b.run(f"pgrep -f '[w]orkspace hot-receive {guest.id}'")[0] != 0, 150, "b still receives the cut round")
    if not any(".cold" in file for file in lab.files(guest, "b")):
        raise Broken("b has no part of the disk, so this case shows nothing")
    end_there(lab, guest, move)
    lab.release(guest, pause)
    row = lab.result(STAYS, move, STAYED, COPY)
    never_stopped(guest, before)
    lab.check(guest, STAYED)
    nothing_on_b(lab, guest)
    return row["reason"]


def side_by_side(lab, report, works):
    with concurrent.futures.ThreadPoolExecutor(len(works)) as pool:
        concurrent.futures.wait([pool.submit(report.run, name, lambda work=work: work(lab), lab.pair) for name, work in works.items()])


# ---- older/: A goes back to a release before the first move, with all these machines at once, and then forward again.

class Older(typing.NamedTuple):
    """Where the machine is when A goes back. Without a point its move is over."""
    kind: str
    end: cases.End
    point: cases.Point | None = None
    remove: bool = True  # Whether the owner also tries to remove it on the older release.


def settles(lab, guest, move):
    lab.result(AWAY, move, MOVED)


def older_handed(lab, guest, move):
    """A goes back to an older release after the handover, before it knows of it: the old copy does not start by itself or by hand and cannot be removed; with this release again the move ends on B"""
    settles(lab, guest, move)
    lab.check(guest, MOVED)


def older_trying(lab, guest, move):
    """the same during the trial, which B ends while A runs the older release"""
    settles(lab, guest, move)
    lab.check(guest, MOVED)


def older_moved(lab, guest, move):
    """the same after the move ended; with this release again the finish deletes A's copy"""
    settles(lab, guest, move)
    lab.finish(move)
    lab.gone(guest, "a")
    lab.check(guest, MOVED)


def older_held(lab, guest, move):
    """the same while the machine is held; with this release again the owner takes A's copy back, and it could move again"""
    lab.result(cases.Move("a", "b", HELD), move, HELD)
    lab.check(guest, HELD)
    lab.finish(move, keep="source")
    lab.result(cases.Move("a", "b", cases.BACK), move, cases.BACK)
    lab.check(guest, cases.BACK)
    if not (plan := lab.plan(guest, AWAY))["go"]:
        raise Broken(f"the machine is home, but it cannot move any more: {plan['message']}")


def older_removal(lab, guest, move):
    """the same while it is held, and on the older release the owner also tried service_remove, which was refused"""
    older_held(lab, guest, move)


OLDER = {
    older_handed: Older("plain", MOVED, HANDED),
    older_trying: Older("plain", MOVED, STARTED),
    older_moved: Older("plain", MOVED),
    older_held: Older("deaf", HELD, remove=False),
    older_removal: Older("deaf", HELD),
}


def install(node, daemon, helper):
    """Put another release on a node, and let it boot with that one."""
    node.sh(f"systemctl stop arca arca-link; install -m 0755 {daemon} /usr/local/bin/arca && install -m 0755 {helper} /usr/local/sbin/arca-fc-helper && sync", 200)
    boot = node.power_cut()
    since = time.time()
    node.wait_boot(boot)
    node.wait_arca(120)
    return since


def knows_moves(node, guest):
    return node.run(f"/usr/local/sbin/arca-fc-helper workspace cold-status {guest.id}")[0] == 0


def old_copy(lab, guest):
    """A's files of the machine, and what is in its disk."""
    return lab.files(guest, "a"), [(disk["path"], disk["sum"], disk["complete"]) for disk in guest.disks(lab.pair.a, "sums")]


def on_the_older(lab, guest, how, before, since):
    """The older release tried to start the old copy, and could neither start nor remove it."""
    a = lab.pair.a
    tried = f"journalctl -b -u arca --no-pager | grep 'workspace {guest.name} recovery' | grep -q '{OLD_SAYS}'"
    lab.until(lambda: a.run(tried)[0] == 0 or now_on(guest) & {"a"}, 120, "the older release never tried to start the old copy, so this case shows nothing")
    checks.stays_down(guest, "a", since)
    refused(lambda: a.call("instance_start", tenant=guest.tenant, service=guest.name), "instance_start on the older release", OLD_SAYS)
    if how.remove:
        refused(lambda: lab.pair.approve(a, "service_remove", tenant=guest.tenant, name=guest.name), "service_remove on the older release", OLD_SAYS)
    checks.stays_down(guest, "a", since)
    checks.one_firecracker(guest)
    if (after := old_copy(lab, guest)) != before:
        raise Broken(f"the older release changed the old copy: {before}, then {after}")


def back_and_forward(lab, report, works):
    a, ready, broken = lab.pair.a, {}, {}

    def again(error):
        raise error

    if a.run("test -x /payload/old/arca")[0]:
        for name in works:
            report.run(name, lambda: again(NotYet("the payload has no older release: OLD_ARCA and OLD_HELPER of payload.sh")), lab.pair)
        return

    def prepare(name, work):
        how = OLDER[work]
        guest = lab.guest(how.kind, name.split("/")[1])
        # The last thing the owner asked of it is a start. An older release takes that for more than the record's "stopped".
        a.call("instance_start", tenant=guest.tenant, service=guest.name)
        if how.point:
            lab.hold(guest, how.point)
        step = cases.Move("a", "b", how.end)
        move = lab.start(guest, step)
        if how.point:
            lab.held(guest, how.point)
        else:
            lab.result(step, move, how.end)
            lab.check(guest, how.end)
        return guest, move

    # It never moves, so the older release must start it. That shows that it starts what it may.
    stays = lab.guest("plain", "stays")
    lab.check(stays, cases.HOME)
    with concurrent.futures.ThreadPoolExecutor(len(works)) as pool:
        for name, wait in {name: pool.submit(prepare, name, work) for name, work in works.items()}.items():
            try:
                ready[name] = wait.result()
            except Exception as error:
                report.run(name, lambda: again(error), lab.pair)
    before = {}
    for name, (guest, _) in ready.items():
        guest.read_console()
        before[name] = old_copy(lab, guest)
    since = install(a, "/payload/old/arca", "/payload/old/arca-fc-helper")
    if knows_moves(a, stays):
        raise Broken("the older release knows the cold move, so these cases show nothing")
    lab.until(lambda: now_on(stays) == {"a"}, 120, "the older release did not start a machine that never moved")
    for name, (guest, _) in ready.items():
        how = OLDER[works[name]]
        try:
            on_the_older(lab, guest, how, before[name], since)
            if how.point is STARTED:
                # B ends the trial now, and cannot tell A.
                lab.release(guest, STARTED)
        except Exception as error:
            broken[name] = error
    install(a, "/payload/bin/arca", "/payload/arca-fc-helper")
    if not knows_moves(a, stays):
        raise Broken("the node does not have this release again")
    lab.until(lambda: now_on(stays) == {"a"}, 120, "this release did not start a machine that never moved")
    lab.check(stays, cases.HOME)

    def forward(name):
        if name in broken:
            raise broken[name]
        return works[name](lab, *ready[name])

    with concurrent.futures.ThreadPoolExecutor(max(1, len(ready))) as pool:
        concurrent.futures.wait([pool.submit(report.run, name, lambda name=name: forward(name), lab.pair) for name in ready])


class Group(typing.NamedTuple):
    """Cases that share a pair: how they run, and what comes after all of them."""
    run: typing.Callable
    cases: dict
    last: dict


# The first of them waits the longest.
GROUPS = {
    "card": Group(side_by_side, {
        "card/during-the-copy": card_during_the_copy,
        "card/after-the-stop": card_after_the_stop,
        "card/between-rounds": card_between_rounds,
        "card/in-a-round": card_in_a_round,
    }, {"card/then-restart": restarted}),
    "lost": Group(one_by_one, {
        "drop/link": drop_lost_by_link,
        "drop/link-then-a-restarts": drop_lost_restart_a,
        "drop/link-then-b-restarts": drop_lost_restart_b,
        "drop/busy-helper": drop_lost_by_helper,
        "word/power-cut": cut_before_the_mark,
        "gone/source": source_gone,
    }, {"gone/then-restart": restarted, "gone/moved-again": moved_again}),
    "older": Group(back_and_forward, {
        "older/handed": older_handed,
        "older/trying": older_trying,
        "older/moved": older_moved,
        "older/held": older_held,
        "older/refused-removal": older_removal,
    }, {"older/then-restart": restarted}),
}
