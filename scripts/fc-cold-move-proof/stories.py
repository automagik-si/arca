"""Cases with more than one move, or with a verb that comes at a bad time. Each is a function of a Lab.

A story ends with the same checks from outside as every other case. What a move
left behind is read from the disk and mark files of the node and from its list of
services.
"""
import cases
from checks import Broken, now_on
from rig import Refused

MOVED, HOME, KEPT_THERE = cases.THERE, cases.HOME, cases.End("rolled_back", "b")
AWAY, BACK_HOME = cases.Move("a", "b", MOVED), cases.Move("b", "a", HOME)
POINTS = {point.name: point for point in cases.POINTS}
BATCHES = "/var/lib/arca/vm-moves"


def refused_as_moving(work, move, what):
    """The verb must say no, because of exactly this move."""
    try:
        answer = work()
    except Refused as error:
        if "InstanceMoving" not in str(error) or move not in str(error):
            raise Broken(f"{what} was refused for another reason: {error}") from None
    else:
        raise Broken(f"{what} was done while {move} was open: {str(answer)[:200]}")


def removals_refused(lab, guest, move, verb="service_remove"):
    args = {"id": guest.tenant} if verb == "tenant_remove" else {"tenant": guest.tenant, "name": guest.name}
    for node in (lab.pair.b, lab.pair.a):
        refused_as_moving(lambda: lab.pair.approve(node, verb, **args), move, f"{verb} on {node.name}")


def removed_during(lab, verb, point):
    guest = lab.guest("plain")
    lab.hold(guest, point)
    move = lab.start(guest, AWAY)
    lab.held(guest, point)
    removals_refused(lab, guest, move, verb)
    lab.release(guest, point)
    lab.until(lambda: "b" in now_on(guest), 300, "the guest never started on b")
    removals_refused(lab, guest, move, verb)
    lab.result(AWAY, move, MOVED)
    lab.check(guest, MOVED)


def service_removed(lab):
    """an approved service_remove on either node, between two rounds of the copy and during the trial: refused, and the move ends on B"""
    removed_during(lab, "service_remove", POINTS["copied"])


def tenant_removed(lab):
    """an approved tenant_remove on either node, in the middle of a round and during the trial: refused, and the move ends on B"""
    removed_during(lab, "tenant_remove", POINTS["copying"])


def removed_while_held(lab):
    """both removals on either node while a held machine waits for the owner: refused, and the copy on B can still be chosen"""
    guest = lab.guest("deaf")
    held = cases.Move("a", "b", cases.HELD)
    move = lab.start(guest, held)
    lab.result(held, move, cases.HELD)
    for verb in ("service_remove", "tenant_remove"):
        removals_refused(lab, guest, move, verb)
    lab.check(guest, cases.HELD)
    lab.finish(move, keep="target")
    lab.result(AWAY, move, MOVED)
    lab.check(guest, MOVED)


def finished_on_the_way_home(lab):
    """the first move's finish, approved before the way home began, is called during it: nothing goes, the machine comes home, and only the way home is left to finish"""
    guest = lab.guest("plain")
    first = lab.start(guest, AWAY)
    lab.result(AWAY, first, MOVED)
    lab.check(guest, MOVED)
    a = lab.pair.a
    card = a.call("action_propose", action="instance_move_finish", args={"move": first})
    approval = lab.pair.person.approve("node-a", card)

    # Between two rounds, where no helper works on the machine and could say no by itself.
    point = cases.Point("home", "b", "guest-answers", "before", "the rounds of the way home are done, nothing was stopped")
    lab.hold(guest, point)
    way = lab.start(guest, BACK_HOME)
    lab.held(guest, point)
    before = lab.left(guest, "a")
    if not any("ws-" in file for file in before["files"]) or not before["record"]:
        raise Broken(f"node a has no old disk or no record to begin with: {before}")
    offer = lab.status(AWAY, first)["finish"]
    if offer["available"] or offer["deletes"] or way not in str(offer["reason"]):
        raise Broken(f"the first move is on offer while the machine is on its way home: {offer}")
    answer = a.call("action_approve", plan=card["id"], approval=approval)["result"]
    if answer["deleted"] or way not in str(answer["kept"]):
        raise Broken(f"the finish answered {answer}")
    if (after := lab.left(guest, "a")) != before:
        raise Broken(f"the finish changed node a: {before}, then {after}")
    refused_as_moving(lambda: a.call("action_propose", action="instance_move_finish", args={"move": first}), way, "a new card for the finish")
    lab.release(guest, point)

    lab.result(BACK_HOME, way, HOME)
    lab.check(guest, HOME)
    offer = lab.status(AWAY, first)["finish"]
    if offer["available"] or "came back" not in offer["reason"]:
        raise Broken(f"the first move is still on offer: {offer}")
    runs = guest.alive()
    lab.finish(way, node="b")
    lab.gone(guest, "b")
    lab.check(guest, HOME)
    if guest.alive() != runs:
        raise Broken("the guest was restarted by the finish")


def one_of_a_batch(lab):
    """two machines went in one move, and one of them is on its way home when the owner finishes it: the copy of the other one goes, the copy of this one stays"""
    guest = lab.guest("plain")
    other = lab.guest("plain", "two", guest.tenant)
    both, a = (guest, other), lab.pair.a
    first = lab.start(guest, AWAY, others=[other])
    lab.until(lambda: lab.status(AWAY, first).get("endedAt"), 600, "the move of two machines did not end in 600 s")
    ends = {row["name"]: row["result"] for row in lab.status(AWAY, first)["instances"]}
    if ends != {one.name: "moved" for one in both}:
        raise Broken(f"the two machines ended as {ends}")
    for one in both:
        lab.check(one, MOVED)

    point = cases.Point("home", "b", "guest-answers", "before", "the rounds of the way home are done, nothing was stopped")
    lab.hold(guest, point)
    way = lab.start(guest, BACK_HOME)
    lab.held(guest, point)
    before, runs = lab.left(guest, "a"), other.alive()
    offer = lab.status(AWAY, first)["finish"]
    if not offer["available"] or guest.name in str(offer["deletes"]) or other.name not in str(offer["deletes"]):
        raise Broken(f"the first move offers {offer}")
    card = a.call("action_propose", action="instance_move_finish", args={"move": first})
    if "Kept for now" not in str(card):
        raise Broken(f"the card does not say what is kept: {card}")
    with lab.planning:
        answer = a.call("action_approve", plan=card["id"], approval=lab.pair.person.approve("node-a", card))["result"]
    if len(answer["deleted"]) != 1 or not answer["deleted"][0].endswith(f"/{other.name}") or way not in str(answer["kept"]):
        raise Broken(f"the finish answered {answer}")
    lab.gone(other, "a")
    if (after := lab.left(guest, "a")) != before:
        raise Broken(f"the finish changed the machine on its way home: {before}, then {after}")
    lab.release(guest, point)

    lab.result(BACK_HOME, way, HOME)
    lab.check(guest, HOME)
    lab.check(other, MOVED)
    if other.alive() != runs:
        raise Broken("the other guest was restarted")
    if (offer := lab.status(AWAY, first)["finish"])["available"]:
        raise Broken(f"the first move is still on offer: {offer}")
    lab.finish(way, node="b")
    lab.gone(guest, "b")
    lab.check(guest, HOME)
    lab.check(other, MOVED)


def lose_record(lab, guest, move):
    """Get past the guard: put the target's file of the move aside, remove the record with the verb, and put the file back."""
    b = lab.pair.b
    file = f"{BATCHES}/" + b.sh(f"ls {BATCHES} | grep '^{move.removeprefix('mv-')}.*json$'").strip()
    with lab.planning:  # An address that comes free on B changes the plans that are not taken yet.
        b.sh(f"mv {file} {file}.aside")
        try:
            lab.pair.approve(b, "service_remove", tenant=guest.tenant, name=guest.name)
        finally:
            b.sh(f"mv {file}.aside {file}")
    if lab.left(guest, "b")["record"]:
        raise Broken("the record is still there, so this case shows nothing")


def record_lost(lab, point):
    guest = lab.guest("plain")
    lab.hold(guest, point)
    back = cases.End("rolled_back", "a")
    move = lab.start(guest, AWAY)
    lab.held(guest, point)
    lose_record(lab, guest, move)
    lab.release(guest, point)
    row = lab.result(AWAY, move, back, 300)
    lab.check(guest, back)
    if ran := [span for span in guest.alive() if span[0] == "b"]:
        raise Broken(f"the guest ran on b without a record: {ran}")
    lab.gone(guest, "b")
    return guest, row["reason"]


def record_lost_before(lab):
    """B's record goes behind Arca's back before the stop: A takes the machine back, and the guest was never stopped"""
    guest, why = record_lost(lab, POINTS["copied"])
    if len(spans := guest.alive()) != 1:
        raise Broken(f"the guest was stopped: {spans}")
    return why


def record_lost_after(lab):
    """the same between the stop and the trial: B says that it never ran there, and A starts the guest again"""
    return record_lost(lab, POINTS["stopped"])[1]


def way_home_fails(lab):
    """A to B, then a way home on which the guest does not come up on A. It runs on B again, and A has nothing of it."""
    guest = lab.guest("plain")
    first = lab.start(guest, AWAY)
    lab.result(AWAY, first, MOVED)
    lab.check(guest, MOVED)
    lab.stillborn(guest, "a")
    fails = cases.Move("b", "a", KEPT_THERE)
    way = lab.start(guest, fails)
    lab.result(fails, way, KEPT_THERE)
    lab.pair.a.sh(f"test -e /run/proof/looks/{guest.id}.stillborn")
    lab.check(guest, KEPT_THERE)
    lab.gone(guest, "a")
    return guest, first


def home_again(lab):
    """a way home fails on A, and the next one succeeds"""
    guest, _ = way_home_fails(lab)
    way = lab.start(guest, BACK_HOME)
    lab.result(BACK_HOME, way, HOME)
    lab.check(guest, HOME)
    lab.finish(way, node="b")
    lab.gone(guest, "b")
    lab.check(guest, HOME)


def finished_after_a_failed_way_home(lab):
    """a way home fails on A, and then the first move is finished: B's guest runs on"""
    guest, first = way_home_fails(lab)
    runs = guest.alive()
    answer = lab.finish(first)
    if len(answer["deleted"]) != 1 or answer["kept"]:
        raise Broken(f"the finish answered {answer}")
    if lab.status(AWAY, first)["finish"]["available"]:
        raise Broken("the finished move is still on offer")
    lab.gone(guest, "a")
    lab.check(guest, MOVED)
    if guest.alive() != runs:
        raise Broken("the guest was restarted by the finish")


def planned_again(lab):
    """a stopped machine whose move failed twice is planned again and moves, although nothing differs from plan to plan"""
    guest, point, back = lab.guest("plain", running=False), POINTS["taken"], cases.End("rolled_back", "a")
    with lab.planning:  # Another move would change the target, and with it the plan.
        for _ in range(2):
            lab.hold(guest, point)
            move = lab.start(guest, AWAY, point)
            lab.held(guest, point)
            lab.die(guest, point)
            lab.result(AWAY, move, back)
            lab.pair.b.sh(f"rm /run/proof/held/{guest.id}.{point.command}.{point.when}")
            # A calls the move over a moment before B has put away what it made. Until then a new plan is a no-go.
            lab.until(lambda: not any(lab.left(guest, "b").values()), 30, "b did not put away what it made for the failed move")
        lab.check(guest, back)
        move = lab.start(guest, AWAY)
    lab.result(AWAY, move, cases.End("moved", "b", stop="was_stopped"))
    lab.check(guest, MOVED)


CASES = {
    "removed/service": service_removed,
    "removed/tenant": tenant_removed,
    "removed/held": removed_while_held,
    "finish/on-the-way-home": finished_on_the_way_home,
    "finish/one-of-a-batch": one_of_a_batch,
    "lost/before-the-stop": record_lost_before,
    "lost/after-the-stop": record_lost_after,
    "home-fails/again": home_again,
    "home-fails/finish": finished_after_a_failed_way_home,
    "stopped/planned-again": planned_again,
}
