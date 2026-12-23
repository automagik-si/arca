"""The cases: what is done to a guest, and how it must end. proof.py walks through them.

A guest starts on node A. `End` says what `instance_move_status` must answer and
which node's copy counts after it; the checks that follow never ask Arca.
"""
import typing


class End(typing.NamedTuple):
    result: str
    owner: str | None  # None: held, so both copies stay and neither runs.
    lost: tuple = ()  # The nodes whose records are given up: a trial that was taken back.
    stop: str | None = None  # How the guest was stopped on the source, where the case is about that.


class Move(typing.NamedTuple):
    source: str
    target: str
    end: End
    into: str | None = None  # The label of a new tenant for this one machine.
    lower: bool = False
    same_disk: bool = False  # Compare the two whole disks before the target boots its copy.
    doubt: End | None = None  # The right end if the guest answered at first, or if nobody looked for longer than UNSEEN.
    # The kernel answers on the new address until init sets another one. Let the target ask only after that.
    init_first: bool = False
    never: str | None = None  # What the guest must never have said on the target if it is given back.
    late: tuple | None = None  # A question on the target, by command and point, that takes LATE seconds during the trial.


class Refuse(typing.NamedTuple):
    """The plan must say no, with these words, and change nothing."""
    source: str
    target: str
    words: str


class Keep(typing.NamedTuple):
    """The owner chooses the copy of a held machine."""
    copy: str
    end: End


class Finish(typing.NamedTuple):
    """The owner's second card: the source's copy goes."""


class Case(typing.NamedTuple):
    name: str
    guest: str
    steps: tuple = ()
    running: bool = True
    mate: bool = False  # A second machine in the same tenant, which must not notice anything.
    memory: str | None = None  # The tenant's limit, where the case is about limits.


THERE = End("moved", "b")
HOME = End("moved", "a")
BACK = End("rolled_back", "a", lost=("b",))
HELD = End("held", None)
# In less than this a guest cannot boot, answer and go down again (OPERATING.md). After a longer gap nobody can say.
UNSEEN = 5
LATE = 8
# Node B can promise 64 GiB to its tenants.
LIMITS = {"b": {"memory": "64GiB"}}

# Side by side in one pair.
QUIET = [
    Case("there-and-back", "plain", (Move("a", "b", THERE), Move("b", "a", HOME))),
    Case("stopped", "plain", (Move("a", "b", End("moved", "b", stop="was_stopped")),), running=False),
    Case("killed-guest", "stubborn", (Move("a", "b", End("moved", "b", stop="power_cut")),)),
    Case("fixed-address", "fixed", (Move("a", "b", BACK, doubt=HELD, init_first=True),)),
    Case("fixed-address/slow-boot", "slow", (Move("a", "b", HELD),)),
    Case("network-after-trial", "late", (Move("a", "b", BACK, doubt=HELD, init_first=True, never="NETWORK UP"),)),
    Case("late-look/state", "fixed", (Move("a", "b", HELD, init_first=True, late=("cold-status", "before")),)),
    Case("late-look/answer", "fixed", (Move("a", "b", HELD, init_first=True, late=("guest-answers", "after")),)),
    Case("silent", "silent", (Move("a", "b", THERE),)),
    Case("holes", "holes", (Move("a", "b", THERE, same_disk=True),)),
    Case("held/keep-source", "deaf", (Move("a", "b", HELD), Keep("source", BACK))),
    Case("held/keep-target", "deaf", (Move("a", "b", HELD), Keep("target", THERE))),
    Case("held/dies-on-target", "dies", (Move("a", "b", HELD),)),
    Case("one-of-two", "plain", (Move("a", "b", THERE),), mate=True),
    Case("one-into-a-new-tenant", "plain", (Move("a", "b", THERE, into="One of its own"), Move("b", "a", HOME)), mate=True),
    Case("limits/too-small", "plain", (Refuse("a", "b", "memory"),), memory="100GiB"),
    Case("limits/lowered", "plain", (Move("a", "b", THERE, lower=True),), memory="90GiB"),
    Case("finished", "plain", (Move("a", "b", THERE), Finish())),
]


class Point(typing.NamedTuple):
    """Where a move is held: at a helper command of one node, before or after it ran, or in the middle of its output."""
    name: str
    node: str
    command: str
    when: str
    says: str
    turn: int = 1  # Moves of a later turn start once the earlier ones are held or have arrived. They would be in their way.
    finish: bool = False  # The move is over, and its finish is held here.
    alone: bool = False  # Held here, the daemon lets nothing else write. So each of these is cut by itself, after the others.


POINTS = [
    Point("taken", "b", "cold-prepare", "after", "B took the machine, A does not know it yet", 3),
    Point("copying", "a", "cold-send-running", "middle", "in the first round", 2),
    Point("copied", "a", "guest-answers", "before", "the rounds are done, nothing was stopped"),
    Point("stopping", "a", "wait", "before", "the guest was asked to stop"),
    Point("stopped", "a", "cold-send-last", "before", "before the last round"),
    Point("last", "a", "cold-send-last", "middle", "in the last round", 2),
    Point("handed", "a", "cold-send-last", "after", "B has the signed handover, A does not know it yet", 2),
    Point("trying", "b", "cold-begin", "before", "before the trial"),
    Point("started", "b", "guest-answers", "before", "the guest runs on B and was not asked anything"),
    Point("judged", "b", "cold-decide", "before", "B saw the guest run"),
    Point("decided", "b", "cold-decide", "after", "B keeps the guest, A does not know it yet"),
    Point("settled", "a", "hot-settle", "after", "A gave its copy up"),
    Point("finishing", "a", "hot-finish", "after", "the owner finished the move, and A's disk is gone", finish=True),
]
# The other steps between the call of a finish and its answer. They are cut on the node that works on it.
FINISHES = [
    Point("finish-called", "a", "cold-status", "before", "the finish was called, and A did not look at anything yet", finish=True),
    Point("finish-deleting", "a", "hot-finish", "before", "A is about to delete its disk", finish=True),
    Point("finish-cleaning", "a", "clean", "before", "A's disk is gone and its record is not", finish=True, alone=True),
    Point("finish-removing", "a", "remove", "before", "A is about to remove what is left of the machine", finish=True, alone=True),
    Point("finish-removed", "a", "remove", "after", "only the record is left on A", finish=True, alone=True),
]
# The same for a guest that will not pass its check: after a cut trial it is held, never given back.
FIXED = Point("started-fixed", "b", "guest-answers", "before", "the guest runs on B on another address than it has inside")

# What is cut, once every move of the round is held at its own point.
CUTS = {
    "daemon-a": "arca is killed on A", "daemon-b": "arca is killed on B",
    "link-a": "the Link process is killed on A", "link-b": "the Link process is killed on B",
    "node-a": "A loses its power", "node-b": "B loses its power",
    "cable": "nothing passes between A and B for 20 s",
    "helper": "the held helper is killed; receiver/ kills the one on the other side",
}
# The points at which A takes the machine back after a cut. After every other one, the move goes on and ends on B.
TAKEN_BACK = {
    # A does not keep the owner's approval, so it cannot ask B again. Once it began to stop the guest, it starts it again.
    "daemon-a": {"taken", "stopping", "stopped", "last"},
    "node-a": {"taken", "stopping", "stopped", "last"},
    "helper": {"taken", "copied", "stopping"},
}


def points_of(cut):
    """The points of one round, each with the side whose helper dies there."""
    found = [(f"cut/{cut}/{point.name}", point) for point in POINTS]
    if cut in ("daemon-b", "node-b"):
        found.append((f"cut/{cut}/{FIXED.name}", FIXED))
    if cut in ("daemon-a", "node-a", "helper"):
        found += [(f"cut/{cut}/{point.name}", point) for point in FINISHES]
    if cut == "helper":
        found += [(f"cut/receiver/{point.name}", point) for point in POINTS if point.when == "middle"]
    return found


def end_of(cut, point):
    if point is FIXED:
        return HELD
    # Before the handover B ran nothing, so a machine that A takes back loses nothing.
    return End("rolled_back", "a") if point.name in TAKEN_BACK.get(cut, ()) else THERE
