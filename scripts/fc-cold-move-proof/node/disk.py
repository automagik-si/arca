"""Read the disks of one guest on this machine, without asking Arca: disk.py ID [sums].

Each disk is copied by reference and checked in the copy, so a guest that runs
is not disturbed. A disk is complete if its file system is whole after the
journal is replayed, the file that the proof put there reads back, and its
records go from 1 up without a gap. `sums` adds the hash of the whole disk.
"""
import hashlib, json, os, pathlib, re, subprocess, sys, tempfile

DISKS = pathlib.Path("/var/lib/arca-engine/store/.workspace-data")
WORK = pathlib.Path("/var/lib/arca-engine/proof")


def run(*words, fine=(0,)):
    done = subprocess.run([str(word) for word in words], capture_output=True, text=True)
    if done.returncode not in fine:
        raise ValueError(f"{words[0]}: {(done.stdout + done.stderr).strip()[-300:]}")


def inside(root):
    """The records as runs of [boot, first, last]."""
    want = (root / "etc/fill.sha256").read_text().split()[0]
    if hashlib.sha256((root / "fill").read_bytes()).hexdigest() != want:
        raise ValueError("the file that the proof put there changed")
    runs = []
    # A power loss can cut the last line, which was never confirmed.
    for at, line in enumerate((root / "records").read_text().split("\n")[:-1], 1):
        found = re.fullmatch(r"(\d+) ([0-9a-f]{8})", line)
        if not found or int(found[1]) != at:
            raise ValueError(f"record {at} reads {line[:40]!r}")
        if not runs or runs[-1][0] != found[2]:
            runs.append([found[2], at, at])
        runs[-1][2] = at
    return runs


def look(path):
    stat = path.stat()
    found = {"path": path.name, "bytes": stat.st_size, "used": stat.st_blocks * 512, "complete": False, "records": []}
    if "sums" in sys.argv:
        found["sum"] = subprocess.check_output(["sha256sum", path], text=True).split()[0]
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        copy, root = pathlib.Path(folder) / "copy", pathlib.Path(folder) / "root"
        root.mkdir()
        try:
            run("cp", "--reflink=always", path, copy)
            run("e2fsck", "-fy", copy, fine=(0, 1))
            run("e2fsck", "-fn", copy)
            run("mount", "-o", "loop,ro", copy, root)
            try:
                found["records"] = inside(root)
                found["complete"] = True
            finally:
                run("umount", root)
        except (ValueError, OSError) as error:
            found["why"] = str(error)
    return found


WORK.mkdir(exist_ok=True)
guest = sys.argv[1]
print(json.dumps([look(DISKS / name) for name in (f"ws-{guest}.img", f".ws-{guest}.cold") if (DISKS / name).exists()]))
