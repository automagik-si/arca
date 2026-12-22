"""The copy that an apply delivers is from this apply, or says how old it is."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from guest import make_disk

arca, plugin = sys.argv[1:]
with tempfile.TemporaryDirectory() as directory:
    os.umask(0o022)
    root = Path(directory)
    plugins = root / "plugins"
    plugins.mkdir(mode=0o700)
    binary = plugins / "fixture"
    shutil.copyfile(plugin, binary)
    binary.chmod(0o700)
    (plugins / "caching.json").write_text(json.dumps(dict(
        name="caching", protocol="arca.import/v1", executable=binary.name,
        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        capabilities=["inspect", "plan", "extract", "verify", "rollback"])))
    disk = root / "source.ext4"

    def cli(*args, code=0):
        proc = subprocess.run([arca, "import", *args, "--plugin-dir", plugins],
                              env=dict(os.environ, XDG_STATE_HOME=str(root/"state")), capture_output=True, text=True)
        assert proc.returncode == code, (args, proc.returncode, proc.stdout, proc.stderr)
        return (json.loads(proc.stdout) if code == 0 else None), proc.stderr

    def day(number):
        (root / "tree").mkdir(exist_ok=True)
        (root / "tree/day").write_text(str(number))
        make_disk(root / "tree", disk)

    def plan(name, *flags):
        _, said = cli("plan", "--source", disk, "--plugin", "caching", "--out", root / name, *flags)
        assert "while everything on the source still runs" in said and "docker" in said, said
        return ["apply", "--plan", root / name, "--dry-run"]

    def delivered(result):
        return subprocess.check_output(["debugfs", "-R", "cat /day", result["path"]],
                                       stderr=subprocess.DEVNULL, text=True)

    def copies():
        return disk.with_suffix(".copies").read_text().count("copy")

    day(1)
    apply = plan("day1.json")
    _, said = cli(*apply, code=2)
    assert "--source-fenced" in said and "docker" in said, said
    # Killed during extraction. Two days later a new plan and a plain apply.
    disk.with_suffix(".kill").touch()
    with subprocess.Popen([arca, "import", *apply, "--source-fenced", "--plugin-dir", plugins],
                          env=dict(os.environ, XDG_STATE_HOME=str(root/"state")),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as running:
        deadline = time.monotonic() + 60
        while not disk.with_suffix(".halfway").exists():
            assert running.poll() is None and time.monotonic() < deadline, running.returncode
            time.sleep(0.01)
        running.kill()
    assert list((root / "state").rglob("source.part"))
    day(3)
    apply = plan("day3.json")
    before = int(time.time())
    result, said = cli(*apply, "--source-fenced")
    assert delivered(result) == "3", delivered(result)
    assert result["copy"]["reused"] is False and result["copy"]["age_seconds"] < 60
    taken = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(before))
    assert result["copy"]["started_at"] >= taken, (result["copy"], taken)
    assert "docker" in said, said
    # Only the files that the plugin compares with the source again outlive the killed apply.
    assert disk.with_suffix(".copies").read_text().split("\n")[:2] == ["copy fresh", "copy kept"]

    # A last copy that ran while files disappeared fails in plain words, and keeps the files too.
    disk.with_suffix(".changed").touch()
    _, said = cli(*apply, "--source-fenced", code=1)
    assert "still writes" in said and "stop" in said and "private" not in said, said
    result, _ = cli(*apply, "--source-fenced", "--max-silence", "90")
    assert delivered(result) == "3" and "warnings" not in result["copy"]
    assert disk.with_suffix(".copies").read_text().split("\n")[2:4] == ["copy kept", "copy kept"]
    for wrong in ("0", "x", "100000"):
        _, said = cli(*apply, "--source-fenced", "--max-silence", wrong, code=2)
        assert "--max-silence" in said, said

    # A finished dry run is copied again too, and an unreachable source does not cost the old copy.
    day(4)
    disk.with_suffix(".down").touch()
    _, said = cli(*apply, "--source-fenced", code=1)
    folder = str(Path(result["path"]).parent.parent)
    assert folder in said, said
    assert delivered(result) == "3"
    disk.with_suffix(".down").unlink()
    result, _ = cli(*apply, "--source-fenced")
    assert delivered(result) == "4"

    # --resume never turns an earlier copy into the last one.
    day(5)
    count = copies()
    _, said = cli(*apply, "--source-fenced", "--resume", code=1)
    assert result["copy"]["started_at"] in said and "without --resume" in said and "docker" in said, said
    assert copies() == count and delivered(result) == "4"

    # A rehearsal may continue with an earlier copy, and says which.
    rehearsal = plan("rehearsal.json", "--rehearsal")
    first, _ = cli(*rehearsal, "--resume")
    assert first["copy"]["reused"] is False and delivered(first) == "5"
    day(6)
    again, said = cli(*rehearsal, "--resume")
    assert again["copy"]["reused"] is True and delivered(again) == "5"
    assert again["copy"]["started_at"] == first["copy"]["started_at"] and first["copy"]["started_at"] in said, said
    # Without a record of its time, for example from an older Arca, a copy is not reused.
    (Path(first["path"]).parent.parent / "copy.json").unlink()
    _, said = cli(*rehearsal, "--resume", code=1)
    assert "without --resume" in said, said
    disk.with_suffix(".vanished").touch()
    result, said = cli(*rehearsal)
    assert delivered(result) == "6"
    assert "disappeared" in result["copy"]["warnings"][0] and "disappeared" in said, (result["copy"], said)
    again, _ = cli(*rehearsal, "--resume")
    assert again["copy"]["warnings"] == result["copy"]["warnings"]
