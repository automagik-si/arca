"""Hold one helper command: before it runs, in the middle of its output, or after it ran.

The proof writes /run/proof/hold/ID.COMMAND.POINT. The command waits there until
the file is gone, which means go on, or says "die", which means that the helper
was killed at this point. The file of a middle says after how many bytes it holds.
"""
import os, pathlib, signal, subprocess, sys, time

HOLD, HELD = pathlib.Path("/run/proof/hold"), pathlib.Path("/run/proof/held")
words = sys.argv[1:]
command = ["sudo", "-n", "/usr/local/sbin/arca-fc-helper", *words]
name = f"{words[2]}.{words[1]}"
if words[1] == "cold-send":
    name += f"-{words[-1]}"


def wait(point):
    file = HOLD / f"{name}.{point}"
    if not file.exists():
        return
    (HELD / file.name).touch()
    try:
        while file.read_text() != "die":
            time.sleep(0.03)
        file.unlink()
    except FileNotFoundError:
        return
    os.kill(os.getpid(), signal.SIGKILL)


wait("before")
try:
    middle = int((HOLD / f"{name}.middle").read_text())
except (FileNotFoundError, ValueError):
    middle = 0
if middle:
    child = subprocess.Popen(command, stdout=subprocess.PIPE)
    passed = 0
    while chunk := child.stdout.read1(65536 if passed >= middle else min(65536, middle - passed)):
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        before, passed = passed, passed + len(chunk)
        if before < middle <= passed:
            # The proof, which is root, kills the helper itself here. Its output then just ends.
            wait("middle")
    code = child.wait()
else:
    code = subprocess.call(command)
wait("after")
sys.exit(code if code >= 0 else 128 - code)
