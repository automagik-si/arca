#!/usr/bin/python3
"""A plugin that copies a live source once per folder, as arca-import-ssh-linux does."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sys

digest = lambda b: hashlib.sha256(b).hexdigest()
for line in sys.stdin:
    req = json.loads(line)
    method, p = req["method"], req["params"]
    if method == "inspect":
        source = Path(p["sourceRef"])
        if source.with_suffix(".down").exists():
            sys.exit(1)
        # The content changes while the source lives, so the plan does not pin its hash.
        disk = dict(id="disk", kind="ext4", expected_bytes=source.stat().st_size, expected_sha256=None)
        result = dict(source_fingerprint=digest(b"machine"), os="Debian 13", arch="x86_64",
                      vcpu=2, mem_mib=1024, disks=[disk], mounts=["/"], units=[], services=[],
                      capabilities=["inspect","plan","extract","verify","rollback"],dependencies=[],warnings=[])
    elif method == "plan":
        result = dict(source_fingerprint=digest(b"machine"), artifacts=[disk], resources=[
            dict(kind="vm", name="linux", vcpu=2, mem_mib=1024, disk_artifact="disk")],
            dependencies=[], secret_refs=[], checks=[], warnings=[])
    elif method == "extract":
        copy = Path("snapshot/disk")
        if not copy.exists():
            copy.parent.mkdir()
            shutil.copyfile(source, copy)
            with source.with_suffix(".copies").open("a") as copies:
                copies.write("copy\n")
        pos = p["cursor"]
        kill = source.with_suffix(".kill")
        if pos and kill.exists():
            kill.unlink()
            os.kill(os.getppid(), signal.SIGKILL)
            sys.exit(1)
        data = copy.read_bytes()
        chunk = data[pos:pos + 1024*1024]
        end = pos + len(chunk)
        result = dict(cursor=pos, next_cursor=end, data=base64.b64encode(chunk).decode(),
                      sha256=digest(chunk), final_sha256=digest(data) if end == len(data) else None)
    else:
        if method == "rollback":
            shutil.rmtree("snapshot", ignore_errors=True)
        result = {"ok": True}
    print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)), flush=True)
