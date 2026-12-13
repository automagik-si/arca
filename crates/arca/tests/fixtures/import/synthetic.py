#!/usr/bin/python3
"""An independently implemented source plugin installed under a fresh name."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys

assert "ARCA_IMPORT_TEST_SECRET" not in os.environ
digest = lambda b: hashlib.sha256(b).hexdigest()
for line in sys.stdin:
    req = json.loads(line)
    method, p = req["method"], req["params"]
    if method == "inspect":
        source = Path(p["sourceRef"])
        with source.with_suffix(".calls").open("a") as calls:
            calls.write("inspect\n")
        with source.open("rb") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
        disk = dict(id="disk", kind="ext4", expected_bytes=source.stat().st_size, expected_sha256=sha)
        inventory = dict(source_fingerprint=sha, os="Debian 13", arch="x86_64",
                         vcpu=2, mem_mib=1024, disks=[disk], mounts=["/"], units=[], services=[],
                         capabilities=["inspect","plan","extract","verify","rollback"],dependencies=[],warnings=[])
        result = inventory
    elif method == "plan":
        assert p["inventory"] == inventory
        result = dict(source_fingerprint=sha, artifacts=[disk], resources=[
            dict(kind="vm", name="linux", vcpu=2, mem_mib=1024, disk_artifact="disk")],
            dependencies=[], secret_refs=[], checks=[], warnings=[])
        plan_digest = digest(json.dumps(result, sort_keys=True, separators=(",", ":")).encode())
    elif method == "extract":
        assert p["planDigest"] == plan_digest and p["artifactId"] == "disk"
        pos = p["cursor"]
        # Interrupt the first apply after a verified chunk. The retry must use that byte cursor.
        checkpoint = source.with_suffix(".interrupted")
        if pos and not checkpoint.exists():
            checkpoint.write_text(str(pos))
            sys.exit(1)
        if checkpoint.exists():
            assert pos >= int(checkpoint.read_text())
        with source.open("rb") as stream:
            stream.seek(pos)
            data = stream.read(1024*1024)
        end = pos + len(data)
        result = dict(cursor=pos, next_cursor=end, data=base64.b64encode(data).decode(),
                      sha256=digest(data), final_sha256=sha if end == disk["expected_bytes"] else None)
    else:
        assert method in ("verify", "rollback") and p["receipt"]["sha256"] == sha
        result = {"ok": True}
    print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)), flush=True)
