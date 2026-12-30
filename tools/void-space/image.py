#!/usr/bin/env python3
"""Packs one static void-kernel binary as a local OCI image that Arca reads from disk (`workloads.localOciDir`).

    image.py KERNEL OUT_DIR      prints the image's digest

The image holds the binary and nothing else: no shell, no package manager. It is never pushed to a registry. The same
binary always gives the same digest.
"""

import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

PROGRAM = "usr/local/bin/void-kernel"


def check_static(binary: Path) -> None:
    """A binary that needs a dynamic loader would fail inside the image with a bare 'not found'. Say so here."""
    out = subprocess.run(["readelf", "-lW", str(binary)], capture_output=True, text=True)
    if out.returncode != 0 or "LOAD" not in out.stdout:
        sys.exit(f"image.py: {binary} is not an ELF program")
    if "INTERP" in out.stdout:
        sys.exit(f"image.py: {binary} is not static: build it with --target x86_64-unknown-linux-musl")


def layer(binary: bytes) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        parts = PROGRAM.split("/")
        for depth in range(1, len(parts)):
            folder = tarfile.TarInfo("/".join(parts[:depth]))
            folder.type, folder.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(folder)
        file = tarfile.TarInfo(PROGRAM)
        file.size, file.mode = len(binary), 0o755
        tar.addfile(file, io.BytesIO(binary))
    return raw.getvalue()


def build(binary: Path, out: Path) -> str:
    check_static(binary)
    blobs = out / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)

    def blob(data: bytes, media: str) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return {"mediaType": media, "digest": f"sha256:{digest}", "size": len(data)}

    def document(value: dict, media: str) -> dict:
        return blob(json.dumps(value, sort_keys=True, separators=(",", ":")).encode(), media)

    tar = layer(binary.read_bytes())
    packed = blob(gzip.compress(tar, 6, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")
    config = document(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"User": "1000:1000", "WorkingDir": "/", "Entrypoint": ["/" + PROGRAM]},
            "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(tar).hexdigest()}"]},
        },
        "application/vnd.oci.image.config.v1+json",
    )
    media = "application/vnd.oci.image.manifest.v1+json"
    manifest = document({"schemaVersion": 2, "mediaType": media, "config": config, "layers": [packed]}, media)
    (out / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (out / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [manifest]}))
    return manifest["digest"]


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    print(build(Path(sys.argv[1]), Path(sys.argv[2])))
