"""Run the installed CLI across the entire protocol, including a real offline ext4 rewrite."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from peer import exercise_peer

arca, plugin = sys.argv[1:]
with tempfile.TemporaryDirectory() as directory:
    os.umask(0o022)
    root = Path(directory)
    plugins = root / "plugins"
    plugins.mkdir(mode=0o700)
    binary = plugins / "fixture"
    shutil.copyfile(plugin, binary)
    binary.chmod(0o700)
    manifest = dict(name="new-source", protocol="arca.import/v1", executable=binary.name,
                    sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    capabilities=["inspect", "plan", "extract", "verify", "rollback"])
    (plugins / "new-source.json").write_text(json.dumps(manifest))
    tree = root / "tree"
    units = tree / "usr/lib/systemd/system"
    units.mkdir(parents=True)
    for unit in ("multi-user.target", "systemd-networkd.service", "cloud-init.service", "tailscaled.service"):
        (units / unit).touch()
    # The architecture check reads the ELF machine ID inside the guest.
    (units.parent / "systemd").write_bytes(b"\x7fELF\x02\x01" + bytes(12) + bytes((62,0)))
    (tree / "etc").mkdir()
    (tree / "etc/fstab").write_text("LABEL=source / ext4 defaults 0 1\nLABEL=UEFI /boot/efi vfat defaults 0 0\n")
    disk = root / "source.ext4"
    with disk.open("wb") as stream:
        stream.truncate(8 << 20)
    subprocess.run(["mkfs.ext4","-q","-F","-E","root_owner=0:0","-d",tree,disk],check=True)
    subprocess.run(["debugfs","-w","-R","feature needs_recovery",disk],check=True,capture_output=True)
    def cli(*args, ok=True):
        proc = subprocess.run([arca, "import", *args, "--plugin-dir", plugins],
                              env=dict(os.environ, XDG_STATE_HOME=str(root/"state"), ARCA_IMPORT_TEST_SECRET="fixture"),
                              capture_output=True)
        assert (proc.returncode == 0) == ok, (args, proc.stdout, proc.stderr)
        return json.loads(proc.stdout) if ok else proc.stderr
    flags = ["--source",disk,"--plugin","new-source"]
    assert cli("plugins")[0]["verified"]
    assert cli("inspect",*flags)["arch"] == "x86_64"
    saved = root / "plan.json"
    planned = cli("plan",*flags,"--out",saved)
    apply = ["apply","--plan",saved,"--dry-run","--resume"]
    assert b"--source-fenced" in cli(*apply,ok=False)
    cli(*apply,"--rehearsal",ok=False)
    assert disk.with_suffix(".interrupted").exists()
    result = cli(*apply,"--rehearsal")
    artifact = result["artifact"]
    assert artifact["plan_digest"] == planned["plan_digest"]
    assert artifact["sha256"] != artifact["source_sha256"]
    assert len(artifact["passes"]) == 7 and all(row["validated"] for row in artifact["passes"])
    assert any(row["pass"]=="filesystem.ext4" and row["changed"] for row in artifact["passes"])
    assert result["actions"][1]["arguments"]["settings"]["diskImage"] == "sha256-"+artifact["sha256"]+".ext4"
    assert result["actions"][1]["arguments"]["template"] == "cloud-imported-vm"
    assert Path(result["path"]).stat().st_mode & 0o777 == 0o600
    def debug(image,command):
        return subprocess.check_output(["debugfs","-R",command,image],stderr=subprocess.DEVNULL)
    assert b"/dev/vda / ext4" in debug(result["path"],"cat /etc/fstab")
    assert b"/dev/null" in debug(result["path"],"stat /etc/systemd/system/tailscaled.service")
    assert b"05-arca-fc.network" in debug(result["path"],"ls /etc/systemd/network")
    assert b"KeepConfiguration=static" in debug(result["path"],"cat /etc/systemd/network/05-arca-fc.network")
    assert b"LABEL=source" in debug(disk,"cat /etc/fstab")
    assert cli(*apply,"--rehearsal")["artifact"] == artifact
    exercise_peer(root, cli, saved, artifact)
    # A modified executable is refused before its inspect method can append a marker.
    marker = disk.with_suffix(".calls")
    before = marker.read_bytes()
    binary.write_text("#!/usr/bin/python3\nfrom pathlib import Path\nPath(" + repr(str(marker)) + ").write_text('spawned')\n")
    assert not cli("plugins")[0]["verified"]
    assert b"SHA-256" in cli("inspect",*flags,ok=False)
    assert marker.read_bytes() == before
