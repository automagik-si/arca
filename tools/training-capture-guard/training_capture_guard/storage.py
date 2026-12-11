"""Descriptor-relative storage, device checks, and durable file replacement."""

import fcntl
import os
import re
import stat
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from uuid import uuid4

from . import Rejected
from .schema import HEX64

OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_RECORD_BYTES = 16 * 1024 * 1024


@contextmanager
def directory(path, parent=None, device=None):
    fd = os.open(path, OPEN | os.O_DIRECTORY, dir_fd=parent)
    try:
        if device is not None and os.fstat(fd).st_dev != device:
            raise Rejected("storage_boundary")
        yield fd
    finally:
        os.close(fd)


def _absolute(path):
    if ".." in Path(path).parts:
        raise Rejected("storage_boundary")
    return Path(os.path.abspath(path))


@contextmanager
def open_root(path):
    path = _absolute(path)
    fd = os.open(path.anchor, OPEN | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, OPEN | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def require_luks2(root):
    device = os.fstat(root).st_dev
    device_name = f"{os.major(device)}:{os.minor(device)}"
    dm_uuid = Path("/sys/dev/block", device_name, "dm/uuid").read_text().strip()
    if not re.fullmatch(r"CRYPT-LUKS2-[a-fA-F0-9]{32}-.+", dm_uuid):
        raise Rejected("storage_boundary")
    mount_id = next(line.split()[1] for line in Path(f"/proc/self/fdinfo/{root}").read_text().splitlines()
                    if line.startswith("mnt_id:"))
    target = os.readlink(f"/proc/self/fd/{root}")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        mount = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[4])
        if fields[0] == mount_id and fields[2:4] == [device_name, "/"] and mount == target:
            return
    raise Rejected("storage_boundary")


def read_file(parent, name, device, lock=False):
    fd = os.open(name, OPEN | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_dev != device
                or info.st_nlink != 1):
            raise Rejected("storage_boundary")
        if lock:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        blob = file.read(MAX_RECORD_BYTES + 1)
        if len(blob) > MAX_RECORD_BYTES:
            raise Rejected("record_too_large")
        return blob


def read_relative(path, root, *, encrypted=False):
    candidate = _absolute(path)
    root = _absolute(root)
    parts = candidate.relative_to(root).parts
    if not parts:
        raise Rejected("storage_boundary")

    def descend(parent, device, parts):
        if len(parts) == 1:
            return read_file(parent, parts[0], device)
        with directory(parts[0], parent, device) as child:
            return descend(child, device, parts[1:])

    if encrypted:
        with open_root(root.parent) as storage:
            require_luks2(storage)
            device = os.fstat(storage).st_dev
            with directory(root.name, storage, device) as fd:
                return descend(fd, device, parts)
    with open_root(root) as fd:
        return descend(fd, os.fstat(fd).st_dev, parts)


def days(parent):
    for name in sorted(os.listdir(parent)):
        try:
            if date.fromisoformat(name).isoformat() == name:
                yield name
        except ValueError:
            continue


def records(parent, device, suffix):
    for day in days(parent):
        with directory(day, parent, device) as child:
            for name in sorted(os.listdir(child)):
                if name.endswith(suffix) and HEX64.fullmatch(record_id := name.removesuffix(suffix)):
                    yield day, record_id, child


def remove(parent, name):
    try:
        os.unlink(name, dir_fd=parent)
    except FileNotFoundError:
        return
    os.fsync(parent)


def remove_output(parent, device, day, name):
    try:
        with directory(day, parent, device) as child:
            remove(child, name)
    except FileNotFoundError:
        pass


def commit(parent, device, day, name, blob):
    try:
        os.mkdir(day, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    os.fsync(parent)
    with directory(day, parent, device) as child:
        temp = f".{uuid4().hex}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=child)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(blob)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp, name, src_dir_fd=child, dst_dir_fd=child)
            os.fsync(child)
        finally:
            remove(child, temp)
