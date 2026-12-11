"""Reads service secrets from a directory of owner-only regular files.

Each secret is one file named after the secret, mode 0400 or 0600. A file
with any group or world permission bit, a symlink, a non-regular file, an
empty file or an oversized file is refused. Environment variables are used
only when ARCA_ALLOW_ENV_SECRETS=1 (local runs and tests).

This module is loaded by file path under a private module name, so it never
shadows the standard library module of the same name.
"""

from __future__ import annotations

import os
import stat
from typing import Dict, Mapping, Optional, Tuple

DEFAULT_DIR = "/run/arca-secrets"
NAMES = ("OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "SESSION_SECRET", "INGEST_TOKEN")
MAX_BYTES = 8192
MIN_LENGTH = {"SESSION_SECRET": 32, "INGEST_TOKEN": 24}


class SecretError(Exception):
    """A secret is missing or its file is not acceptable."""


class SecretMissing(SecretError):
    """The secret file does not exist. Only this case may fall back to env."""


def secrets_dir(environ: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if environ is None else environ
    return env.get("ARCA_SECRETS_DIR") or DEFAULT_DIR


def _read_file(directory: str, name: str) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    dir_fd = None
    fd = None
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        fd = os.open(name, flags | os.O_NONBLOCK, dir_fd=dir_fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SecretError("not a regular file")
        if info.st_mode & 0o077:
            raise SecretError("group or world permission bits are set")
        if info.st_size > MAX_BYTES:
            raise SecretError("file is too large")
        raw = os.read(fd, MAX_BYTES + 1)
    except FileNotFoundError:
        raise SecretMissing("secret file does not exist") from None
    except OSError as exc:
        raise SecretError("cannot read secret file (errno %s)" % exc.errno) from None
    finally:
        if fd is not None:
            os.close(fd)
        if dir_fd is not None:
            os.close(dir_fd)
    try:
        value = raw.decode("utf-8").strip("\r\n")
    except UnicodeDecodeError:
        raise SecretError("secret is not valid UTF-8") from None
    return value


def read_secret(name: str, environ: Optional[Mapping[str, str]] = None) -> str:
    """Return one secret or raise SecretError. The value is never logged."""
    if name not in NAMES:
        raise SecretError("unknown secret")
    env = os.environ if environ is None else environ
    try:
        value = _read_file(secrets_dir(env), name)
    except SecretMissing:
        if env.get("ARCA_ALLOW_ENV_SECRETS") == "1" and env.get(name):
            value = env[name]
        else:
            raise
    if not value:
        raise SecretError("secret is empty")
    if len(value) < MIN_LENGTH.get(name, 1):
        raise SecretError("secret is too short")
    return value


def load_all(
    names: Tuple[str, ...] = NAMES, environ: Optional[Mapping[str, str]] = None
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Return (loaded secrets, names that could not be loaded).

    The second element is for local logs only. It must never reach an HTTP
    response.
    """
    loaded: Dict[str, str] = {}
    missing = []
    for name in names:
        try:
            loaded[name] = read_secret(name, environ)
        except SecretError:
            missing.append(name)
    return loaded, tuple(missing)
