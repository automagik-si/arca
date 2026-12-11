"""Linux startup hardening and local resource gates."""

import ctypes
import json
import math
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

GIB = 1024 ** 3


def disable_core_dumps():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    if prctl(4, 0, 0, 0, 0) != 0 or prctl(3, 0, 0, 0, 0) != 0:
        raise OSError("dumpability_check_failed")


def redirect_output():
    counts_fd = os.dup(1)
    try:
        with open(os.devnull, "wb") as null:
            os.dup2(null.fileno(), 1)
            os.dup2(null.fileno(), 2)
    except BaseException:
        os.close(counts_fd)
        raise
    return counts_fd


def _counter(path, key, in_kib=False):
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        if fields and fields[0] == key:
            value = int(fields[1])
            if value >= 0 and (not in_kib or fields[2:] == ["kB"]):
                return value * (1024 if in_kib else 1)
    raise ValueError("metric_unavailable")


class HostMetrics:
    def mem_available(self):
        return _counter("/proc/meminfo", "MemAvailable:", in_kib=True)

    def vm_hwm(self):
        return _counter("/proc/self/status", "VmHWM:", in_kib=True)

    def oom_kill(self):
        return _counter("/proc/vmstat", "oom_kill")

    def monotonic(self):
        return time.monotonic()

    def healthy(self, path, max_age):
        with open(path, "rb", opener=_nofollow) as stamp:
            if not stat.S_ISREG(os.fstat(stamp.fileno()).st_mode):
                return False
            blob = stamp.read(4097)
        if len(blob) > 4096:
            return False
        health = json.loads(blob)
        if not isinstance(health, dict):
            return False
        timestamp = health["checked_at"]
        return (health["healthy"] is True and type(timestamp) in (int, float)
                and math.isfinite(timestamp) and 0 <= time.time() - timestamp <= max_age)


def _nofollow(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


@dataclass(frozen=True)
class HostSafetyPolicy:
    max_records_per_run: int = 250
    max_wall_seconds: float = 1800
    health_stamp: Path | None = None
    health_max_age_seconds: float = 60

    def __post_init__(self):
        if (type(self.max_records_per_run) is not int or self.max_records_per_run < 1
                or not 0 < self.max_wall_seconds < math.inf or not 0 < self.health_max_age_seconds < math.inf):
            raise ValueError("invalid_limits")

    @staticmethod
    def wall_stop_reason(metrics, deadline):
        try:
            if metrics.monotonic() >= deadline:
                return "stopped_wall_cap"
        except (OSError, ValueError, TypeError, IndexError):
            return "stopped_metrics_unavailable"
        return None

    def stop_reason(self, metrics, deadline, baseline, *, preflight=False):
        try:
            if metrics.mem_available() < (36 if preflight else 30) * GIB:
                return "deferred_low_mem" if preflight else "stopped_low_mem"
            if metrics.vm_hwm() > 13 * GIB:
                return "stopped_high_water"
            if self.health_stamp is not None:
                try:
                    if not metrics.healthy(self.health_stamp, self.health_max_age_seconds):
                        return "stopped_unhealthy"
                except (OSError, ValueError, TypeError, KeyError):
                    return "stopped_unhealthy"
            if metrics.oom_kill() != baseline:
                return "stopped_oom"
        except (OSError, ValueError, TypeError, IndexError):
            return "stopped_metrics_unavailable"
        return self.wall_stop_reason(metrics, deadline)
