"""Bounded batch processing and exact request-message deduplication."""

import fcntl
import os
from collections import Counter
from contextlib import ExitStack

from . import Rejected
from .guard import digest, guard_record, payload_digest, policy, prepare_record, verify_payload
from .host import HostMetrics, HostSafetyPolicy
from .schema import HEX64, canonical, strict_json
from .storage import MAX_RECORD_BYTES, commit, directory, open_root, read_file, records, remove_output, require_luks2


class _BatchStopped(Exception):
    """A resource stop that leaves the current record eligible for the next run."""


def run_batch(storage_dir, backend_factory, *, safety=HostSafetyPolicy(), metrics=None,
              dry_run=False, encrypted=True):
    receipt = dict(status="complete", scanned=0, cleaned=0, skipped_duplicate=0, errors=0,
                   quarantined_by_reason={}, dry_run=dry_run)
    metrics = metrics if metrics is not None else HostMetrics()
    reasons = Counter()

    def stop(reason):
        receipt.update(status=reason, quarantined_by_reason=dict(reasons))
        return receipt

    try:
        deadline = metrics.monotonic() + safety.max_wall_seconds
        baseline = metrics.oom_kill()
    except (OSError, ValueError, TypeError, IndexError):
        return stop("stopped_metrics_unavailable")
    if reason := safety.stop_reason(metrics, deadline, baseline, preflight=True):
        return stop(reason)

    def checkpoint(*, between_passes=False):
        if between_passes:
            reason = safety.stop_reason(metrics, deadline, baseline)
        else:
            reason = safety.wall_stop_reason(metrics, deadline)
        if reason:
            raise _BatchStopped(reason)

    try:
        with ExitStack() as stack:
            root = stack.enter_context(open_root(storage_dir))
            if encrypted:
                require_luks2(root)
            device = os.fstat(root).st_dev
            raw, cleaned, quarantine = [stack.enter_context(directory(name, root, device))
                                        for name in ("raw", "cleaned", "quarantine")]
            try:
                fcntl.flock(cleaned, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return stop("deferred_busy")
            provenance = policy(backend := backend_factory())
            active_policy = provenance["policy_digest"]
            # Validate the existing artifact before counting its request hash.
            indexed, quarantined, seen = {}, {}, Counter()
            for day, record_id, child in records(cleaned, device, ".json"):
                if reason := safety.stop_reason(metrics, deadline, baseline):
                    return stop(reason)
                try:
                    meta = verify_payload(read_file(child, record_id + ".json", device), {active_policy}, record_id)
                except (OSError, ValueError, TypeError, RecursionError):
                    continue
                message_hash = meta["request_messages_sha256"]
                seen[message_hash] += 1
                indexed[day, record_id] = (message_hash, meta["raw_sha256"])
            for day, record_id, child in records(quarantine, device, ".reason.json"):
                if reason := safety.stop_reason(metrics, deadline, baseline):
                    return stop(reason)
                try:
                    meta = strict_json(read_file(child, record_id + ".reason.json", device))
                except (OSError, ValueError, RecursionError):
                    continue
                if (isinstance(meta, dict) and meta.keys() == {"reason", "raw_sha256", "policy_digest"}
                        and meta["policy_digest"] == active_policy and isinstance(meta["reason"], str)
                        and isinstance(raw_hash := meta["raw_sha256"], str) and HEX64.fullmatch(raw_hash)):
                    quarantined[day, record_id] = raw_hash
            for day, record_id, child in records(raw, device, ".json"):
                if receipt["scanned"] - receipt["skipped_duplicate"] >= safety.max_records_per_run:
                    return stop("stopped_record_cap")
                if reason := safety.stop_reason(metrics, deadline, baseline):
                    return stop(reason)
                receipt["scanned"] += 1
                name, marker = record_id + ".json", record_id + ".reason.json"
                output = cleaned
                destination = name
                try:
                    blob = read_file(child, name, device, lock=True)
                except BlockingIOError:
                    receipt["errors"] += 1
                    continue
                except OSError:
                    receipt["errors"] += 1
                    continue
                except Rejected as failure:
                    blob, read_failure = None, failure
                old = indexed.get((day, record_id))
                raw_hash = digest(blob) if blob is not None else None
                if old and old[1] == raw_hash:
                    receipt["skipped_duplicate"] += 1
                    continue
                if old:
                    seen[old[0]] -= 1
                if not dry_run:
                    remove_output(cleaned, device, day, name)
                if raw_hash is not None and quarantined.get((day, record_id)) == raw_hash:
                    receipt["skipped_duplicate"] += 1
                    continue
                try:
                    if blob is None:
                        raise read_failure
                    try:
                        record = strict_json(blob)
                        if not isinstance(record, dict) or record.get("record_id", record_id) != record_id:
                            raise Rejected("record_id_mismatch")
                        message_hash = payload_digest(record["request"]["messages"])
                    except (TypeError, KeyError, ValueError, RecursionError) as failure:
                        if isinstance(failure, Rejected):
                            raise
                        raise Rejected("raw_json_invalid") from None
                    prepared = prepare_record(record)
                    if seen[message_hash]:
                        receipt["skipped_duplicate"] += 1
                        continue
                    result = guard_record(record, backend, provenance, raw_hash, prepared=prepared,
                                          checkpoint=checkpoint)
                    encoded = canonical(result).encode()
                    if len(encoded) > MAX_RECORD_BYTES:
                        raise Rejected("record_too_large")
                except (ValueError, RecursionError) as failure:
                    reason = str(failure) if isinstance(failure, Rejected) else "raw_json_invalid"
                    encoded = canonical({"reason": reason, "raw_sha256": raw_hash,
                                         "policy_digest": active_policy}).encode()
                    output, destination = quarantine, marker
                try:
                    checkpoint()
                    if not dry_run:
                        commit(output, device, day, destination, encoded)
                        if output == cleaned:
                            remove_output(quarantine, device, day, marker)
                except (OSError, Rejected):
                    receipt["errors"] += 1
                    return stop("storage_error")
                if output == cleaned:
                    receipt["cleaned"] += 1
                    seen[message_hash] += 1
                else:
                    reasons[reason] += 1
                if reason := safety.stop_reason(metrics, deadline, baseline):
                    return stop(reason)
    except _BatchStopped as failure:
        receipt["errors"] += 1
        return stop(str(failure))
    except Exception:
        # Setup failures and unexpected errors never expose records, paths, or backend exceptions.
        accounted = receipt["cleaned"] + receipt["skipped_duplicate"] + receipt["errors"] + sum(reasons.values())
        receipt["errors"] += receipt["scanned"] - accounted
        return stop("run_error")
    return stop("complete")
