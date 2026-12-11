"""Counts-only command line entry point for the offline guard."""

import argparse
import importlib
import json
import os
from pathlib import Path

from .backend import StubZeloBackend
from .batch import run_batch
from .guard import verify_cleaned_record
from .host import HostSafetyPolicy, disable_core_dumps, redirect_output


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid_arguments")


def _options(argv):
    parser = Parser(add_help=False)
    parser.add_argument("--storage-dir", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accept-policy-digest", action="append", default=[])
    parser.add_argument("--max-records", type=int, default=250)
    parser.add_argument("--max-wall-seconds", type=float, default=1800)
    parser.add_argument("--health-stamp", type=Path)
    parser.add_argument("--health-max-age-seconds", type=float, default=60)
    parser.add_argument("--test-no-luks", action="store_true")
    backend = parser.add_mutually_exclusive_group()
    backend.add_argument("--stub-ok", action="store_true")
    backend.add_argument("--backend", help="trusted local module:factory")
    args = parser.parse_args(argv)
    if args.stub_ok and not (args.test_no_luks or args.dry_run):
        parser.error("stub_requires_test_or_dry_run")
    return args


def _run(argv):
    args = _options(argv)
    if args.verify:
        verified = verify_cleaned_record(args.verify, args.storage_dir / "cleaned",
                                         args.accept_policy_digest, encrypted=not args.test_no_luks)
        return {"status": "verified" if verified else "verify_failed", "verified": int(verified)}, int(not verified)
    if not (args.stub_ok or args.backend):
        return {"status": "backend_required"}, 1

    def factory():
        if args.stub_ok:
            return StubZeloBackend()
        module, name = args.backend.split(":")
        return getattr(importlib.import_module(module), name)()

    safety = HostSafetyPolicy(args.max_records, args.max_wall_seconds,
                              args.health_stamp, args.health_max_age_seconds)
    receipt = run_batch(args.storage_dir, factory, safety=safety, dry_run=args.dry_run,
                        encrypted=not args.test_no_luks)
    failed = receipt["status"] in {"run_error", "storage_error", "stopped_metrics_unavailable"}
    return receipt, int(failed or bool(receipt["errors"]))


def main(argv=None):
    counts_fd = redirect_output()
    result, code = {"status": "startup_error"}, 1
    try:
        disable_core_dumps()
        result, code = _run(argv)
    except (ValueError, TypeError):
        result = {"status": "invalid_arguments"}
    except Exception:
        pass
    with os.fdopen(counts_fd, "w") as output:
        output.write(json.dumps(result, separators=(",", ":")) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
