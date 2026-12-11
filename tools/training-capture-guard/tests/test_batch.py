import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_core import EMAIL, PLACEHOLDER_LOOKALIKES, PRIVATE, Scripted, raw

from training_capture_guard import Rejected
from training_capture_guard.backend import StubZeloBackend, TruncatedGeneration
from training_capture_guard.batch import run_batch
from training_capture_guard.guard import digest, payload_digest, policy, verify_cleaned_record, verify_payload
from training_capture_guard.host import GIB, HostMetrics, HostSafetyPolicy
from training_capture_guard.schema import canonical
from training_capture_guard.storage import commit, directory, open_root, read_file

DAY = "2026-01-02"
PACKAGE_ROOT = Path(__file__).resolve().parents[1]


class Metrics(HostMetrics):
    available = 36 * GIB
    peak = 13 * GIB
    kills = 9
    tick = 0
    health = True

    def mem_available(self):
        return self.available

    def vm_hwm(self):
        return self.peak

    def oom_kill(self):
        return self.kills

    def monotonic(self):
        return self.tick

    def healthy(self, path, max_age):
        return self.health


class BatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=PACKAGE_ROOT)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("raw", "cleaned", "quarantine"):
            (self.root / name).mkdir()
        (self.root / "raw" / DAY).mkdir()
        self.metrics = Metrics()
        self.backend = StubZeloBackend()

    def put(self, index, record=None, *, blob=None):
        name = f"{index:064x}.json"
        path = self.root / "raw" / DAY / name
        path.write_bytes(blob if blob is not None else canonical(record if record is not None else raw()).encode())
        return name

    def run_guard(self, factory=None, **kwargs):
        receipt = run_batch(self.root, factory or (lambda: self.backend), metrics=self.metrics,
                            encrypted=False, **kwargs)
        self.assertEqual(receipt["scanned"], receipt["cleaned"] + receipt["skipped_duplicate"]
                         + receipt["errors"] + sum(receipt["quarantined_by_reason"].values()))
        return receipt

    def result(self, name):
        return self.root / "cleaned" / DAY / name

    def marker(self, name):
        return self.root / "quarantine" / DAY / (name[:-5] + ".reason.json")

    def verified(self, path):
        return verify_cleaned_record(path, self.root / "cleaned", {policy(self.backend)["policy_digest"]})

    def test_cross_batch_and_same_batch_deduplication(self):
        first = self.put(1, raw(EMAIL))
        self.put(2, raw(EMAIL, model="alternate"))
        other = self.put(3, raw("a different request"))
        receipt = self.run_guard()
        self.assertEqual((receipt["scanned"], receipt["cleaned"], receipt["skipped_duplicate"]), (3, 2, 1))
        self.assertEqual({p.name for p in self.result(first).parent.iterdir()}, {first, other})
        self.assertTrue(self.verified(self.result(first)))
        self.put(4, raw(EMAIL))
        again = self.run_guard()
        self.assertEqual((again["cleaned"], again["skipped_duplicate"]), (0, 4))

    def test_dedupe_keeps_safe_later_copy_if_first_quarantined(self):
        rejected = raw(EMAIL)
        rejected["team_id"] = PRIVATE
        self.put(1, rejected)
        name = self.put(2, raw(EMAIL))
        receipt = self.run_guard()
        self.assertEqual(receipt["quarantined_by_reason"], {"team_id_not_null": 1})
        self.assertTrue(self.verified(self.result(name)))

    def test_record_cap_allows_progress_past_unchanged_cleaned_records(self):
        files = [self.put(index, raw(f"sample number {index}")) for index in range(8)]
        safety = HostSafetyPolicy(max_records_per_run=5)
        first = self.run_guard(safety=safety)
        second = self.run_guard(safety=safety)
        self.assertEqual((first["scanned"], first["cleaned"], first["status"]), (5, 5, "stopped_record_cap"))
        self.assertEqual((second["scanned"], second["cleaned"], second["skipped_duplicate"]), (8, 3, 5))
        self.assertTrue(all(self.verified(self.result(name)) for name in files))

    def test_record_cap_allows_progress_past_unchanged_quarantine(self):
        blocked = [f"blocked sample {index}" for index in range(3)]
        for index, content in enumerate(blocked):
            self.put(index, raw(content))
        good = self.put(3, raw("good sample"))
        backend = Scripted(lambda text: "BLOCK TEST: sample" if text in blocked else "OK")
        safety = HostSafetyPolicy(max_records_per_run=3)
        first = self.run_guard(lambda: backend, safety=safety)
        self.assertEqual(first["quarantined_by_reason"], {"verdict_block": 3})
        self.assertEqual(backend.seen, blocked)
        backend.seen.clear()
        second = self.run_guard(lambda: backend, safety=safety)
        self.assertEqual((second["scanned"], second["cleaned"], second["skipped_duplicate"]), (4, 1, 3))
        self.assertEqual(backend.seen, ["good sample", "received"])
        self.assertTrue(self.verified(self.result(good)))

    def test_changed_policy_reguards_cleaned_and_quarantined_records(self):
        clean = self.put(1, raw("first sample"))
        blocked = self.put(2, raw("second sample"))
        backend = Scripted(lambda text: "BLOCK TEST: sample" if text == "second sample" else "OK")
        self.run_guard(lambda: backend)
        self.assertTrue(self.result(clean).is_file())
        self.assertTrue(self.marker(blocked).is_file())

        backend = Scripted(lambda text: "BLOCK TEST: sample" if text == "first sample" else "OK")
        with patch.object(backend, "provenance", return_value={"model_revision": "updated", "model_precision": "stub"}):
            receipt = self.run_guard(lambda: backend)
            active = policy(backend)["policy_digest"]
        self.assertEqual((receipt["cleaned"], receipt["skipped_duplicate"]), (1, 0))
        self.assertEqual(receipt["quarantined_by_reason"], {"verdict_block": 1})
        self.assertEqual(backend.seen, ["first sample", "second sample", "received"])
        self.assertFalse(self.result(clean).exists())
        self.assertFalse(self.marker(blocked).exists())
        self.assertEqual(json.loads(self.marker(clean).read_text())["policy_digest"], active)
        self.assertTrue(verify_cleaned_record(self.result(blocked), self.root / "cleaned", {active}))

    def test_replaced_raw_record_retires_stale_output(self):
        name = self.put(1, raw(EMAIL))
        self.run_guard()
        self.assertTrue(self.verified(self.result(name)))
        new = raw(EMAIL)
        new["response"]["choices"][0]["message"]["content"] = "s" + "k-" + "X" * 20
        self.put(1, new)
        receipt = self.run_guard()
        self.assertEqual(receipt["quarantined_by_reason"], {"secret_detected": 1})
        self.assertFalse(self.result(name).exists())
        self.assertEqual(json.loads(self.marker(name).read_text()), {
            "reason": "secret_detected", "raw_sha256": digest(canonical(new).encode()),
            "policy_digest": policy(self.backend)["policy_digest"],
        })

    def test_tampered_existing_artifact_does_not_suppress_guarding(self):
        first = self.put(1, raw(EMAIL))
        self.run_guard()
        self.result(first).write_text("{}")
        self.put(2, raw(EMAIL))
        receipt = self.run_guard()
        self.assertEqual((receipt["cleaned"], receipt["skipped_duplicate"]), (1, 1))
        self.assertTrue(self.verified(self.result(first)))

    def test_dry_run_no_artifacts(self):
        self.put(1, raw(EMAIL))
        self.put(2, raw(EMAIL))
        self.put(3, blob=b'{""')
        receipt = self.run_guard(dry_run=True)
        self.assertEqual((receipt["cleaned"], receipt["skipped_duplicate"]), (1, 1))
        self.assertEqual(receipt["quarantined_by_reason"], {"raw_json_invalid": 1})
        self.assertFalse(list((self.root / "cleaned").iterdir()))
        self.assertFalse(list((self.root / "quarantine").iterdir()))

    def test_static_marker_and_receipt_for_model_codes_and_text(self):
        code = "123" * 3 + "09"
        for verdict in ("BLOCK", "ESCALATE"):
            record = raw(PRIVATE, model=verdict.lower())
            name = self.put(1, record)
            backend = StubZeloBackend({PRIVATE: f"{verdict} {code}: {PRIVATE} {EMAIL}"})
            receipt = self.run_guard(lambda: backend)
            expected = "verdict_" + verdict.lower()
            self.assertEqual(json.loads(self.marker(name).read_text()), {
                "reason": expected, "raw_sha256": digest(canonical(record).encode()),
                "policy_digest": policy(backend)["policy_digest"],
            })
            self.assertEqual(receipt["quarantined_by_reason"], {expected: 1})
            for output in (self.marker(name).read_text(), canonical(receipt)):
                self.assertNotIn(PRIVATE, output)
                self.assertNotIn(EMAIL, output)
                self.assertNotIn(code, output)

    def test_duplicate_keys_in_raw_envelope(self):
        self.put(1, blob=b'{"request":{},"request":{},"response":{}}')
        self.assertEqual(self.run_guard()["quarantined_by_reason"], {"raw_json_invalid": 1})

    def test_preflight_uses_36_gib_before_loading_backend(self):
        self.put(1)
        self.metrics.available = 36 * GIB - 1
        receipt = self.run_guard(lambda: self.fail("backend loaded before preflight"))
        self.assertEqual((receipt["status"], receipt["scanned"]), ("deferred_low_mem", 0))

    def test_low_memory_between_records(self):
        self.assert_partial_stop("stopped_low_mem", lambda: setattr(self.metrics, "available", 30 * GIB - 1))

    def test_hwm_between_records(self):
        self.assert_partial_stop("stopped_high_water", lambda: setattr(self.metrics, "peak", 13 * GIB + 1))

    def test_oom_delta_and_counter_reset(self):
        for kills in (8, 10):
            with self.subTest(kills=kills):
                self.metrics.kills = 9
                self.put(1, raw(f"example {kills}"))
                self.assert_partial_stop("stopped_oom", lambda: setattr(self.metrics, "kills", kills),
                                         first_content=f"example {kills}")

    def test_tenant_health_stop(self):
        safety = HostSafetyPolicy(health_stamp=self.root / "health.json")
        self.assert_partial_stop("stopped_unhealthy", lambda: setattr(self.metrics, "health", False),
                                 safety=safety)

    def test_wall_cap(self):
        for size, truncate in ((6000, False), (600, True)):
            with self.subTest(truncate=truncate):
                self.metrics.tick = 0
                first = self.put(1, raw("x" * size))
                self.put(2, raw("later sample"))

                def evaluate(_):
                    self.metrics.tick = 5
                    if truncate:
                        raise TruncatedGeneration()
                    return "OK"

                backend = Scripted(evaluate)
                receipt = self.run_guard(lambda: backend, safety=HostSafetyPolicy(max_wall_seconds=5))
                self.assertEqual((receipt["status"], receipt["scanned"], receipt["errors"]),
                                 ("stopped_wall_cap", 1, 1))
                self.assertEqual(len(backend.seen), 1)
                self.assertFalse(self.result(first).exists())
                self.assertFalse(self.marker(first).exists())

    def test_resource_gates_between_guard_passes(self):
        name = self.put(1, raw(EMAIL))
        for metric, value, status in (("available", 30 * GIB - 1, "stopped_low_mem"),
                                      ("kills", 10, "stopped_oom")):
            with self.subTest(metric=metric), patch.object(self.metrics, metric, getattr(self.metrics, metric)):
                def evaluate(_):
                    setattr(self.metrics, metric, value)
                    return "OK"

                backend = Scripted(evaluate)
                receipt = self.run_guard(lambda: backend)
                self.assertEqual((receipt["status"], receipt["scanned"], receipt["errors"]), (status, 1, 1))
                self.assertEqual(backend.seen, [EMAIL, "received"])
                self.assertFalse(self.result(name).exists())
                self.assertFalse(self.marker(name).exists())
        self.assertEqual(self.run_guard()["cleaned"], 1)

    def test_record_cap(self):
        self.assert_partial_stop("stopped_record_cap", lambda: None, safety=HostSafetyPolicy(max_records_per_run=1))

    def assert_partial_stop(self, status, change, first_content="example one", **kwargs):
        first = self.put(1, raw(first_content))
        second = self.put(2, raw("example two"))

        def evaluate(_):
            change()
            return "OK"

        receipt = self.run_guard(lambda: Scripted(evaluate), **kwargs)
        self.assertEqual((receipt["status"], receipt["scanned"], receipt["cleaned"]), (status, 1, 1))
        self.assertTrue(self.result(first).exists())
        self.assertFalse(self.result(second).exists())

    def test_bad_metrics_fail_closed(self):
        with patch.object(self.metrics, "vm_hwm", side_effect=OSError(PRIVATE)):
            result = self.run_guard(lambda: self.fail("backend loaded with missing metrics"))
        self.assertEqual(result["status"], "stopped_metrics_unavailable")
        self.assertNotIn(PRIVATE, canonical(result))

    def test_real_health_stamp_requires_true_and_fresh(self):
        health = self.root / "health.json"
        metric = HostMetrics()
        for enabled, age, expected in ((True, 2, True), (True, 61, False),
                                       (False, 2, False), (True, -10, False), (1, 2, False)):
            health.write_text(canonical({"healthy": enabled, "checked_at": time.time() - age}))
            self.assertEqual(metric.healthy(health, 60), expected)
        health.write_text("{}")
        safety = HostSafetyPolicy(health_stamp=health)
        self.metrics.healthy = metric.healthy
        self.assertEqual(self.run_guard(safety=safety)["status"], "stopped_unhealthy")

    def test_luks_required_by_default_before_backend(self):
        self.put(1)
        with patch("training_capture_guard.batch.require_luks2", side_effect=Rejected("storage_boundary")) as gate:
            receipt = run_batch(self.root, lambda: self.fail("backend loaded without encrypted storage"),
                                metrics=self.metrics)
        gate.assert_called_once()
        self.assertEqual((receipt["status"], receipt["scanned"]), ("run_error", 0))

    def test_batch_single_writer_lock(self):
        with open_root(self.root / "cleaned") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            receipt = self.run_guard(lambda: self.fail("backend loaded while writer held lock"))
        self.assertEqual(receipt["status"], "deferred_busy")

    def test_device_boundary_and_link_refusals(self):
        with open_root(self.root) as fd:
            device = os.fstat(fd).st_dev
            with self.assertRaisesRegex(Rejected, "^storage_boundary$"), directory("raw", fd, device + 1):
                self.fail("wrong device opened")
            name = self.put(1)
            with open_root(self.root / "raw" / DAY) as day:
                with self.assertRaisesRegex(Rejected, "^storage_boundary$"):
                    read_file(day, name, device + 1)
                os.link(self.root / "raw" / DAY / name, self.root / "linked.json")
                with self.assertRaisesRegex(Rejected, "^storage_boundary$"):
                    read_file(day, name, device)
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError), open_root(self.root / "alias" / "raw"):
            self.fail("symlink opened")

    def test_atomic_write_order_and_failed_rename(self):
        operations = []
        real_sync, real_replace = os.fsync, os.replace

        def fsync(fd):
            operations.append("directory" if os.path.isdir(f"/proc/self/fd/{fd}") else "file")
            return real_sync(fd)

        def replace(*args, **kwargs):
            operations.append("replace")
            return real_replace(*args, **kwargs)

        with open_root(self.root / "cleaned") as fd:
            device = os.fstat(fd).st_dev
            with patch("training_capture_guard.storage.os.fsync", side_effect=fsync), \
                 patch("training_capture_guard.storage.os.replace", side_effect=replace):
                commit(fd, device, DAY, "record.json", b"first")
            self.assertEqual(operations, ["directory", "file", "replace", "directory"])
            with patch("training_capture_guard.storage.os.replace", side_effect=OSError):
                with self.assertRaises(OSError):
                    commit(fd, device, DAY, "record.json", b"second")
        self.assertEqual(self.result("record.json").read_bytes(), b"first")
        self.assertEqual(list(self.result("record.json").parent.iterdir()), [self.result("record.json")])
        self.assertEqual(self.result("record.json").stat().st_mode & 0o777, 0o600)

    def test_verify_refuses_symlinks_and_outside_containment(self):
        name = self.put(1, raw(EMAIL))
        self.run_guard()
        path = self.result(name)
        self.assertTrue(self.verified(path))
        outside = self.root / "outside.json"
        outside.write_bytes(path.read_bytes())
        self.assertFalse(self.verified(outside))
        link = path.with_name("link.json")
        link.symlink_to(outside)
        self.assertFalse(self.verified(link))
        linkdir = self.root / "cleaned" / "linkdir"
        linkdir.symlink_to(path.parent, target_is_directory=True)
        self.assertFalse(self.verified(linkdir / path.name))
        # The symlink parent changes the meaning of ".." before the final open.
        sibling = self.root / "other" / "child"
        sibling.mkdir(parents=True)
        escape = path.parent / "escape"
        escape.symlink_to(sibling, target_is_directory=True)
        (sibling.parent / path.name).write_text(canonical(raw(PRIVATE)))
        self.assertFalse(self.verified(escape / ".." / path.name))
        rootlink = self.root / "rootlink"
        rootlink.symlink_to(self.root / "cleaned", target_is_directory=True)
        self.assertFalse(verify_cleaned_record(rootlink / DAY / name, rootlink, {policy(self.backend)["policy_digest"]}))

    def test_verify_checks_policy_status_payload_coverage_and_types(self):
        path = self.result(self.put(1, raw(EMAIL)))
        self.run_guard()
        original = path.read_bytes()
        self.assertFalse(verify_cleaned_record(path, self.root / "cleaned", set()))
        for key, value in (("status", "raw"), ("zelo_coverage", 0), ("zelo_coverage", True),
                           ("model_revision", EMAIL), ("policy_digest", "b" * 64),
                           ("cleaned_payload_sha256", "a" * 64), ("raw_span", PRIVATE)):
            record = json.loads(original)
            record["zelo_guard"][key] = value
            path.write_text(canonical(record))
            self.assertFalse(self.verified(path), key)
        record = json.loads(original)
        record["request"]["messages"][0]["content"] = "changed without digest"
        path.write_text(canonical(record))
        self.assertFalse(self.verified(path))

    def test_verify_resweeps_and_closes_schema_even_with_recomputed_hash(self):
        path = self.result(self.put(1, raw(EMAIL)))
        self.run_guard()
        original = path.read_bytes()
        for key, value in (("content", EMAIL), ("content", '{"a":"sample\\u0040example.invalid"}'),
                           ("new_key", "unknown")):
            record = json.loads(original)
            meta = record.pop("zelo_guard")
            record["request"]["messages"][0][key] = value
            meta["cleaned_payload_sha256"] = payload_digest(record)
            path.write_text(canonical({**record, "zelo_guard": meta}))
            self.assertFalse(self.verified(path), (key, value))

    def test_placeholder_lookalikes_cannot_pass_guard_or_consumer(self):
        original = self.result(self.put(0, raw()))
        self.run_guard()
        for index, value in enumerate(PLACEHOLDER_LOOKALIKES, start=1):
            with self.subTest(index=index):
                path = self.result(self.put(index, raw(value)))
                self.run_guard()
                if path.exists():
                    self.assertNotIn(value, path.read_text())
                    self.assertTrue(self.verified(path))
                else:
                    self.assertTrue(self.marker(path.name).is_file())

        active = {policy(self.backend)["policy_digest"]}
        forged = original.with_name("forged.json")
        for key, value in [("content", value) for value in PLACEHOLDER_LOOKALIKES] + [
                ("name", PLACEHOLDER_LOOKALIKES[2])]:
            record = json.loads(original.read_bytes())
            meta = record.pop("zelo_guard")
            record["request"]["messages"][0][key] = value
            meta["cleaned_payload_sha256"] = payload_digest(record)
            forged.write_text(canonical({**record, "zelo_guard": meta}))
            with self.subTest(key=key, value=value):
                with self.assertRaises(Rejected):
                    verify_payload(forged.read_bytes(), active)
                self.assertFalse(self.verified(forged))

    def test_cli_redacts_backend_stdout_stderr_and_exception(self):
        self.put(1, raw(PRIVATE))
        script = '''
import ctypes
import os
import sys
from pathlib import Path
from unittest.mock import patch
from training_capture_guard.__main__ import main
from training_capture_guard.backend import StubZeloBackend
from training_capture_guard.host import GIB, HostMetrics

class Noisy(StubZeloBackend):
    def evaluate(self, system, user):
        assert ctypes.CDLL(None).prctl(3, 0, 0, 0, 0) == 0
        print(user, flush=True)
        os.write(2, user.encode())
        raise RuntimeError(user)

with patch("training_capture_guard.__main__.StubZeloBackend", Noisy), \
     patch.object(HostMetrics, "mem_available", return_value=36 * GIB):
    sys.exit(main(["--storage-dir", sys.argv[1], "--stub-ok", "--test-no-luks"]))
'''
        process = subprocess.run([sys.executable, "-B", "-c", script, str(self.root)],
                                 cwd=PACKAGE_ROOT, capture_output=True, text=True)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(process.stderr, "")
        self.assertNotIn(PRIVATE, process.stdout)
        self.assertEqual(json.loads(process.stdout)["quarantined_by_reason"], {"backend_error": 1})

    def test_cli_no_backend_invalid_arguments_and_verify(self):
        path = self.result(self.put(1, raw(EMAIL)))
        self.run_guard()
        base = [sys.executable, "-B", "-m", "training_capture_guard", "--storage-dir", str(self.root)]
        for options, status in [
            ([], "backend_required"), (["--unrecognized", PRIVATE], "invalid_arguments"),
            (["--stub-ok"], "invalid_arguments"),
            (["--verify", str(path), "--accept-policy-digest", policy(self.backend)["policy_digest"]],
             "verify_failed"),
            (["--verify", str(path), "--accept-policy-digest", policy(self.backend)["policy_digest"],
              "--test-no-luks"], "verified"),
        ]:
            process = subprocess.run(base + options, cwd=PACKAGE_ROOT, capture_output=True, text=True)
            self.assertEqual(process.stderr, "")
            self.assertNotIn(PRIVATE, process.stdout)
            self.assertEqual(json.loads(process.stdout)["status"], status)
            if status == "invalid_arguments":
                self.assertEqual(process.returncode, 1)

    def test_duplicate_request_cannot_bypass_secret_or_team_checks(self):
        self.put(1, raw())
        invalid = raw()
        invalid["team_id"] = PRIVATE
        team = self.put(2, invalid)
        private = raw()
        private["response"]["choices"][0]["message"]["content"] = "s" + "k-" + "X" * 20
        secret = self.put(3, private)
        receipt = self.run_guard()
        self.assertEqual(receipt["quarantined_by_reason"], {"secret_detected": 1, "team_id_not_null": 1})
        self.assertEqual(receipt["cleaned"], 1)
        self.assertTrue(self.marker(team).is_file())
        self.assertTrue(self.marker(secret).is_file())
