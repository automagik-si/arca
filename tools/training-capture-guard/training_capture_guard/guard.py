"""Record-local Zelo evaluation, span propagation, and consumer verification."""

import hashlib
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import groupby
from pathlib import Path
from unicodedata import unidata_version

from . import Rejected
from .backend import (ZELO_GUARD_TYPES, ZELO_SYSTEM_PROMPT, TruncatedGeneration,
                      build_user_prompt, parse_zelo_strict)
from .detectors import RULES, detect
from .normalize import VIEWS, chunk_ranges, clusters, norm, rebase, retry_ranges
from .schema import CAPTURE, HEX64, PARTICIPANT, Capture, Text, canonical, embedded_json, render, strict_json

SCHEMA_VERSION = "tc.cleaned.v1"
TYPES = (*ZELO_GUARD_TYPES, *sorted({kind for kind, _, _ in RULES} - set(ZELO_GUARD_TYPES)))
PRECEDENCE = {kind: index for index, kind in enumerate(TYPES)}
PLACEHOLDER = re.compile(r"\[(?:" + "|".join(TYPES).upper() + r")_[1-9][0-9]{0,2}\]|\b" + PARTICIPANT + r"\b")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload_digest(value):
    return digest(canonical(value).encode())


def policy(backend):
    info = backend.provenance()
    result = {key: info[key] for key in ("model_revision", "model_precision")}
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", value)
           or detect(value) for value in result.values()):
        raise ValueError("invalid_backend_provenance")
    modules = ("backend.py", "detectors.py", "guard.py", "normalize.py", "schema.py")
    identity = {name: digest(Path(__file__).with_name(name).read_bytes()) for name in modules}
    result["policy_digest"] = payload_digest({"source": identity, "model": result, "unicode": unidata_version})
    return result


@dataclass
class Unit:
    direction: str
    parts: list
    cleaned: bool = False
    text: str = field(init=False)
    regions: list = field(init=False)
    breaks: tuple = field(init=False)
    views: list = field(init=False)
    placeholders: list = field(init=False)

    def __post_init__(self):
        strings = []
        self.regions = []
        end = 0
        for part in self.parts:
            value = part.value if isinstance(part, Text) else part
            if value:
                self.regions.append((end, end + len(value), part))
                end += len(value)
                strings.append(value)
        self.text = "".join(strings)
        if len(self.text) > 1024 ** 2:
            raise Rejected("item_too_large")
        self.breaks = tuple(end for _, end, _ in self.regions[:-1])
        self.views = [norm(self.text, view, self.breaks) for view in VIEWS]
        if self.cleaned:
            self.placeholders = [match.span() for match in PLACEHOLDER.finditer(self.text)]
        else:
            self.placeholders = [(offset + a, offset + b) for offset, _, part in self.regions
                                 if isinstance(part, Text) for a, b in part.placeholders]

    def protected(self, start, end):
        index = bisect_right(self.placeholders, start, key=lambda span: span[0]) - 1
        return index >= 0 and end <= self.placeholders[index][1]

    def target(self, start, end):
        for a, b, part in self.regions:
            if a <= start < end <= b and isinstance(part, Text):
                if part.locked:
                    raise Rejected(part.locked)
                return part, start - a, end - a
        raise Rejected("span_cross_leaf")


def _units(capture):
    return [Unit(direction, parts, cleaned=capture.cleaned) for direction, parts in capture.units]


def _needles(text, breaks=()):
    return tuple(norm(text, view, breaks)[0] for view in VIEWS)


def _word(char):
    return char.isalnum() or char == "_"


def _matches(needles, views, boundary=True):
    for needle, (text, starts, ends) in zip(needles, views):
        if not needle:
            continue
        cursor = 0
        while (at := text.find(needle, cursor)) >= 0:
            cursor = at + 1
            end = at + len(needle)
            if boundary and ((at and _word(needle[0]) and _word(text[at - 1]))
                             or (end < len(text) and _word(needle[-1]) and _word(text[end]))):
                continue
            yield starts[at], ends[end - 1]


def _evaluate(backend, unit, start, end, boundaries, checkpoint, retry=True):
    if checkpoint:
        checkpoint()
    try:
        answer = backend.evaluate(ZELO_SYSTEM_PROMPT, build_user_prompt(unit.text[start:end], unit.direction))
    except TruncatedGeneration:
        if not retry:
            raise Rejected("truncated_generation") from None
        for a, b in retry_ranges(start, end, boundaries):
            yield from _evaluate(backend, unit, a, b, boundaries, checkpoint, False)
        return
    except Exception:
        raise Rejected("backend_error") from None
    if checkpoint:
        checkpoint()
    verdict, spans = parse_zelo_strict(answer)
    if verdict in ("BLOCK", "ESCALATE"):
        raise Rejected("verdict_block" if verdict == "BLOCK" else "verdict_escalate")
    breaks = rebase(unit.breaks, start, end)
    views = [norm(unit.text[start:end], view, breaks) for view in VIEWS] if spans else ()
    for kind, span in spans:
        needles = _needles(span)
        if any(not 2 <= len(needle) <= 512 for needle in needles):
            raise Rejected("span_not_verbatim")
        matches = set(_matches(needles, views)) or set(_matches(needles, views, False))
        if not matches:
            raise Rejected("span_not_verbatim")
        for a, b in sorted(matches):
            a, b = a + start, b + start
            if not unit.protected(a, b):
                if kind == "api_key":
                    raise Rejected("secret_detected")
                unit.target(a, b)
                yield a, b, needles, kind


def _merge(intervals):
    """Union overlaps. The longest original interval supplies the label."""
    end = -1
    for a, b, needle, kind, fallback in sorted(
            intervals, key=lambda hit: (hit[0], hit[0] - hit[1], PRECEDENCE[hit[3]], hit[2], hit[4])):
        priority = (a - b, PRECEDENCE[kind], fallback, needle)
        if a >= end:
            if end >= 0:
                yield start, end, best
            start, end, best = a, b, (priority, needle, kind, fallback)
        else:
            end = max(end, b)
            if priority < best[0]:
                best = (priority, needle, kind, fallback)
    if end >= 0:
        yield start, end, best


def _sweep(units, registry=()):
    for unit in units:
        if any(not unit.protected(a, b) for a, b, _ in detect(unit.text, unit.breaks, unit.views)):
            raise Rejected("residual_after_verify")
        if any(not unit.protected(a, b) for needle in registry for a, b in _matches(needle, unit.views, False)):
            raise Rejected("residual_after_verify")


def _inspect_embedded(value, registry=(), *, before_masking=False, cleaned=False):
    """Sweep JSON hidden in plain text too, including escaped keys and string values."""
    if isinstance(value, Text):
        decoded = embedded_json(value.value)
        if decoded is not None:
            parts = []
            Capture().tree(decoded, 0, parts)
            unit = Unit("outbound", parts, cleaned=cleaned)
            if before_masking:
                detect(unit.text, unit.breaks, unit.views)
            else:
                _sweep([unit], registry)
    elif isinstance(value, dict):
        for child in value.values():
            _inspect_embedded(child, registry, before_masking=before_masking, cleaned=cleaned)
    elif isinstance(value, list):
        for child in value:
            _inspect_embedded(child, registry, before_masking=before_masking, cleaned=cleaned)


def prepare_record(record):
    capture = Capture()
    payload = capture.walk(record, CAPTURE)
    units = _units(capture)
    detections = [detect(unit.text, unit.breaks, unit.views) for unit in units]
    _inspect_embedded(payload, before_masking=True)
    return capture, payload, units, detections


def guard_record(record, backend, provenance, raw_sha256, *, prepared=None, checkpoint=None):
    capture, payload, units, detections = prepared or prepare_record(record)
    request_hash = payload_digest(record["request"]["messages"])
    registry, regex_registry, placeholders = {}, {}, {}
    masked, fallback, indexes = Counter(), Counter(), Counter()
    last_seen, calls = {}, 0
    for attempt in range(3):
        if attempt:
            if checkpoint:
                checkpoint(between_passes=True)
            units = _units(capture)
            detections = [detect(unit.text, unit.breaks, unit.views) for unit in units]
        reports = [[] for _ in units]
        for index, unit in enumerate(units):
            if not unit.text.strip() or last_seen.get(index) == unit.text:
                continue
            boundaries = clusters(unit.text, unit.breaks)
            for start, end in chunk_ranges(unit.text, boundaries):
                calls += 1
                if calls > 2000:
                    raise Rejected("record_too_large")
                reports[index].extend(_evaluate(backend, unit, start, end, boundaries, checkpoint))
            last_seen[index] = unit.text
            if len({(needle, kind) for _, _, needle, kind in reports[index]}) > 64:
                raise Rejected("over_mask_anomaly")
            for _, _, needle, kind in reports[index]:
                if needle not in registry or PRECEDENCE[kind] < PRECEDENCE[registry[needle]]:
                    registry[needle] = kind
        if len(registry) > 512:
            raise Rejected("over_mask_anomaly")
        candidates = []
        for unit, report, hits in zip(units, reports, detections):
            intervals = [(a, b, needle, registry[needle], False) for a, b, needle, _ in report]
            intervals.extend((a, b, needle, kind, False) for needle, kind in registry.items()
                             for a, b in _matches(needle, unit.views) if not unit.protected(a, b))
            model_intervals = list(_merge(intervals))
            for a, b, kind in sorted(hits):
                if unit.protected(a, b) or any(x <= a and b <= y for x, y, _ in model_intervals):
                    continue
                needle = _needles(unit.text[a:b], rebase(unit.breaks, a, b))
                intervals.append((a, b, needle, kind, True))
                if any(needle) and (needle not in regex_registry or PRECEDENCE[kind] < PRECEDENCE[regex_registry[needle]]):
                    regex_registry[needle] = kind
            candidates.append(intervals)
        if len(registry.keys() | regex_registry.keys()) > 512:
            raise Rejected("over_mask_anomaly")
        changed = False
        for unit, intervals in zip(units, candidates):
            intervals.extend((a, b, needle, kind, True) for needle, kind in regex_registry.items()
                             for a, b in _matches(needle, unit.views) if not unit.protected(a, b))
            edits = list(_merge(intervals))
            if len(unit.text) >= 200 and sum(b - a for a, b, _ in edits) > 0.8 * len(unit.text):
                raise Rejected("over_mask_anomaly")
            replacements = []
            for a, b, (_, needle, kind, is_fallback) in edits:
                part, start, end = unit.target(a, b)
                if (kind, needle) not in placeholders:
                    indexes[kind] += 1
                    placeholders[kind, needle] = f"[{kind.upper()}_{indexes[kind]}]"
                replacements.append((part, start, end, placeholders[kind, needle]))
                masked[kind] += 1
                if is_fallback:
                    fallback[kind] += 1
            for part, edits in groupby(replacements, key=lambda edit: edit[0]):
                part.mask((start, end, replacement) for _, start, end, replacement in edits)
            for part in unit.parts:
                if isinstance(part, Text) and part.replacement:
                    part.value, part.replacement = part.replacement, ""
                    part.placeholders = [(0, len(part.value))]
                    changed = True
            changed |= bool(edits)
        if not changed:
            break
    else:
        raise Rejected("no_fixpoint")
    if not last_seen:
        raise Rejected("no_zelo_coverage")
    if checkpoint:
        checkpoint()
    residuals = registry.keys() | regex_registry.keys()
    _sweep(units, residuals)
    _inspect_embedded(payload, residuals)
    cleaned = render(payload)
    Capture(cleaned=True).walk(cleaned, CAPTURE)
    cleaned["zelo_guard"] = {
        **provenance, "schema_version": SCHEMA_VERSION, "status": "guarded",
        "raw_sha256": raw_sha256, "cleaned_payload_sha256": payload_digest(cleaned),
        "request_messages_sha256": request_hash, "guarded_at": datetime.now(UTC).isoformat(),
        "zelo_coverage": len(last_seen), "masked_span_counts_by_type": dict(masked),
        "regex_fallback_counts_by_type": dict(fallback),
    }
    return cleaned


def verify_payload(blob, accepted_policy_digests, record_id=None):
    record = strict_json(blob)
    if not isinstance(record, dict):
        raise Rejected("invalid_cleaned_record")
    metadata = record.pop("zelo_guard", None)
    if (not isinstance(metadata, dict) or metadata.get("status") != "guarded"
            or metadata.get("schema_version") != SCHEMA_VERSION
            or (accepted_policy_digests is not None and metadata.get("policy_digest") not in accepted_policy_digests)
            or type(metadata.get("zelo_coverage")) is not int or metadata["zelo_coverage"] < 1
            or metadata.get("cleaned_payload_sha256") != payload_digest(record)
            or (record_id is not None and record.get("record_id", record_id) != record_id)):
        raise Rejected("invalid_cleaned_record")
    expected = {"status", "schema_version", "policy_digest", "model_revision", "model_precision",
                "raw_sha256", "cleaned_payload_sha256", "request_messages_sha256", "guarded_at",
                "zelo_coverage", "masked_span_counts_by_type", "regex_fallback_counts_by_type"}
    if metadata.keys() != expected:
        raise Rejected("invalid_cleaned_record")
    for key in ("policy_digest", "raw_sha256", "request_messages_sha256"):
        if not isinstance(metadata[key], str) or not HEX64.fullmatch(metadata[key]):
            raise Rejected("invalid_cleaned_record")
    for key in ("model_revision", "model_precision"):
        if not isinstance(metadata[key], str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", metadata[key]) or detect(metadata[key]):
            raise Rejected("invalid_cleaned_record")
    timestamp = metadata["guarded_at"]
    if not isinstance(timestamp, str) or datetime.fromisoformat(timestamp).utcoffset() != UTC.utcoffset(None):
        raise Rejected("invalid_cleaned_record")
    for key in ("masked_span_counts_by_type", "regex_fallback_counts_by_type"):
        counts = metadata[key]
        if not isinstance(counts, dict) or any(kind not in TYPES or type(n) is not int or n <= 0
                                               for kind, n in counts.items()):
            raise Rejected("invalid_cleaned_record")
    capture = Capture(cleaned=True)
    payload = capture.walk(record, CAPTURE)
    _sweep(_units(capture))
    _inspect_embedded(payload, cleaned=True)
    return metadata


def verify_cleaned_record(path, cleaned_root, accepted_policy_digests, *, encrypted=False):
    """Return whether a cleaned file meets the consumer gate."""
    from .storage import read_relative

    try:
        verify_payload(read_relative(path, cleaned_root, encrypted=encrypted), frozenset(accepted_policy_digests))
        return True
    except (OSError, ValueError, TypeError, RecursionError):
        return False
