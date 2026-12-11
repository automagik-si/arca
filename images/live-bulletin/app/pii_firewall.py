"""Fail-closed PII scanner for inbound state payloads.

Every payload is scanned before it is written to disk. The scanner walks the
whole JSON value (keys, strings and numbers) and reports a finding for each
Brazilian CPF, Brazilian phone number or e-mail address it sees. A payload
with at least one finding is rejected by the caller.

Findings carry the JSON path and the kind only, never the matched value, so a
rejection can be logged and returned without repeating the personal data.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Iterator, List, NamedTuple, Sequence

MAX_DEPTH = 40
MAX_NODES = 400_000
MAX_FINDINGS = 50

# Area codes (DDD) in use in Brazil.
_DDD = frozenset(
    int(x)
    for x in (
        "11 12 13 14 15 16 17 18 19 21 22 24 27 28 31 32 33 34 35 37 38 "
        "41 42 43 44 45 46 47 48 49 51 53 54 55 61 62 63 64 65 66 67 68 69 "
        "71 73 74 75 77 79 81 82 83 84 85 86 87 88 89 91 92 93 94 95 96 97 98 99"
    ).split()
)

_CPF_FORMATTED = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}\s?[-/]\s?\d{2}(?!\d)")
_DIGITS_11 = re.compile(r"(?<!\d)\d{11}(?!\d)")
# E-mails are found from each "@" outwards, over bounded windows, so that the
# scan stays linear on hostile input (a long run of letters with no "@" must
# not cost quadratic time on the ingest path).
_EMAIL_LOCAL_TAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}\Z")
_EMAIL_DOMAIN_HEAD = re.compile(r"[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})+")
_PHONE_COUNTRY = re.compile(
    r"(?<!\d)\+?55[\s.\-]?\(?(\d{2})\)?[\s.\-]?(?:9[\s.\-]?)?\d{4}[\s.\-]?\d{4}(?!\d)"
)
_PHONE_FORMATTED = re.compile(
    r"(?<![\d.,])\(?(\d{2})\)?[\s.\-]?(?:9[\s.\-]?\d{4}|[2-5]\d{3})[\s.\-]\d{4}(?!\d)"
)
_PHONE_PARENS = re.compile(r"\((\d{2})\)\s?9?\d{4}[\s.\-]?\d{4}(?!\d)")
_PHONE_MOBILE_RAW = re.compile(r"(?<!\d)(\d{2})9\d{8}(?!\d)")
_MESSAGING_ID = re.compile(r"(?<!\d)\d{10,15}@", re.ASCII)


class Finding(NamedTuple):
    path: str
    kind: str


class PIIRejected(Exception):
    """Raised by assert_clean when a payload has at least one finding."""

    def __init__(self, findings: Sequence[Finding]):
        super().__init__("payload rejected by the PII firewall")
        self.findings = list(findings)


def cpf_is_valid(digits: str) -> bool:
    """Mod-11 check of an 11-digit CPF. Repeated-digit sequences are not CPFs."""
    if len(digits) != 11 or not digits.isdigit() or digits == digits[0] * 11:
        return False
    for size in (9, 10):
        total = sum(int(digits[i]) * (size + 1 - i) for i in range(size))
        check = (total * 10) % 11 % 10
        if check != int(digits[size]):
            return False
    return True


def _email_domains(text: str) -> Iterator[str]:
    """Yield the domain of every e-mail address in text, in linear time."""
    at = text.find("@")
    while at != -1:
        local = _EMAIL_LOCAL_TAIL.search(text, max(0, at - 64), at)
        domain = _EMAIL_DOMAIN_HEAD.match(text, at + 1, at + 255)
        if local and domain:
            yield domain.group(0).lower()
        at = text.find("@", at + 1)


def _kinds_in_text(text: str, allow_email: bool, allow_domains: frozenset) -> List[str]:
    kinds: List[str] = []
    if _CPF_FORMATTED.search(text):
        kinds.append("cpf")
    else:
        for match in _DIGITS_11.finditer(text):
            if cpf_is_valid(match.group(0)):
                kinds.append("cpf")
                break
    for domain in _email_domains(text):
        if allow_email and domain in allow_domains:
            continue
        kinds.append("email")
        break
    if _MESSAGING_ID.search(text) and "email" not in kinds:
        kinds.append("phone")
    if "phone" not in kinds and _has_phone(text):
        kinds.append("phone")
    return kinds


def _has_phone(text: str) -> bool:
    for pattern in (_PHONE_COUNTRY, _PHONE_FORMATTED, _PHONE_PARENS, _PHONE_MOBILE_RAW):
        for match in pattern.finditer(text):
            if int(match.group(1)) in _DDD:
                return True
    return False


def scan(
    payload: Any,
    allow_email_paths: Iterable[str] = (),
    allow_email_domains: Iterable[str] = (),
) -> List[Finding]:
    """Return the findings for a JSON value. An empty list means clean.

    An e-mail is tolerated only at a path listed in allow_email_paths and only
    when its domain is in allow_email_domains. With the defaults no e-mail is
    tolerated anywhere.
    """
    email_paths = frozenset(allow_email_paths)
    email_domains = frozenset(d.strip().lower() for d in allow_email_domains if d.strip())
    findings: List[Finding] = []
    nodes = 0
    stack = [("$", payload, 0)]
    while stack:
        path, value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            findings.append(Finding(path, "too_large"))
            break
        if depth > MAX_DEPTH:
            findings.append(Finding(path, "too_deep"))
            break
        if len(findings) >= MAX_FINDINGS:
            break
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, str):
            allow = path in email_paths and bool(email_domains)
            for kind in _kinds_in_text(value, allow, email_domains):
                findings.append(Finding(path, kind))
        elif isinstance(value, (int, float)):
            for kind in _kinds_in_text(repr(value), False, email_domains):
                findings.append(Finding(path, kind))
        elif isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    findings.append(Finding(path, "unsupported_type"))
                    continue
                kinds = _kinds_in_text(key, False, email_domains)
                for kind in kinds:
                    findings.append(Finding(path + ".<key>", kind))
                stack.append((path + "." + ("<key>" if kinds else key), child, depth + 1))
        elif isinstance(value, (list, tuple)):
            for index, child in enumerate(value):
                stack.append(("%s[%d]" % (path, index), child, depth + 1))
        else:
            findings.append(Finding(path, "unsupported_type"))
    findings.sort()
    return findings[:MAX_FINDINGS]


def assert_clean(
    payload: Any,
    allow_email_paths: Iterable[str] = (),
    allow_email_domains: Iterable[str] = (),
) -> None:
    findings = scan(payload, allow_email_paths, allow_email_domains)
    if findings:
        raise PIIRejected(findings)
