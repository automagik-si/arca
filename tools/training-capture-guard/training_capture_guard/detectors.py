"""Local PII rules and credential rejection, using original text and both folded views."""

import re

from . import Rejected
from .normalize import VIEWS, norm

SECRET = re.compile(
    r"-----begin [a-z ]*private key-----|"
    r"\b(?:(?:akia|asia)[a-z0-9]{16}|gh[pousr]_[a-z0-9]{36})\b|"
    r"\b(?:github_pat_[a-z0-9_]{22,}|sk-[a-z0-9_-]{20,}|bearer\s+[a-z0-9._~+/=-]{20,})",
    re.IGNORECASE | re.ASCII,
)


def _mod11(text, weights, next_weights):
    digits = [ord(char.upper()) - 48 for char in text]
    if len(set(digits)) == 1:
        return False
    for weight in (weights, next_weights):
        total = sum(digit * factor for digit, factor in zip(digits, weight))
        check = (11 - total % 11) % 11
        if (check if check < 10 else 0) != digits[len(weight)]:
            return False
    return True


def _luhn(text):
    digits = [int(char) for char in text if char.isdecimal()]
    total = sum(digit if i % 2 == 0 else sum(divmod(2 * digit, 10))
                for i, digit in enumerate(reversed(digits)))
    return len(set(digits)) > 1 and total % 10 == 0


def _ipv4(text):
    return all(int(part) <= 255 for part in text.split("."))


RULES = (
    ("cpf", r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)", None),
    ("cpf", r"(?<!\d)\d{11}(?!\d)", lambda s: _mod11(s, range(10, 1, -1), range(11, 1, -1))),
    ("cnpj", r"(?<![a-z0-9])[a-z0-9]{2}\.[a-z0-9]{3}\.[a-z0-9]{3}/[a-z0-9]{4}-\d{2}(?![a-z0-9])", None),
    ("cnpj", r"(?<![a-z0-9])[a-z0-9]{12}\d{2}(?![a-z0-9])", lambda s: _mod11(
        s, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2), (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))),
    ("rg", r"\b(?:rg\b|r\.g\.|identidade\b)\D{0,12}(\d{1,2}\.?\d{3}\.?\d{3}-?[\dx])(?!\w)", None),
    ("phone", r"(?<!\d)(?:\+?55[ -]?)?(?:\([1-9]{2}\)|[1-9]{2})[ -]?(?:9\d{4}|[2-5]\d{3})[ -]?\d{4}(?!\d)", None),
    ("email", r"(?<![a-z0-9._%+-])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", None),
    ("cep", r"(?<!\d)\d{5}-\d{3}(?!\d)", None),
    ("cep", r"\bcep\b\W{0,3}(\d{8})(?!\d)", None),
    ("credit_card", r"(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?![ -]?\d)", _luhn),
    ("ip_address", r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]\d|\w)", _ipv4),
    ("os_username", r'''/(?:[h]ome|users)/([^/\s"'\x60:;,]+)''', None),
    ("os_username", r'''[a-z]:\\users\\([^\\\s"'\x60:;,]+)''', None),
)
RULES = tuple((kind, re.compile(pattern, re.IGNORECASE | re.ASCII), check)
              for kind, pattern, check in RULES)


def detect(text, breaks=(), views=None):
    """Return original offsets for every PII hit. A credential rejects the whole record."""
    hits = set()
    if views is None:
        views = [norm(text, view, breaks) for view in VIEWS]
    for folded, starts, ends in [(text, range(len(text)), range(1, len(text) + 1)), *views]:
        if SECRET.search(folded):
            raise Rejected("secret_detected")
        for kind, pattern, check in RULES:
            for match in pattern.finditer(folded):
                if check is None or check(match[0]):
                    start, end = match.span(pattern.groups)
                    hits.add((starts[start], ends[end - 1], kind))
    return hits
