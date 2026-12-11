"""Closed chat-completions schema and editable text regions."""

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from itertools import chain

from . import Rejected
from .detectors import detect

HEX64 = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
PARTICIPANT = r"participant_[1-9][0-9]{0,2}"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_key")
    return result


def _integer(text):
    if len(text.lstrip("-")) > 20:
        raise ValueError("integer_too_long")
    return int(text)


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite_number")
    return value


def strict_json(text):
    return json.loads(text, object_pairs_hook=_unique, parse_int=_integer,
                      parse_float=_finite, parse_constant=_finite)


def embedded_json(text):
    if text.lstrip().startswith(("{", "[")):
        try:
            value = strict_json(text)
        except (ValueError, RecursionError):
            # A permissive parse detects documents the strict loader refused.
            try:
                json.loads(text)
            except json.JSONDecodeError:
                return None
            except (ValueError, RecursionError):
                pass
            raise Rejected("json_args_invalid") from None
        if isinstance(value, (dict, list)):
            return value
    return None


@dataclass(eq=False)
class Text:
    value: str
    locked: str = ""
    replacement: str = ""
    placeholders: list = field(default_factory=list)

    def mask(self, edits):
        spans = iter(self.placeholders)
        span = next(spans, None)
        parts, inserted = [], []
        cursor = offset = 0
        # The final empty edit copies the suffix and its unchanged spans.
        for start, end, replacement in chain(edits, [(len(self.value), len(self.value), "")]):
            while span is not None and span[0] < start:
                if cursor <= span[0] and span[1] <= start:
                    inserted.append((span[0] + offset, span[1] + offset))
                span = next(spans, None)
            parts.extend((self.value[cursor:start], replacement))
            if replacement:
                inserted.append((start + offset, start + offset + len(replacement)))
            offset += len(replacement) - (end - start)
            cursor = end
        self.value = "".join(parts)
        self.placeholders = inserted


@dataclass(frozen=True)
class Arguments:
    value: dict


@dataclass(frozen=True)
class Object:
    fields: dict
    required: tuple = ()


@dataclass(frozen=True)
class Range:
    low: float
    high: float
    integer: bool = False


def enum(values):
    return frozenset(values.split())


TEXT, ID, NUMBER, JSON, SCHEMA = "text", "id", "number", "json", "schema"
ROLE = enum("system developer user assistant tool function")
FUNCTION = Object({"name": ID, "arguments": "arguments"}, ("name", "arguments"))
CALL = Object({"id": ID, "type": enum("function"), "function": FUNCTION, "index": Range(0, 127, True)},
              ("id", "type", "function"))
PART = Object({"type": enum("text"), "text": TEXT}, ("type", "text"))
MESSAGE = {
    "role": ROLE, "content": (TEXT, [PART]), "tool_calls": [CALL], "function_call": FUNCTION,
}
REQUEST = Object({
    "messages": [Object({**MESSAGE, "name": TEXT}, ("role",))],
    "model": ID, "temperature": Range(0, 2), "max_tokens": Range(1, 262144, True), "top_p": Range(0, 1),
    "tools": [Object({"type": enum("function"), "function": Object({
        "name": ID, "description": TEXT, "parameters": SCHEMA, "strict": bool,
    }, ("name",))}, ("type", "function"))],
    "tool_choice": (enum("none auto required"), Object({
        "type": enum("function"), "function": Object({"name": ID}, ("name",)),
    }, ("type", "function"))),
    "chat_template_kwargs": Object({"enable_thinking": bool}),
    "stream": bool, "stream_options": Object({"include_usage": bool}),
    "stop": (TEXT, [TEXT]),
    "response_format": "response_format",
    "presence_penalty": Range(-2, 2), "frequency_penalty": Range(-2, 2), "n": Range(1, 8, True), "user": TEXT,
    "seed": "drop",
}, ("messages",))
TOKENS = Range(0, 10_000_000, True)
RESPONSE = Object({
    "choices": [Object({
        "index": Range(0, 7, True), "message": Object({
            **MESSAGE, "role": enum("assistant"), "reasoning_content": TEXT, "refusal": TEXT,
        }, ("role",)),
        "finish_reason": enum("stop length tool_calls function_call content_filter"), "logprobs": "drop",
    }, ("index", "message", "finish_reason"))],
    "model": ID, "id": ID, "object": enum("chat.completion chat.completion.chunk"),
    "created": int, "system_fingerprint": ID,
    "usage": Object({
        "prompt_tokens": TOKENS, "completion_tokens": TOKENS, "total_tokens": TOKENS,
        "prompt_tokens_details": Object(dict.fromkeys(
            ("cached_tokens", "audio_tokens", "text_tokens", "image_tokens"), TOKENS)),
        "completion_tokens_details": Object(dict.fromkeys(
            ("reasoning_tokens", "audio_tokens", "accepted_prediction_tokens",
             "rejected_prediction_tokens", "text_tokens"), TOKENS)),
    }),
}, ("choices",))
CAPTURE = Object({
    "request": REQUEST, "response": RESPONSE, "team_id": "null",
    "record_id": HEX64, "litellm_call_id": UUID, "key_alias": ID,
    "started_at": "timestamp", "finished_at": "timestamp", "model": ID,
}, ("request", "response"))
SCHEMA_TYPE = enum("string number integer boolean object array null")
SCHEMA_FIELDS = Object({
    "type": (SCHEMA_TYPE, [SCHEMA_TYPE]), "properties": "properties", "required": [ID],
    "items": SCHEMA, "additionalProperties": (bool, SCHEMA),
    "anyOf": [SCHEMA], "oneOf": [SCHEMA], "allOf": [SCHEMA],
    "enum": ["scalar"], "const": "scalar", "description": TEXT, "title": TEXT, "pattern": ID,
    "default": JSON, "examples": [JSON], "minimum": NUMBER, "maximum": NUMBER,
    "exclusiveMinimum": NUMBER, "exclusiveMaximum": NUMBER, "minLength": int, "maxLength": int,
    "minItems": int, "maxItems": int, "uniqueItems": bool, "nullable": bool,
    "format": enum("date-time date time email uri uuid hostname ipv4 ipv6"),
})
SCHEMA_FORMAT = Object({
    "type": enum("json_schema"), "json_schema": Object({
        "name": ID, "description": TEXT, "schema": SCHEMA, "strict": bool,
    }, ("name", "schema")),
}, ("type", "json_schema"))
PLAIN_FORMAT = Object({"type": enum("text json_object")}, ("type",))


@dataclass
class Capture:
    cleaned: bool = False
    units: list = field(default_factory=list)
    participants: dict = field(default_factory=dict)

    def leaf(self, value, direction, locked=""):
        leaf = Text(value, locked)
        self.units.append((direction, [leaf]))
        return leaf

    def tree(self, value, depth, parts, label=""):
        if depth > 16:
            raise Rejected("json_args_invalid")
        if isinstance(value, dict):
            output = {}
            for key, child in sorted(value.items()):
                parts.extend((Text(key, "pii_in_json_key"), "\n"))
                output[key] = self.tree(child, depth + 1, parts, key)
            return output
        if isinstance(value, list):
            return [self.tree(child, depth + 1, parts, label) for child in value]
        if isinstance(value, str):
            if embedded_json(value) is not None:
                raise Rejected("nested_json_string")
            leaf = Text(value)
            parts.extend((Text(label, "pii_in_json_key"), ": ", leaf, "\n"))
            return leaf
        if type(value) in (int, float) and detect(canonical(value)):
            raise Rejected("pii_in_numeric_leaf")
        return value

    def walk(self, value, rule, direction="outbound", depth=0):
        if depth > 32:
            raise Rejected("invalid_value")
        if isinstance(rule, Object) and isinstance(value, dict):
            if not value.keys() <= rule.fields.keys():
                raise Rejected("unknown_field")
            if any(key not in value or (value[key] is None and key != "finish_reason")
                   for key in rule.required):
                raise Rejected("invalid_value")
            output = {}
            for key, spec in rule.fields.items():
                if key not in value:
                    continue
                if spec == "drop":
                    if self.cleaned:
                        raise Rejected("dropped_field_present")
                    continue
                content = value[key]
                if content is None and (rule is SCHEMA_FIELDS and key not in ("default", "const")
                                        or key in ("strict", "parameters", "description") and rule is not SCHEMA_FIELDS):
                    raise Rejected("invalid_value")
                try:
                    output[key] = self.walk(content, spec, direction, depth + 1) if content is not None else None
                except Rejected as failure:
                    if key == "content" and isinstance(content, (list, dict)) and str(failure) == "invalid_value":
                        raise Rejected("multimodal_part") from None
                    raise
                if rule is REQUEST.fields["messages"][0] and key == "name" and content:
                    if self.cleaned and not re.fullmatch(PARTICIPANT, content):
                        raise Rejected("invalid_value")
                    if not self.cleaned:
                        output[key].replacement = self.participants.setdefault(
                            content, f"participant_{len(self.participants) + 1}")
            return output
        if isinstance(rule, tuple):
            # These unions have disjoint wire types.
            for spec in rule:
                if (isinstance(value, list) and isinstance(spec, list)
                        or isinstance(value, dict) and (isinstance(spec, Object) or spec == SCHEMA)
                        or isinstance(value, str) and (spec == TEXT or isinstance(spec, frozenset))
                        or type(value) is bool and spec is bool):
                    return self.walk(value, spec, direction, depth)
        if isinstance(rule, list) and isinstance(value, list):
            return [self.walk(item, rule[0], "inbound" if rule is REQUEST.fields["messages"]
                              and isinstance(item, dict) and item.get("role") in ("user", "tool", "function")
                              else direction, depth + 1) for item in value]
        if isinstance(rule, frozenset) and isinstance(value, str) and value in rule:
            return value
        if isinstance(rule, Range):
            number = self.walk(value, int if rule.integer else NUMBER)
            if not rule.low <= number <= rule.high:
                raise Rejected("invalid_value")
            return number if rule.integer else round(number, 2)
        if rule in (int, NUMBER) and type(value) in ((int,) if rule is int else (int, float)):
            if detect(canonical(value)):
                raise Rejected("pii_in_numeric_leaf")
            return value
        if rule is bool and type(value) is bool:
            return value
        if rule in (TEXT, ID) and isinstance(value, str):
            return self.leaf(value, direction, "pii_in_identifier" if rule == ID else "")
        if isinstance(rule, re.Pattern) and isinstance(value, str) and rule.fullmatch(value):
            return value
        if rule == "timestamp" and isinstance(value, str) and re.fullmatch(
                r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", value, re.ASCII):
            datetime.fromisoformat(value)
            return value
        if rule == "null":
            raise Rejected("team_id_not_null")
        if rule == "response_format" and isinstance(value, dict):
            shape = SCHEMA_FORMAT if value.get("type") == "json_schema" else PLAIN_FORMAT
            return self.walk(value, shape, direction, depth)
        if rule == SCHEMA:
            return self.walk(value, SCHEMA_FIELDS, direction, depth + 1)
        if rule == "properties" and isinstance(value, dict):
            for key in sorted(value):
                self.leaf(key, direction, "pii_in_json_key")
            return {key: self.walk(child, SCHEMA, direction, depth + 1) for key, child in sorted(value.items())}
        if rule == "scalar" and (value is None or type(value) in (str, int, float, bool)):
            if isinstance(value, str):
                return self.leaf(value, direction)
            if type(value) in (int, float):
                return self.walk(value, NUMBER, direction)
            return value
        if rule in ("arguments", JSON):
            if rule == "arguments":
                try:
                    value = strict_json(value)
                except (ValueError, TypeError, RecursionError):
                    raise Rejected("json_args_invalid") from None
                if not isinstance(value, dict):
                    raise Rejected("json_args_invalid")
            parts = []
            result = self.tree(value, 0, parts)
            self.units.append((direction, parts))
            return Arguments(result) if rule == "arguments" else result
        raise Rejected("invalid_value")


def render(value):
    if isinstance(value, Text):
        return value.value
    if isinstance(value, Arguments):
        return canonical(render(value.value))
    if isinstance(value, dict):
        return {key: render(child) for key, child in value.items()}
    if isinstance(value, list):
        return [render(child) for child in value]
    return value
