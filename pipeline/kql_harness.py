"""Datatable-based KQL test harness for Microsoft Sentinel and Defender XDR rules.

Executes canonical detection rule KQL queries against structured positive and negative
sample datasets in CI, and generates standalone KQL `datatable(...)` snippets that
analysts can also run directly in Sentinel Logs or Defender XDR Advanced Hunting.

The evaluator follows the Kusto semantics that detections rely on: `has` matches whole
terms, `=~`, `in~` and the string operators ignore case, null is sticky through ordering
comparisons, `between`, `not()`, `and` and `or` (and `where` drops a null result), a null
differs from any non-null value, and aggregations ignore nulls. See the KQL reference on
Microsoft Learn:
https://learn.microsoft.com/en-us/kusto/query/
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import ipaddress
import json
import math
import re
import statistics
import sys
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

from pipeline.checks.kql import _split_top_level, strip_kql_comments_and_strings, validate_kql
from pipeline.render import _output_columns, _to_sentinel_query, _xdr_entity_mappings

# Timespan literal suffixes, in seconds.
# https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/timespan
TIMESPAN_SECONDS = {
    "d": 86400,
    "day": 86400,
    "days": 86400,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "m": 60,
    "min": 60,
    "minute": 60,
    "minutes": 60,
    "s": 1,
    "sec": 1,
    "second": 1,
    "seconds": 1,
    "ms": 0.001,
    "milli": 0.001,
    "millis": 0.001,
    "millisecond": 0.001,
    "milliseconds": 0.001,
    "microsecond": 0.000001,
    "microseconds": 0.000001,
    "tick": 0.0000001,
    "ticks": 0.0000001,
}
_TS_UNITS = "|".join(sorted(TIMESPAN_SECONDS, key=len, reverse=True))

TOKEN_SPEC = [
    ("SKIP", r"[ \t\r\n]+"),
    ("COMMENT", r"//[^\n]*"),
    ("TYPED", r"(?<![A-Za-z0-9_])(?:datetime|timespan)\s*\([^()]*\)"),
    (
        "STRING",
        r"```[\s\S]*?```"
        r'|[hH]?@"(?:[^"]|"")*"'
        r"|[hH]?@'(?:[^']|'')*'"
        r'|[hH]?"(?:\\.|[^"\\])*"'
        r"|[hH]?'(?:\\.|[^'\\])*'",
    ),
    ("TIMESPAN", rf"\d+(?:\.\d+)?(?:{_TS_UNITS})\b"),
    ("NUMBER", r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"),
    ("OP", r"==|!=|=~|!~|<>|<=|>=|<|>"),
    ("ASSIGN", r"="),
    ("DOTDOT", r"\.\."),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("LBRACKET", r"\["),
    ("RBRACKET", r"\]"),
    ("LBRACE", r"\{"),
    ("RBRACE", r"\}"),
    ("COMMA", r","),
    ("COLON", r":"),
    ("SEMI", r";"),
    ("PIPE", r"\|"),
    ("PLUS", r"\+"),
    ("MINUS", r"-"),
    ("STAR", r"\*"),
    ("SLASH", r"/"),
    ("PERCENT", r"%"),
    ("DOT", r"\."),
    ("IDENT", r"(?:\$|!)?[A-Za-z_][A-Za-z0-9_]*~?"),
    ("OTHER", r"."),
]
MASTER_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC))


RFC1918 = [
    ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
]
NOW_KEY = "$now"
TABLES_KEY = "$tables"
CACHE_KEY = "$cache"
WATCHLIST_RE = re.compile(r"""^_GetWatchlist\(\s*["'](\w+)["']\s*\)$""")
ISO_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:")
TIMESPAN_UNITS = {"d": "days", "h": "hours", "m": "minutes", "s": "seconds"}
LET_RE = re.compile(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", re.S)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MISSING = object()
RANGE_ROW_LIMIT = 100000


class _Table(list):
    """Rows bound by a tabular `let`, usable as a source, a join side or an `in (...)` list."""

    def first_column(self) -> list[Any]:
        return [next(iter(row.values()), None) for row in self]


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    start: int = 0
    end: int = 0


@lru_cache(maxsize=8192)
def _tokenize(expr: str) -> tuple[Token, ...]:
    tokens: list[Token] = []
    for match in MASTER_RE.finditer(expr):
        kind = match.lastgroup
        assert kind is not None
        if kind in ("SKIP", "COMMENT"):
            continue
        tokens.append(Token(kind, match.group(), match.start(), match.end()))
    return tuple(tokens)


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "0": "\0"}


def _unquote(raw: str) -> str:
    """Decode a KQL string literal, including verbatim `@"..."` and obfuscated `h"..."`."""
    if raw.startswith("```"):
        return raw[3:-3]
    if raw[0] in "hH":
        raw = raw[1:]
    if raw[0] == "@":
        quote = raw[1]
        return raw[2:-1].replace(quote * 2, quote)

    def _escape(match: re.Match[str]) -> str:
        esc = match.group(1)
        if len(esc) == 5 and esc[0] == "u":
            return chr(int(esc[1:], 16))
        return _ESCAPES.get(esc, "\\" + esc)

    return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", _escape, raw[1:-1], flags=re.S)


# ---------------------------------------------------------------------------------------
# String-aware text helpers. Masking replaces string literals with a filler character so
# that delimiters and keywords inside strings are never mistaken for query structure.
# ---------------------------------------------------------------------------------------


def _literal_spans(text: str) -> list[tuple[int, int, str]]:
    """Return (start, end, kind) for every string literal and // comment in `text`."""
    spans: list[tuple[int, int, str]] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if text.startswith("```", i):
            end = text.find("```", i + 3)
            end = n if end == -1 else end + 3
            spans.append((i, end, "string"))
            i = end
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            spans.append((i, end, "comment"))
            i = end
            continue
        start = j = i
        prev_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if ch in "hH" and not prev_ident and i + 1 < n and text[i + 1] in "@\"'":
            j = i + 1
        if text[j] == "@" and j + 1 < n and text[j + 1] in "\"'" and not (j == i and prev_ident):
            quote, k = text[j + 1], j + 2
            while k < n:
                if text[k] == quote:
                    if k + 1 < n and text[k + 1] == quote:
                        k += 2
                        continue
                    break
                k += 1
            spans.append((start, min(k + 1, n), "string"))
            i = k + 1
            continue
        if text[j] in "\"'":
            quote, k = text[j], j + 1
            while k < n and text[k] != quote:
                k += 2 if text[k] == "\\" else 1
            spans.append((start, min(k + 1, n), "string"))
            i = k + 1
            continue
        i += 1
    return spans


def _strip_comments_only(query: str) -> str:
    """Remove // line comments outside string literals."""
    out: list[str] = []
    pos = 0
    for start, end, kind in _literal_spans(query):
        if kind == "comment":
            out.append(query[pos:start])
            pos = end
    out.append(query[pos:])
    return "".join(out)


@lru_cache(maxsize=8192)
def _mask(text: str) -> str:
    """Return `text` with every string literal and comment replaced by filler characters."""
    chars = list(text)
    for start, end, _ in _literal_spans(text):
        chars[start:end] = "\x01" * (end - start)
    return "".join(chars)


@lru_cache(maxsize=4096)
def _depths(text: str) -> tuple[int, ...]:
    """Bracket depth before each character, ignoring brackets inside strings."""
    out: list[int] = []
    depth = 0
    for ch in _mask(text):
        if ch in ")]}":
            depth = max(0, depth - 1)
        out.append(depth)
        if ch in "([{":
            depth += 1
    return tuple(out)


def _split_top(text: str, sep: str) -> list[str]:
    """Split on a single-character separator at bracket depth 0, outside strings."""
    parts: list[str] = []
    masked = _mask(text)
    depth = 0
    last = 0
    for i, ch in enumerate(masked):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[last:i])
            last = i + 1
    parts.append(text[last:])
    return parts


def _split_top_level_preserving_strings(text: str, sep: str) -> list[str]:
    """Split text on `sep` at delimiter depth 0 while ignoring separators inside quotes."""
    return _split_top(text, sep)


def _split_args(text: str) -> list[str]:
    return [part.strip() for part in _split_top(text, ",") if part.strip()]


def _find_top_kw(text: str, pattern: str, flags: int = 0) -> re.Match[str] | None:
    """Find the first match of `pattern` at bracket depth 0 and outside strings."""
    masked = _mask(text)
    depths = _depths(text)
    for match in re.finditer(pattern, masked, flags):
        if match.start() < len(depths) and depths[match.start()] == 0:
            return match
    return None


def _match_close(text: str, open_idx: int) -> int:
    """Index of the bracket closing the one at `open_idx`, or -1."""
    masked = _mask(text)
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _wrapped(text: str) -> bool:
    """True when the whole of `text` sits inside one pair of parentheses."""
    return text.startswith("(") and _match_close(text, 0) == len(text) - 1


_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(?![=~])\s*(.*)$", re.S)
_BRACKET_ASSIGN_RE = re.compile(r"""^\s*\[\s*(['"])(.+?)\1\s*\]\s*=(?![=~])\s*(.*)$""", re.S)
_BRACKET_NAME_RE = re.compile(r"""^\[\s*(['"])(.+?)\1\s*\]$""")


def _split_assign(text: str) -> tuple[str | None, str]:
    """Split `Name = expr` into its parts. Returns (None, expr) when there is no name."""
    match = _ASSIGN_RE.match(text)
    if match:
        return match.group(1), match.group(2).strip()
    match = _BRACKET_ASSIGN_RE.match(text)
    if match:
        return match.group(2), match.group(3).strip()
    return None, text.strip()


def _column_name(text: str) -> str:
    text = text.strip()
    match = _BRACKET_NAME_RE.match(text)
    return match.group(2) if match else text


def _default_name(expr: str) -> str:
    """Column name KQL gives an unnamed expression in extend, project and summarize by."""
    expr = expr.strip()
    if IDENT_RE.fullmatch(expr):
        return expr
    match = _BRACKET_NAME_RE.match(expr)
    if match:
        return match.group(2)
    match = re.fullmatch(r"(?:bin|floor)\s*\(\s*([A-Za-z_]\w*)\s*,.*\)", expr, re.S)
    if match:
        return match.group(1)
    return expr


# ---------------------------------------------------------------------------------------
# Values and conversions
# ---------------------------------------------------------------------------------------


def _parse_time(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=UTC)
    if val is None or isinstance(val, (bool, int, float, timedelta, dict, list)):
        return None
    text = str(val).strip()
    if not text:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


_TS_CLOCK_RE = re.compile(r"^(-)?(?:(\d+)\.)?(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?$")


def _parse_timespan(val: Any) -> timedelta | None:
    if isinstance(val, timedelta):
        return val
    if val is None or isinstance(val, (bool, int, float, datetime, dict, list)):
        return None
    text = str(val).strip()
    match = re.fullmatch(rf"(-)?(\d+(?:\.\d+)?)({_TS_UNITS})", text)
    if match:
        seconds = float(match.group(2)) * TIMESPAN_SECONDS[match.group(3)]
        return timedelta(seconds=-seconds if match.group(1) else seconds)
    match = _TS_CLOCK_RE.match(text)
    if match:
        sign, days, hours, minutes, seconds, frac = match.groups()
        total = (
            int(days or 0) * 86400
            + int(hours) * 3600
            + int(minutes) * 60
            + int(seconds or 0)
            + (float(f"0.{frac}") if frac else 0.0)
        )
        return timedelta(seconds=-total if sign else total)
    return None


def _parse_json(val: Any) -> Any:
    """KQL parse_json returns the input unchanged when it is not valid JSON."""
    if not isinstance(val, str):
        return val
    try:
        return json.loads(val)
    except json.JSONDecodeError:
        return val


def _bin(val: Any, size: Any) -> Any:
    """Round a time or number down to a multiple of `size`."""
    if val is None or size is None:
        return None
    if isinstance(size, timedelta):
        if isinstance(val, timedelta):
            return val - val % size
        when = _parse_time(val)
        return None if when is None else when - (when - datetime.min.replace(tzinfo=UTC)) % size
    num = _num(val)
    return None if num is None or not size else num // size * size


def _format_kql_datetime(val: datetime) -> str:
    when = val.astimezone(UTC) if val.tzinfo else val
    text = when.strftime("%Y-%m-%dT%H:%M:%S")
    if when.microsecond:
        text += f".{when.microsecond:06d}0"
    return text + "Z"


def _format_kql_timespan(val: timedelta) -> str:
    micros = val // timedelta(microseconds=1)
    sign = "-" if micros < 0 else ""
    micros = abs(micros)
    days, rem = divmod(micros, 86400 * 10**6)
    hours, rem = divmod(rem, 3600 * 10**6)
    minutes, rem = divmod(rem, 60 * 10**6)
    seconds, micro = divmod(rem, 10**6)
    text = f"{sign}{f'{days}.' if days else ''}{hours:02d}:{minutes:02d}:{seconds:02d}"
    return text + (f".{micro:06d}0" if micro else "")


def _json_default(val: Any) -> Any:
    return _to_str(val)


def _to_str(val: Any) -> str:
    """KQL tostring(): null is empty, dynamic values become compact JSON."""
    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), ensure_ascii=False, default=_json_default)
    if isinstance(val, datetime):
        return _format_kql_datetime(val)
    if isinstance(val, timedelta):
        return _format_kql_timespan(val)
    if isinstance(val, float) and val.is_integer() and abs(val) < 1e15:
        return str(int(val))
    return str(val)


def _num(val: Any) -> int | float | None:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (int, float)):
        return val
    if isinstance(val, str):
        try:
            return int(val)
        except ValueError:
            try:
                return float(val)
            except ValueError:
                return None
    return None


def _toint(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return None if math.isnan(val) or math.isinf(val) else int(val)
    num = _num(str(val).strip()) if isinstance(val, str) else None
    return None if num is None else _toint(num)


def _todouble(val: Any) -> float | None:
    if val is None or isinstance(val, (datetime, dict, list)):
        return None
    if isinstance(val, timedelta):
        return val / timedelta(microseconds=1) * 10
    num = _num(val.strip() if isinstance(val, str) else val)
    return None if num is None else float(num)


def _tobool(val: Any) -> bool | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    text = str(val).strip().lower()
    if text in ("true", "1"):
        return True
    if text in ("false", "0"):
        return False
    return None


def _truthy(val: Any) -> bool:
    return False if val is None else bool(val)


def _hashable(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return ("$dynamic", json.dumps(val, sort_keys=True, default=_json_default))
    return val


def _is_timeish(val: Any) -> bool:
    return isinstance(val, datetime) or (isinstance(val, str) and bool(ISO_TIME_RE.match(val)))


def _sort_value(val: Any) -> tuple[int, Any]:
    """Key that orders mixed KQL values: numbers, then datetimes, timespans and strings."""
    if isinstance(val, bool):
        return (0, int(val))
    if isinstance(val, (int, float)):
        return (0, val)
    if isinstance(val, datetime) or _is_timeish(val):
        when = _parse_time(val)
        if when is not None:
            return (1, when.timestamp())
    if isinstance(val, timedelta):
        return (2, val.total_seconds())
    if isinstance(val, str):
        return (3, val)
    return (4, _to_str(val))


def _kql_eq(left: Any, right: Any) -> bool:
    if left is None or right is None:
        if left is None and right is None:
            return True
        # A string column is never null in Kusto; a missing sample value stands for "".
        other = right if left is None else left
        return isinstance(other, str) and other == ""
    if isinstance(left, datetime) or isinstance(right, datetime):
        ltime, rtime = _parse_time(left), _parse_time(right)
        return ltime is not None and ltime == rtime
    if isinstance(left, timedelta) or isinstance(right, timedelta):
        lspan, rspan = _parse_timespan(left), _parse_timespan(right)
        return lspan is not None and lspan == rspan
    return bool(left == right)


def _kql_order(op: str, left: Any, right: Any) -> bool | None:
    if left is None or right is None:
        # Null is sticky through ordering comparisons.
        return None
    if _is_timeish(left) or _is_timeish(right):
        left, right = _parse_time(left), _parse_time(right)
    elif isinstance(left, timedelta) or isinstance(right, timedelta):
        left, right = _parse_timespan(left), _parse_timespan(right)
    elif not (isinstance(left, str) and isinstance(right, str)):
        left, right = _num(left), _num(right)
    if left is None or right is None:
        return False
    try:
        if op == "<":
            return bool(left < right)
        if op == "<=":
            return bool(left <= right)
        if op == ">":
            return bool(left > right)
        if op == ">=":
            return bool(left >= right)
    except TypeError:
        return False
    raise ValueError(f"Unsupported operator: {op}")


def _compare(op: str, left: Any, right: Any) -> bool | None:
    if op == "==":
        return _kql_eq(left, right)
    if op in ("!=", "<>"):
        if left is None or right is None:
            other = right if left is None else left
            if other is None:
                return False
            # A missing string sample stands for "", which Kusto strings use for null.
            # Any other null differs from a non-null value.
            return other != "" if isinstance(other, str) else True
        return not _kql_eq(left, right)
    if op == "=~":
        return _to_str(left).lower() == _to_str(right).lower()
    if op == "!~":
        return _to_str(left).lower() != _to_str(right).lower()
    return _kql_order(op, left, right)


def _temporal(val: Any) -> Any:
    if isinstance(val, str) and _is_timeish(val):
        return _parse_time(val)
    return val


def _arith(op: str, left: Any, right: Any) -> Any:
    """KQL arithmetic. Null in, null out; incompatible types give null."""
    if left is None or right is None:
        return None
    temporal = (datetime, timedelta)
    if isinstance(left, temporal) or isinstance(right, temporal) or (
        _is_timeish(left) and _is_timeish(right)
    ):
        left, right = _temporal(left), _temporal(right)
    if isinstance(left, str) or isinstance(right, str):
        if op == "+" and isinstance(left, str) and isinstance(right, str):
            return left + right
        return None
    if isinstance(left, bool):
        left = int(left)
    if isinstance(right, bool):
        right = int(right)
    try:
        if op == "+":
            return left + right
        if op == "-":
            return left - right
        if op == "*":
            return left * right
        if op == "/":
            if isinstance(left, int) and isinstance(right, int):
                if right == 0:
                    return None
                quotient = abs(left) // abs(right)
                return quotient if (left >= 0) == (right > 0) else -quotient
            if isinstance(right, timedelta) and not right:
                return None
            if isinstance(right, (int, float)) and right == 0:
                return None
            return left / right
        if op == "%":
            # Kusto modulo is never negative: 0 <= N % D < abs(D).
            if right == 0:
                return None
            return left % abs(right)
    except (TypeError, ZeroDivisionError, OverflowError, ValueError):
        return None
    raise ValueError(f"Unsupported arithmetic operator: {op}")


def _negate(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (int, float, timedelta)) and not isinstance(val, bool):
        return -val
    return None


def _kql_has(haystack: str, needle: str, case_sensitive: bool = False) -> bool:
    """KQL 'has': the text must start and end on a term boundary, even if it has punctuation.

    A term is a run of letters and digits, so `has "-enc"` does not match "-encodedcommand".
    """
    if not needle:
        return True
    before = r"(?<![A-Za-z0-9])" if needle[0].isalnum() else ""
    after = r"(?![A-Za-z0-9])" if needle[-1].isalnum() else ""
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.search(before + re.escape(needle) + after, haystack, flags) is not None


def _kql_hasprefix(haystack: str, needle: str, case_sensitive: bool = False) -> bool:
    before = r"(?<![A-Za-z0-9])" if needle[:1].isalnum() else ""
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.search(before + re.escape(needle), haystack, flags) is not None


def _kql_hassuffix(haystack: str, needle: str, case_sensitive: bool = False) -> bool:
    after = r"(?![A-Za-z0-9])" if needle[-1:].isalnum() else ""
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.search(re.escape(needle) + after, haystack, flags) is not None


_REGEX_FLAGS = {"i": re.I, "m": re.M, "s": re.S, "x": re.X}


@lru_cache(maxsize=2048)
def _regex(pattern: str) -> re.Pattern[str]:
    """Compile an RE2 pattern with Python `re`, lifting inline flags to the front."""
    flags = 0

    def _lift(match: re.Match[str]) -> str:
        nonlocal flags
        for ch in match.group(1):
            flags |= _REGEX_FLAGS[ch]
        return ""

    pattern = re.sub(r"(?<!\\)\(\?([imsx]+)\)", _lift, pattern.replace(r"\z", r"\Z"))
    return re.compile(pattern, flags)


STRING_OPS: dict[str, tuple[Callable[[str, str], bool], bool]] = {
    "has": (lambda h, n: _kql_has(h, n), False),
    "has_cs": (lambda h, n: _kql_has(h, n, True), False),
    "hasprefix": (lambda h, n: _kql_hasprefix(h, n), False),
    "hasprefix_cs": (lambda h, n: _kql_hasprefix(h, n, True), False),
    "hassuffix": (lambda h, n: _kql_hassuffix(h, n), False),
    "hassuffix_cs": (lambda h, n: _kql_hassuffix(h, n, True), False),
    "contains": (lambda h, n: n.lower() in h.lower(), False),
    "contains_cs": (lambda h, n: n in h, False),
    "startswith": (lambda h, n: h.lower().startswith(n.lower()), False),
    "startswith_cs": (lambda h, n: h.startswith(n), False),
    "endswith": (lambda h, n: h.lower().endswith(n.lower()), False),
    "endswith_cs": (lambda h, n: h.endswith(n), False),
    "matches": (lambda h, n: _regex(n).search(h) is not None, False),
}
STRING_OPS.update({f"!{name}": (fn, True) for name, (fn, _) in list(STRING_OPS.items())})
LIST_OPS = {"in", "in~", "!in", "!in~", "has_any", "has_all"}


def _apply_string_op(kw: str, left: Any, right: Any) -> bool:
    fn, negate = STRING_OPS[kw]
    result = fn(_to_str(left), _to_str(right))
    return not result if negate else result


def _flatten_items(items: list[Any]) -> list[Any]:
    flat: list[Any] = []
    for item in items:
        if isinstance(item, _Table):
            flat.extend(item.first_column())
        elif isinstance(item, list):
            flat.extend(item)
        else:
            flat.append(item)
    return flat


def _apply_list_op(kw: str, left: Any, items: list[Any]) -> bool:
    flat = _flatten_items(items)
    if kw in ("in", "!in"):
        res = any(_kql_eq(left, item) for item in flat)
        return res if kw == "in" else not res
    if kw in ("in~", "!in~"):
        low = _to_str(left).lower()
        res = any(low == _to_str(item).lower() for item in flat)
        return res if kw == "in~" else not res
    hay = _to_str(left)
    if kw == "has_any":
        return any(_kql_has(hay, _to_str(item)) for item in flat)
    if kw == "has_all":
        return all(_kql_has(hay, _to_str(item)) for item in flat)
    raise ValueError(f"Unsupported list operator: {kw}")


def _between(val: Any, low: Any, high: Any) -> bool | None:
    if val is None or low is None or high is None:
        return None
    if _is_timeish(val) or _is_timeish(low):
        val, low = _parse_time(val), _parse_time(low)
        high = low + high if isinstance(high, timedelta) and low else _parse_time(high)
    elif isinstance(val, timedelta):
        val, low, high = _parse_timespan(val), _parse_timespan(low), _parse_timespan(high)
    else:
        val, low, high = _num(val), _num(low), _num(high)
    if val is None or low is None or high is None:
        return None
    return bool(low <= val <= high)


def _kql_not(val: Any) -> bool | None:
    return None if val is None else not bool(val)


def _kql_and(left: Any, right: Any) -> bool | None:
    """Three-valued AND: false wins, then null."""
    if (left is not None and not left) or (right is not None and not right):
        return False
    return None if left is None or right is None else True


def _kql_or(left: Any, right: Any) -> bool | None:
    """Three-valued OR: true wins, then null."""
    if (left is not None and bool(left)) or (right is not None and bool(right)):
        return True
    return None if left is None or right is None else False


def _typed_literal(text: str) -> Any:
    match = re.match(r"^(datetime|timespan)\s*\((.*)\)$", text, re.S)
    assert match is not None
    inner = match.group(2).strip()
    if inner.lower() == "null" or not inner:
        return None
    if match.group(1) == "datetime":
        return _parse_time(inner)
    return _parse_timespan(inner)


# ---------------------------------------------------------------------------------------
# Expression evaluation
# ---------------------------------------------------------------------------------------

# Functions whose arguments are tabular expressions or need the neighbouring rows.
LAZY_FUNCS = {"toscalar", "materialize", "prev", "next", "row_number", "guid"}
TABULAR_ARG_FUNCS = {"toscalar", "materialize"}

AGG_FUNCS = {
    "count",
    "countif",
    "dcount",
    "dcountif",
    "count_distinct",
    "count_distinctif",
    "sum",
    "sumif",
    "avg",
    "avgif",
    "min",
    "max",
    "minif",
    "maxif",
    "make_set",
    "make_set_if",
    "makeset",
    "make_list",
    "make_list_if",
    "makelist",
    "make_bag",
    "make_bag_if",
    "take_any",
    "take_anyif",
    "any",
    "anyif",
    "percentile",
    "percentiles",
    "percentiles_array",
    "stdev",
    "stdevif",
    "stdevp",
    "variance",
    "varianceif",
    "variancep",
    "arg_max",
    "arg_min",
}


class _ExprParser:
    """Recursive-descent evaluator for KQL scalar and boolean expressions over a row.

    `ctx` is (rows, index) for functions that read neighbouring rows, such as prev().
    `group` holds the rows of a summarize group, which turns aggregation calls on.
    """

    def __init__(
        self,
        tokens: tuple[Token, ...],
        src: str,
        row: dict[str, Any],
        env: dict[str, Any],
        ctx: tuple[list[dict[str, Any]], int] | None = None,
        group: list[dict[str, Any]] | None = None,
    ) -> None:
        self.tokens = tokens
        self.src = src
        self.row = row
        self.env = env
        self.ctx = ctx
        self.group = group
        self.dynamic = False
        self.pos = 0

    def peek(self, offset: int = 0) -> Token | None:
        idx = self.pos + offset
        return self.tokens[idx] if idx < len(self.tokens) else None

    def _is(self, kind: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok is not None and tok.kind == kind

    def _is_word(self, word: str) -> bool:
        tok = self.peek()
        return tok is not None and tok.kind == "IDENT" and tok.value.lower() == word

    def consume(self, expected_kind: str | None = None) -> Token:
        tok = self.peek()
        if tok is None:
            raise ValueError(f"Unexpected end of KQL expression: {self.src.strip()[:80]}")
        if expected_kind and tok.kind != expected_kind:
            raise ValueError(
                f"Expected {expected_kind}, got {tok.kind} ({tok.value!r}) in KQL expression: "
                f"{self.src.strip()[:80]}"
            )
        self.pos += 1
        return tok

    def parse(self) -> Any:
        val = self.parse_or()
        tok = self.peek()
        if tok is not None:
            raise ValueError(
                f"Unexpected {tok.value!r} in KQL expression: {self.src.strip()[:80]}"
            )
        return val

    def parse_or(self) -> Any:
        left = self.parse_and()
        while self._is_word("or"):
            self.consume()
            right = self.parse_and()
            left = _kql_or(left, right)
        return left

    def parse_and(self) -> Any:
        left = self.parse_not()
        while self._is_word("and"):
            self.consume()
            right = self.parse_not()
            left = _kql_and(left, right)
        return left

    def parse_not(self) -> Any:
        if self._is_word("not"):
            self.consume()
            if self._is("LPAREN"):
                self.consume("LPAREN")
                val = self.parse_or()
                self.consume("RPAREN")
                return _kql_not(val)
            return _kql_not(self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self) -> Any:
        left = self.parse_additive()
        tok = self.peek()
        if tok is None:
            return left
        if tok.kind == "OP":
            op = self.consume().value
            return _compare(op, left, self.parse_additive())
        if tok.kind == "IDENT":
            kw = tok.value.lower()
            if kw in LIST_OPS:
                self.consume()
                return _apply_list_op(kw, left, self._parse_list_operand())
            if kw in ("between", "!between"):
                self.consume()
                self.consume("LPAREN")
                low = self.parse_additive()
                self.consume("DOTDOT")
                high = self.parse_additive()
                self.consume("RPAREN")
                res = _between(left, low, high)
                return res if kw == "between" else _kql_not(res)
            if kw in STRING_OPS:
                self.consume()
                if kw.lstrip("!") == "matches" and self.consume("IDENT").value.lower() != "regex":
                    raise ValueError("Expected 'regex' after 'matches'")
                return _apply_string_op(kw, left, self.parse_additive())
        return left

    def parse_additive(self) -> Any:
        left = self.parse_multiplicative()
        while self._is("PLUS") or self._is("MINUS"):
            op = self.consume().value
            left = _arith(op, left, self.parse_multiplicative())
        return left

    def parse_multiplicative(self) -> Any:
        left = self.parse_unary()
        while self._is("STAR") or self._is("SLASH") or self._is("PERCENT"):
            op = self.consume().value
            left = _arith(op, left, self.parse_unary())
        return left

    def parse_unary(self) -> Any:
        if self._is("MINUS"):
            self.consume()
            return _negate(self.parse_unary())
        if self._is("PLUS"):
            self.consume()
            return self.parse_unary()
        return self.parse_primary()

    def _matching(self, idx: int) -> int:
        depth = 0
        for i in range(idx, len(self.tokens)):
            kind = self.tokens[i].kind
            if kind in ("LPAREN", "LBRACKET", "LBRACE"):
                depth += 1
            elif kind in ("RPAREN", "RBRACKET", "RBRACE"):
                depth -= 1
                if depth == 0:
                    return i
        raise ValueError(f"Unbalanced parentheses in KQL expression: {self.src.strip()[:80]}")

    def _raw_args(self, split: bool = True) -> list[str]:
        """Return the raw text of each argument of the call at the current '('."""
        close = self._matching(self.pos)
        inner = self.src[self.tokens[self.pos].end : self.tokens[close].start]
        self.pos = close + 1
        return _split_args(inner) if split else [inner]

    def _parse_tuple(self) -> list[Any]:
        self.consume("LPAREN")
        items: list[Any] = []
        if not self._is("RPAREN"):
            items.append(self.parse_or())
            while self._is("COMMA"):
                self.consume("COMMA")
                items.append(self.parse_or())
        self.consume("RPAREN")
        return items

    def _subquery(self, text: str) -> list[dict[str, Any]]:
        cache = self.env.setdefault(CACHE_KEY, {})
        key = ("tabular", text)
        if key not in cache:
            cache[key] = _run_tabular(text, self.env)
        return cache[key]

    def _parse_list_operand(self) -> list[Any]:
        if not self._is("LPAREN"):
            return [self.parse_primary()]
        close = self._matching(self.pos)
        inner = self.src[self.tokens[self.pos].end : self.tokens[close].start].strip()
        is_column = IDENT_RE.fullmatch(inner) is not None and inner in self.row
        if not is_column and _is_tabular_operand(inner, self.env):
            self.pos = close + 1
            return [_Table(self._subquery(inner))]
        return self._parse_tuple()

    def _lookup(self, ident: str) -> Any:
        if ident in self.row:
            return self.row[ident]
        return self.env.get(ident)

    def parse_primary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError(f"Unexpected end of KQL expression: {self.src.strip()[:80]}")
        if tok.kind == "LPAREN":
            self.consume("LPAREN")
            val = self.parse_or()
            self.consume("RPAREN")
            return self._resolve_accessors(val)
        if tok.kind == "LBRACKET":
            if self.dynamic:
                return self._parse_array_literal()
            self.consume("LBRACKET")
            name = _unquote(self.consume("STRING").value)
            self.consume("RBRACKET")
            return self._resolve_accessors(self._lookup(name))
        if tok.kind == "LBRACE" and self.dynamic:
            return self._parse_bag_literal()
        if tok.kind == "STRING":
            self.consume()
            return self._resolve_accessors(_unquote(tok.value))
        if tok.kind == "TYPED":
            self.consume()
            return _typed_literal(tok.value)
        if tok.kind == "TIMESPAN":
            self.consume()
            return _parse_timespan(tok.value)
        if tok.kind == "NUMBER":
            self.consume()
            text = tok.value
            return float(text) if any(c in text for c in ".eE") else int(text)
        if tok.kind == "IDENT":
            ident = self.consume().value
            low = ident.lower()
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "null":
                return None
            if self._is("LPAREN"):
                return self._resolve_accessors(self._call(ident, low))
            return self._resolve_accessors(self._lookup(ident))
        raise ValueError(
            f"Unexpected token {tok.value!r} in KQL expression: {self.src.strip()[:80]}"
        )

    def _parse_array_literal(self) -> list[Any]:
        self.consume("LBRACKET")
        items: list[Any] = []
        while not self._is("RBRACKET"):
            items.append(self.parse_or())
            if self._is("COMMA"):
                self.consume("COMMA")
        self.consume("RBRACKET")
        return items

    def _parse_bag_literal(self) -> dict[str, Any]:
        self.consume("LBRACE")
        bag: dict[str, Any] = {}
        while not self._is("RBRACE"):
            key_tok = self.consume()
            key = _unquote(key_tok.value) if key_tok.kind == "STRING" else key_tok.value
            self.consume("COLON")
            bag[key] = self.parse_or()
            if self._is("COMMA"):
                self.consume("COMMA")
        self.consume("RBRACE")
        return bag

    def _resolve_accessors(self, val: Any) -> Any:
        while self._is("DOT") or self._is("LBRACKET"):
            if self.consume().kind == "DOT":
                if self._is("LBRACKET"):
                    continue
                tok = self.consume()
                prop = _unquote(tok.value) if tok.kind == "STRING" else tok.value
                val = val.get(prop) if isinstance(val, dict) else None
                continue
            saved, self.dynamic = self.dynamic, False
            idx = self.parse_or()
            self.dynamic = saved
            self.consume("RBRACKET")
            if isinstance(val, list) and isinstance(idx, int) and not isinstance(idx, bool):
                val = val[idx] if -len(val) <= idx < len(val) else None
            elif isinstance(val, dict):
                val = val.get(_to_str(idx))
            else:
                val = None
        return val

    def _call(self, ident: str, low: str) -> Any:
        fn = self.env.get(ident)
        if isinstance(fn, _Function):
            return fn.call(self._parse_tuple())
        if self.group is not None and low in AGG_FUNCS:
            return _eval_agg_call(low, self._raw_args(), self.group, self.env)
        if low in LAZY_FUNCS:
            return self._lazy_call(low, self._raw_args(split=low not in TABULAR_ARG_FUNCS))
        if low == "dynamic":
            self.consume("LPAREN")
            saved, self.dynamic = self.dynamic, True
            val = None if self._is("RPAREN") else self.parse_or()
            self.dynamic = saved
            self.consume("RPAREN")
            return val
        if low in AGG_FUNCS and low not in SCALAR_FUNCS:
            raise ValueError(f"Aggregation {low}() is only supported inside summarize")
        args = self._parse_tuple()
        special = PARSER_FUNCS.get(low)
        if special is not None:
            return special(self, args)
        impl = SCALAR_FUNCS.get(low)
        if impl is None:
            raise ValueError(f"Unsupported KQL function: {low}")
        return impl(*args)

    def _lazy_call(self, name: str, raw: list[str]) -> Any:
        if name == "toscalar":
            if not _is_tabular(raw[0], self.env):
                return _eval_expr(raw[0], self.row, self.env, self.ctx)
            rows = self._subquery(raw[0])
            return next(iter(rows[0].values()), None) if rows and rows[0] else None
        if name == "materialize":
            return _Table(self._subquery(raw[0]))
        if name == "guid":
            # guid(...) is a literal, so its argument is not evaluated.
            text = raw[0].strip() if raw else ""
            if text.lower() == "null":
                return None
            return _unquote(text) if text[:1] in "\"'" else text
        if self.ctx is None:
            raise ValueError(f"{name}() needs serialized rows, such as after 'order by'")
        rows, index = self.ctx
        if name == "row_number":
            start = _eval_expr(raw[0], self.row, self.env) if raw else 1
            if len(raw) < 2:
                return start + index
            number = start
            for i in range(1, index + 1):
                restart = _truthy(_eval_expr(raw[1], rows[i], self.env, ctx=(rows, i)))
                number = start if restart else number + 1
            return number
        offset = _eval_expr(raw[1], self.row, self.env) if len(raw) > 1 else 1
        default = _eval_expr(raw[2], self.row, self.env) if len(raw) > 2 else None
        target = index - offset if name == "prev" else index + offset
        if 0 <= target < len(rows):
            return _eval_expr(raw[0], rows[target], self.env, ctx=(rows, target))
        return default


def _eval_expr(
    expr: str,
    row: dict[str, Any],
    env: dict[str, Any],
    ctx: tuple[list[dict[str, Any]], int] | None = None,
    group: list[dict[str, Any]] | None = None,
) -> Any:
    return _ExprParser(_tokenize(expr), expr, row, env, ctx, group).parse()


def _is_tabular_operand(text: str, env: dict[str, Any]) -> bool:
    """Decide whether the inside of `x in (...)` is a subquery rather than a value list."""
    text = text.strip()
    if _wrapped(text):
        return _is_tabular(text[1:-1], env)
    if IDENT_RE.fullmatch(text):
        return isinstance(env.get(text), _Table)
    return _is_tabular(text, env)


# ---------------------------------------------------------------------------------------
# Scalar functions
# https://learn.microsoft.com/en-us/kusto/query/scalar-functions
# ---------------------------------------------------------------------------------------


def _substring(text: Any, start: Any, length: Any = None) -> str:
    source = _to_str(text)
    begin = _toint(start) or 0
    if begin < 0:
        begin = max(len(source) + begin, 0)
    if length is None:
        return source[begin:]
    count = _toint(length) or 0
    return source[begin : begin + max(count, 0)]


def _indexof(
    text: Any, lookup: Any, start: Any = 0, length: Any = -1, occurrence: Any = 1
) -> int | None:
    if lookup is None:
        return None
    source, needle = _to_str(text), _to_str(lookup)
    begin = _toint(start) or 0
    if begin < 0:
        begin = max(len(source) + begin, 0)
    count = _toint(length)
    # -1 (or no length) searches to the end; 0 examines no positions.
    end = len(source) if count is None or count < 0 else begin + count
    found = begin - 1
    for _ in range(max(_toint(occurrence) or 1, 1)):
        found = source.find(needle, found + 1, end)
        if found == -1:
            return -1
    return found


def _countof(text: Any, search: Any, kind: Any = "normal") -> int:
    source, needle = _to_str(text), _to_str(search)
    if _to_str(kind).lower() == "regex":
        return len(_regex(needle).findall(source))
    if not needle:
        return 0
    return sum(1 for i in range(len(source)) if source.startswith(needle, i))


def _trim(regex: Any, text: Any, start: bool, end: bool) -> str:
    out = _to_str(text)
    pattern = _to_str(regex)
    if start:
        out = re.sub(f"^(?:{pattern})+", "", out)
    if end:
        out = re.sub(f"(?:{pattern})+$", "", out)
    return out


def _rewrite(rewrite: str) -> Callable[[re.Match[str]], str]:
    def _expand(match: re.Match[str]) -> str:
        return re.sub(r"\\(\d+)", lambda g: match.group(int(g.group(1))) or "", rewrite)

    return _expand


def _replace_regex(text: Any, regex: Any, rewrite: Any) -> str:
    return _regex(_to_str(regex)).sub(_rewrite(_to_str(rewrite)), _to_str(text))


def _extract(regex: Any, group: Any, text: Any, type_hint: Any = None) -> Any:
    if text is None:
        return ""
    match = _regex(_to_str(regex)).search(_to_str(text))
    if not match:
        return ""
    return match.group(_toint(group) or 0) or ""


def _extract_all(regex: Any, *rest: Any) -> list[Any] | None:
    groups, text = (None, rest[0]) if len(rest) == 1 else (rest[0], rest[1])
    pattern = _regex(_to_str(regex))
    matches = list(pattern.finditer(_to_str(text)))
    if not matches:
        return None
    if groups is None:
        if pattern.groups <= 1:
            return [m.group(pattern.groups) or "" for m in matches]
        return [[m.group(i) or "" for i in range(1, pattern.groups + 1)] for m in matches]
    wanted = groups if isinstance(groups, list) else [groups]
    return [[m.group(g) or "" for g in wanted] for m in matches]


def _split(text: Any, delimiter: Any, index: Any = None) -> list[str]:
    parts = _to_str(text).split(_to_str(delimiter)) if _to_str(delimiter) else [_to_str(text)]
    if index is None:
        return parts
    idx = _toint(index)
    return [parts[idx]] if idx is not None and -len(parts) <= idx < len(parts) else []


def _round(val: Any, digits: Any = 0) -> Any:
    if val is None:
        return None
    places = _toint(digits) or 0
    if isinstance(val, int) and not isinstance(val, bool) and places >= 0:
        return val
    num = _todouble(val)
    if num is None or math.isnan(num) or math.isinf(num):
        return num
    try:
        rounded = Decimal(str(num)).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP)
    except InvalidOperation:
        return num
    return float(rounded)


def _math(fn: Callable[[float], Any]) -> Callable[..., Any]:
    def _apply(val: Any, *_: Any) -> Any:
        num = _todouble(val)
        if num is None:
            return None
        try:
            return fn(num)
        except (ValueError, OverflowError):
            return None

    return _apply


def _floor(val: Any, step: Any = None) -> Any:
    if step is not None:
        return _bin(val, step)
    num = _todouble(val)
    return None if num is None else math.floor(num)


def _extreme(pick: Callable[..., Any]) -> Callable[..., Any]:
    def _apply(*args: Any) -> Any:
        values = [v for v in args if v is not None]
        return pick(values, key=_sort_value) if values else None

    return _apply


def _bag_pack(*args: Any) -> dict[str, Any]:
    return {_to_str(key): value for key, value in zip(args[::2], args[1::2], strict=False)}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _distinct(values: list[Any]) -> list[Any]:
    seen: set[Any] = set()
    out: list[Any] = []
    for value in values:
        key = _hashable(value)
        if key not in seen:
            seen.add(key)
            out.append(value)
    return out


def _set_difference(first: Any, *others: Any) -> list[Any]:
    excluded = {_hashable(v) for other in others for v in _as_list(other)}
    return [v for v in _distinct(_as_list(first)) if _hashable(v) not in excluded]


def _set_intersect(*arrays: Any) -> list[Any]:
    if not arrays:
        return []
    keep = [v for v in _distinct(_as_list(arrays[0]))]
    for other in arrays[1:]:
        present = {_hashable(v) for v in _as_list(other)}
        keep = [v for v in keep if _hashable(v) in present]
    return keep


def _array_slice(arr: Any, start: Any, end: Any) -> list[Any] | None:
    if not isinstance(arr, list):
        return None
    size = len(arr)
    begin, stop = _toint(start) or 0, _toint(end)
    stop = size - 1 if stop is None else stop
    begin = begin + size if begin < 0 else begin
    stop = stop + size if stop < 0 else stop
    # Clamp after normalising, so Python does not wrap negative bounds a second time.
    begin, stop = max(begin, 0), min(stop, size - 1)
    return arr[begin : stop + 1] if begin <= stop else []


def _array_index_of(
    arr: Any, value: Any, start: Any = 0, length: Any = -1, occurrence: Any = 1
) -> int | None:
    if not isinstance(arr, list):
        return None
    begin = _toint(start)
    count = _toint(length)
    nth = _toint(occurrence)
    if begin is None or count is None or nth is None or nth < 1:
        return None
    if begin < 0:
        begin = max(len(arr) + begin, 0)
    end = len(arr) if count < 0 else min(begin + count, len(arr))
    seen = 0
    for i in range(begin, end):
        if _kql_eq(arr[i], value):
            seen += 1
            if seen == nth:
                return i
    return -1


def _array_sort(descending: bool) -> Callable[..., Any]:
    """array_sort_asc/desc: sort the first array and reorder companion arrays to match."""

    def _apply(*args: Any) -> Any:
        arrays = list(args)
        nulls_last = True
        if arrays and isinstance(arrays[-1], bool):
            nulls_last = arrays.pop()
        if not arrays or not isinstance(arrays[0], list):
            return None
        first = arrays[0]
        present = [i for i, v in enumerate(first) if v is not None]
        present.sort(key=lambda i: _sort_value(first[i]), reverse=descending)
        nulls = [i for i, v in enumerate(first) if v is None]
        order = present + nulls if nulls_last else nulls + present
        results = [
            [arr[i] for i in order] if isinstance(arr, list) and len(arr) == len(first) else None
            for arr in arrays
        ]
        return results[0] if len(results) == 1 else results

    return _apply


def _toguid(val: Any) -> str | None:
    try:
        return str(uuid.UUID(_to_str(val).strip()))
    except ValueError:
        return None


def _ipv4(text: Any) -> ipaddress.IPv4Network | None:
    raw = _to_str(text).strip()
    if not raw:
        return None
    try:
        return ipaddress.IPv4Network(raw, strict=False)
    except ValueError:
        return None


def _parse_ipv4(text: Any) -> int | None:
    net = _ipv4(text)
    return None if net is None else int(net.network_address)


def _parse_ipv4_mask(text: Any, prefix: Any) -> int | None:
    net = _ipv4(text)
    bits = _toint(prefix)
    if net is None or bits is None or not 0 <= bits <= 32:
        return None
    return int(net.supernet(new_prefix=min(bits, net.prefixlen)).network_address)


def _ipv6(text: Any, prefix: Any = None) -> ipaddress.IPv6Network | None:
    raw = _to_str(text).strip()
    if not raw:
        return None
    address, _, bits = raw.partition("/")
    try:
        if ":" in address:
            ip = ipaddress.IPv6Address(address)
            width = int(bits) if bits else 128
        else:
            ip = ipaddress.IPv6Address(f"::ffff:{ipaddress.IPv4Address(address)}")
            width = int(bits) + 96 if bits else 128
        if prefix is not None:
            extra = _toint(prefix)
            if extra is None:
                return None
            width = min(width, extra + (0 if ":" in address else 96))
        return ipaddress.IPv6Network((int(ip), width), strict=False)
    except ValueError:
        return None


def _parse_ipv6(text: Any) -> str | None:
    net = _ipv6(text)
    if net is None:
        return None
    # Kusto writes every group in hex, including the IPv4-mapped tail.
    digits = f"{int(net.network_address):032x}"
    return ":".join(digits[i : i + 4] for i in range(0, 32, 4))


def _ipv4_is_private(text: Any) -> bool | None:
    try:
        address = ipaddress.IPv4Address(_to_str(text))
    except ValueError:
        return None
    return any(address in network for network in RFC1918)


def _ipv4_is_in_range(text: Any, cidr: Any) -> bool | None:
    try:
        address = ipaddress.IPv4Address(_to_str(text).strip())
    except ValueError:
        return None
    net = _ipv4(cidr)
    return None if net is None else address in net


def _ipv4_is_in_any_range(text: Any, *ranges: Any) -> bool | None:
    try:
        address = ipaddress.IPv4Address(_to_str(text).strip())
    except ValueError:
        return None
    nets = [_ipv4(r) for r in _flatten_items(list(ranges))]
    return any(net is not None and address in net for net in nets)


def _ipv4_is_match(left: Any, right: Any, prefix: Any = 32) -> bool | None:
    lnet, rnet = _ipv4(left), _ipv4(right)
    bits = _toint(prefix)
    if lnet is None or rnet is None or bits is None:
        return None
    width = min(lnet.prefixlen, rnet.prefixlen, bits)
    return lnet.supernet(new_prefix=width) == rnet.supernet(new_prefix=width)


def _ipv6_is_match(left: Any, right: Any, prefix: Any = None) -> bool | None:
    lnet, rnet = _ipv6(left, prefix), _ipv6(right, prefix)
    if lnet is None or rnet is None:
        return None
    width = min(lnet.prefixlen, rnet.prefixlen)
    return lnet.supernet(new_prefix=width) == rnet.supernet(new_prefix=width)


def _parse_url(text: Any) -> dict[str, Any]:
    raw = _to_str(text)
    empty = {
        "Scheme": "",
        "Host": "",
        "Port": "",
        "Path": "",
        "Username": "",
        "Password": "",
        "Query Parameters": {},
        "Fragment": "",
    }
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return empty
    if not parts.scheme or not parts.netloc:
        return empty
    userinfo, _, hostport = parts.netloc.rpartition("@")
    user, _, password = userinfo.partition(":")
    host, port = hostport, ""
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        port = rest.lstrip(":")
    elif ":" in hostport:
        host, _, port = hostport.rpartition(":")
    return {
        "Scheme": parts.scheme,
        "Host": host,
        "Port": port,
        "Path": parts.path,
        "Username": user,
        "Password": password,
        "Query Parameters": dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True)),
        "Fragment": parts.fragment,
    }


def _base64_decode(text: Any) -> str | None:
    raw = _to_str(text).strip()
    try:
        return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _micros(when: datetime) -> int:
    return (when - EPOCH) // timedelta(microseconds=1)


def _week_start(when: datetime) -> datetime:
    day = when.replace(hour=0, minute=0, second=0, microsecond=0)
    return day - timedelta(days=(day.weekday() + 1) % 7)


DIFF_MICROS = {
    "hour": 3600 * 10**6,
    "minute": 60 * 10**6,
    "second": 10**6,
    "millisecond": 1000,
    "microsecond": 1,
}


def _datetime_diff(part: Any, first: Any, second: Any) -> int | None:
    """Count the `part` boundaries between two datetimes, as KQL datetime_diff() does."""
    left, right = _parse_time(first), _parse_time(second)
    if left is None or right is None:
        return None
    unit = _to_str(part).lower()
    if unit == "year":
        return left.year - right.year
    if unit == "quarter":
        return (left.year * 4 + (left.month - 1) // 3) - (right.year * 4 + (right.month - 1) // 3)
    if unit == "month":
        return (left.year * 12 + left.month) - (right.year * 12 + right.month)
    if unit == "week":
        return (_week_start(left) - _week_start(right)).days // 7
    if unit == "day":
        return (left.date() - right.date()).days
    if unit == "nanosecond":
        return (_micros(left) - _micros(right)) * 1000
    if unit in DIFF_MICROS:
        size = DIFF_MICROS[unit]
        return _micros(left) // size - _micros(right) // size
    raise ValueError(f"Unsupported datetime_diff part: {unit}")


def _add_months(when: datetime, months: int) -> datetime:
    total = when.year * 12 + when.month - 1 + months
    year, month = divmod(total, 12)
    month += 1
    days_in_month = (datetime(year + (month == 12), month % 12 + 1, 1) - timedelta(days=1)).day
    return when.replace(year=year, month=month, day=min(when.day, days_in_month))


def _datetime_add(part: Any, amount: Any, value: Any) -> datetime | None:
    when, count = _parse_time(value), _toint(amount)
    if when is None or count is None:
        return None
    unit = _to_str(part).lower()
    if unit == "year":
        return _add_months(when, 12 * count)
    if unit == "quarter":
        return _add_months(when, 3 * count)
    if unit == "month":
        return _add_months(when, count)
    if unit == "week":
        return when + timedelta(weeks=count)
    if unit == "day":
        return when + timedelta(days=count)
    if unit in DIFF_MICROS:
        return when + timedelta(microseconds=DIFF_MICROS[unit] * count)
    raise ValueError(f"Unsupported datetime_add part: {unit}")


def _datetime_part(part: Any, value: Any) -> int | None:
    when = _parse_time(value)
    if when is None:
        return None
    unit = _to_str(part).lower()
    parts = {
        "year": when.year,
        "quarter": (when.month - 1) // 3 + 1,
        "month": when.month,
        "week_of_year": when.isocalendar()[1],
        "weekofyear": when.isocalendar()[1],
        "day": when.day,
        "dayofyear": when.timetuple().tm_yday,
        "hour": when.hour,
        "minute": when.minute,
        "second": when.second,
        "millisecond": when.microsecond // 1000,
        "microsecond": when.microsecond,
        "nanosecond": when.microsecond * 1000,
    }
    if unit not in parts:
        raise ValueError(f"Unsupported datetime_part part: {unit}")
    return parts[unit]


def _time_fn(fn: Callable[[datetime], Any]) -> Callable[..., Any]:
    def _apply(value: Any, *_: Any) -> Any:
        when = _parse_time(value)
        return None if when is None else fn(when)

    return _apply


def _start_of(unit: str) -> Callable[..., Any]:
    def _apply(value: Any, offset: Any = 0) -> datetime | None:
        when = _parse_time(value)
        shift = _toint(offset) or 0
        if when is None:
            return None
        day = when.replace(hour=0, minute=0, second=0, microsecond=0)
        if unit == "day":
            return day + timedelta(days=shift)
        if unit == "week":
            return _week_start(when) + timedelta(weeks=shift)
        if unit == "month":
            return _add_months(day.replace(day=1), shift)
        return day.replace(year=day.year + shift, month=1, day=1)

    return _apply


def _end_of_day(value: Any, offset: Any = 0) -> datetime | None:
    start = _start_of("day")(value, offset)
    return None if start is None else start + timedelta(days=1) - timedelta(microseconds=1)


_FORMAT_TOKENS = re.compile(r"yyyy|yy|MM|M|dd|d|HH|H|hh|h|mm|m|ss|s|f{1,7}|F{1,7}|tt")


def _format_datetime(value: Any, fmt: Any) -> str:
    when = _parse_time(value)
    if when is None:
        return ""

    def _render(match: re.Match[str]) -> str:
        tok = match.group()
        if tok[0] in "fF":
            digits = f"{when.microsecond:06d}0"[: len(tok)]
            return digits.rstrip("0") if tok[0] == "F" else digits
        return {
            "yyyy": f"{when.year:04d}",
            "yy": f"{when.year % 100:02d}",
            "MM": f"{when.month:02d}",
            "M": str(when.month),
            "dd": f"{when.day:02d}",
            "d": str(when.day),
            "HH": f"{when.hour:02d}",
            "H": str(when.hour),
            "hh": f"{(when.hour % 12) or 12:02d}",
            "h": str((when.hour % 12) or 12),
            "mm": f"{when.minute:02d}",
            "m": str(when.minute),
            "ss": f"{when.second:02d}",
            "s": str(when.second),
            "tt": "AM" if when.hour < 12 else "PM",
        }[tok]

    return _FORMAT_TOKENS.sub(_render, _to_str(fmt))


def _make_datetime(*parts: Any) -> datetime | None:
    nums = [_todouble(p) for p in parts]
    if len(nums) < 3 or any(n is None for n in nums):
        return None
    year, month, day, *rest = [n or 0 for n in nums]
    hour, minute, second = (rest + [0, 0, 0])[:3]
    try:
        base = datetime(int(year), int(month), int(day), int(hour), int(minute), tzinfo=UTC)
    except ValueError:
        return None
    return base + timedelta(seconds=second)


def _gettype(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "long"
    if isinstance(val, float):
        return "real"
    if isinstance(val, datetime):
        return "datetime"
    if isinstance(val, timedelta):
        return "timespan"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "dictionary"
    return "string"


def _hash_hex(algorithm: str) -> Callable[[Any], str]:
    return lambda val: hashlib.new(algorithm, _to_str(val).encode("utf-8")).hexdigest()


def _isempty(val: Any) -> bool:
    return val is None or _to_str(val) == ""


def _coalesce(*args: Any) -> Any:
    return next((arg for arg in args if arg is not None and arg != ""), args[-1] if args else None)


def _case(*args: Any) -> Any:
    pairs = zip(args[:-1:2], args[1::2], strict=True)
    return next((value for test, value in pairs if _truthy(test)), args[-1])


SCALAR_FUNCS: dict[str, Callable[..., Any]] = {
    "tostring": lambda val=None: _to_str(val),
    "string": lambda val=None: _to_str(val),
    "tolower": lambda val=None: _to_str(val).lower(),
    "toupper": lambda val=None: _to_str(val).upper(),
    "strlen": lambda val: len(_to_str(val)),
    "strcat": lambda *args: "".join(_to_str(a) for a in args),
    "strcat_delim": lambda delim, *args: _to_str(delim).join(_to_str(a) for a in args),
    "strcat_array": lambda arr, delim="": (
        _to_str(delim).join(_to_str(a) for a in arr) if isinstance(arr, list) else ""
    ),
    "substring": _substring,
    "indexof": _indexof,
    "countof": _countof,
    "reverse": lambda val: _to_str(val)[::-1],
    "trim": lambda regex, text: _trim(regex, text, True, True),
    "trim_start": lambda regex, text: _trim(regex, text, True, False),
    "trim_end": lambda regex, text: _trim(regex, text, False, True),
    "replace_string": lambda text, lookup, rewrite: _to_str(text).replace(
        _to_str(lookup), _to_str(rewrite)
    ),
    "replace_regex": _replace_regex,
    "replace": lambda regex, rewrite, text: _replace_regex(text, regex, rewrite),
    "extract": _extract,
    "extract_all": _extract_all,
    "split": _split,
    "isempty": _isempty,
    "isnotempty": lambda val: not _isempty(val),
    "isnull": lambda val: val is None,
    "isnotnull": lambda val: val is not None,
    "iff": lambda test, yes, no: yes if _truthy(test) else no,
    "iif": lambda test, yes, no: yes if _truthy(test) else no,
    "case": _case,
    "coalesce": _coalesce,
    "not": _kql_not,
    "toguid": _toguid,
    "toint": _toint,
    "tolong": _toint,
    "int": _toint,
    "long": _toint,
    "todouble": _todouble,
    "toreal": _todouble,
    "todecimal": _todouble,
    "real": _todouble,
    "double": _todouble,
    "decimal": _todouble,
    "tobool": _tobool,
    "toboolean": _tobool,
    "bool": _tobool,
    "boolean": _tobool,
    "todatetime": _parse_time,
    "totimespan": _parse_timespan,
    "parse_json": _parse_json,
    "todynamic": _parse_json,
    "gettype": _gettype,
    "bin": _bin,
    "floor": _floor,
    "ceiling": _math(math.ceil),
    "abs": lambda val: None if _num(val) is None else abs(_num(val)),  # type: ignore[arg-type]
    "round": _round,
    "sqrt": _math(math.sqrt),
    "exp": _math(math.exp),
    "log": _math(math.log),
    "log10": _math(math.log10),
    "log2": _math(math.log2),
    "pow": lambda base, exp: _math(lambda b: b ** (_todouble(exp) or 0.0))(base),
    "sign": _math(lambda n: (n > 0) - (n < 0)),
    "isnan": lambda val: isinstance(val, float) and math.isnan(val),
    "isinf": lambda val: isinstance(val, float) and math.isinf(val),
    "isfinite": lambda val: isinstance(val, (int, float)) and math.isfinite(val),
    "max_of": _extreme(max),
    "min_of": _extreme(min),
    "pack_array": lambda *args: list(args),
    "bag_pack": _bag_pack,
    "pack": _bag_pack,
    "pack_dictionary": _bag_pack,
    "bag_keys": lambda bag: list(bag) if isinstance(bag, dict) else None,
    "bag_has_key": lambda bag, key: isinstance(bag, dict) and _to_str(key) in bag,
    "bag_merge": lambda *bags: {
        k: v for bag in reversed(bags) if isinstance(bag, dict) for k, v in bag.items()
    },
    "bag_remove_keys": lambda bag, keys: (
        {k: v for k, v in bag.items() if k not in _as_list(keys)} if isinstance(bag, dict) else None
    ),
    "array_length": lambda arr: len(arr) if isinstance(arr, list) else None,
    "array_concat": lambda *arrays: [v for arr in arrays for v in _as_list(arr)],
    "array_slice": _array_slice,
    "array_index_of": _array_index_of,
    "array_reverse": lambda arr: list(reversed(arr)) if isinstance(arr, list) else None,
    "array_sort_asc": _array_sort(False),
    "array_sort_desc": _array_sort(True),
    "array_sum": lambda arr: (
        sum(n for v in arr if (n := _num(v)) is not None) if isinstance(arr, list) else None
    ),
    "set_has_element": lambda arr, val: any(_kql_eq(item, val) for item in _as_list(arr)),
    "set_union": lambda *arrays: _distinct([v for arr in arrays for v in _as_list(arr)]),
    "set_intersect": _set_intersect,
    "set_difference": _set_difference,
    "parse_ipv4": _parse_ipv4,
    "parse_ipv4_mask": _parse_ipv4_mask,
    "parse_ipv6": _parse_ipv6,
    "ipv4_is_private": _ipv4_is_private,
    "ipv4_is_in_range": _ipv4_is_in_range,
    "ipv4_is_in_any_range": _ipv4_is_in_any_range,
    "ipv4_is_match": _ipv4_is_match,
    "ipv6_is_match": _ipv6_is_match,
    "parse_url": _parse_url,
    "url_decode": lambda val: urllib.parse.unquote_plus(_to_str(val)),
    "url_encode": lambda val: urllib.parse.quote_plus(_to_str(val)),
    "url_encode_component": lambda val: urllib.parse.quote(_to_str(val), safe=""),
    "base64_decode_tostring": _base64_decode,
    "base64_encode_tostring": lambda val: base64.b64encode(_to_str(val).encode()).decode(),
    "hash_sha256": _hash_hex("sha256"),
    "hash_sha1": _hash_hex("sha1"),
    "hash_md5": _hash_hex("md5"),
    "datetime_diff": _datetime_diff,
    "datetime_add": _datetime_add,
    "datetime_part": _datetime_part,
    "startofday": _start_of("day"),
    "startofweek": _start_of("week"),
    "startofmonth": _start_of("month"),
    "startofyear": _start_of("year"),
    "endofday": _end_of_day,
    "format_datetime": _format_datetime,
    "make_datetime": _make_datetime,
    "hourofday": _time_fn(lambda t: t.hour),
    "dayofweek": _time_fn(lambda t: timedelta(days=t.isoweekday() % 7)),
    "dayofmonth": _time_fn(lambda t: t.day),
    "dayofyear": _time_fn(lambda t: t.timetuple().tm_yday),
    "getmonth": _time_fn(lambda t: t.month),
    "monthofyear": _time_fn(lambda t: t.month),
    "getyear": _time_fn(lambda t: t.year),
    "weekofyear": _time_fn(lambda t: t.isocalendar()[1]),
    "unixtime_seconds_todatetime": lambda val: (
        None if _todouble(val) is None else EPOCH + timedelta(seconds=_todouble(val))  # type: ignore[arg-type]
    ),
    "unixtime_milliseconds_todatetime": lambda val: (
        None if _todouble(val) is None else EPOCH + timedelta(milliseconds=_todouble(val))  # type: ignore[arg-type]
    ),
    "datetime_utc_to_local": lambda val, tz: (
        # KQL returns the local clock time as a plain datetime.
        None if _parse_time(val) is None
        else _parse_time(val).astimezone(ZoneInfo(_to_str(tz))).replace(tzinfo=UTC)  # type: ignore[union-attr]
    ),
}


def _fn_now(p: _ExprParser, args: list[Any]) -> Any:
    offset = _parse_timespan(args[0]) if args else None
    return p.env[NOW_KEY] + (offset or timedelta(0))


def _fn_ago(p: _ExprParser, args: list[Any]) -> Any:
    span = _parse_timespan(args[0])
    return None if span is None else p.env[NOW_KEY] - span


def _fn_column_ifexists(p: _ExprParser, args: list[Any]) -> Any:
    name = _to_str(args[0])
    return p.row[name] if name in p.row else args[1]


def _fn_ingestion_time(p: _ExprParser, args: list[Any]) -> Any:
    # Samples can set _IngestionTime to stand for a record that arrived late.
    return _parse_time(p.row.get("_IngestionTime") or p.row.get("TimeGenerated"))


def _fn_pack_all(p: _ExprParser, args: list[Any]) -> Any:
    skip_empty = bool(args and _truthy(args[0]))
    return {k: v for k, v in p.row.items() if not (skip_empty and _isempty(v))}


PARSER_FUNCS: dict[str, Callable[[_ExprParser, list[Any]], Any]] = {
    "now": _fn_now,
    "ago": _fn_ago,
    "column_ifexists": _fn_column_ifexists,
    "ingestion_time": _fn_ingestion_time,
    "pack_all": _fn_pack_all,
}


# ---------------------------------------------------------------------------------------
# Aggregations
# https://learn.microsoft.com/en-us/kusto/query/aggregation-functions
# ---------------------------------------------------------------------------------------

AGG_IF_BASE = {
    "countif": "count",
    "dcountif": "dcount",
    "count_distinctif": "dcount",
    "sumif": "sum",
    "avgif": "avg",
    "minif": "min",
    "maxif": "max",
    "make_set_if": "make_set",
    "make_list_if": "make_list",
    "make_bag_if": "make_bag",
    "take_anyif": "take_any",
    "anyif": "take_any",
    "stdevif": "stdev",
    "varianceif": "variance",
}


def _percentile(values: list[Any], pct: Any) -> Any:
    """Nearest-rank percentile, which returns a value from the set."""
    ordered = sorted(values, key=_sort_value)
    if not ordered:
        return None
    rank = math.ceil(float(pct) / 100 * len(ordered))
    return ordered[min(max(rank, 1), len(ordered)) - 1]


def _eval_agg_call(
    fn: str, raw: list[str], rows: list[dict[str, Any]], env: dict[str, Any]
) -> Any:
    """Evaluate one aggregation call, such as make_set(X, 10), over the rows of a group."""
    if fn in ("count",):
        return len(rows)
    if fn == "countif":
        return sum(1 for r in rows if _truthy(_eval_expr(raw[0], r, env)))
    if fn in AGG_IF_BASE:
        kept = [r for r in rows if _truthy(_eval_expr(raw[1], r, env))]
        return _eval_agg_call(AGG_IF_BASE[fn], [raw[0], *raw[2:]], kept, env)
    if fn in ("arg_max", "arg_min"):
        raise ValueError(f"{fn}() is only supported as a top-level summarize aggregation")
    if not raw:
        raise ValueError(f"Aggregation {fn}() needs an argument")
    if fn in ("take_any", "any"):
        values = [_eval_expr(raw[0], r, env) for r in rows]
        if IDENT_RE.fullmatch(raw[0]):
            # A single column reference prefers a non-empty value.
            return next((v for v in values if not _isempty(v)), values[0] if values else None)
        return values[0] if values else None
    values = [v for r in rows if (v := _eval_expr(raw[0], r, env)) is not None]
    extra = [_eval_expr(arg, {}, env) for arg in raw[1:]]
    if fn in ("dcount", "count_distinct"):
        return len({_hashable(v) for v in values})
    if fn == "sum":
        if values and all(isinstance(v, timedelta) for v in values):
            return sum(values, timedelta(0))
        return sum(n for v in values if (n := _num(v)) is not None)
    if fn == "avg":
        temporal = [_temporal(v) for v in values]
        if temporal and all(isinstance(v, timedelta) for v in temporal):
            return sum(temporal, timedelta(0)) / len(temporal)
        if temporal and all(isinstance(v, datetime) for v in temporal):
            offsets = [v - EPOCH for v in temporal]
            return EPOCH + sum(offsets, timedelta(0)) / len(offsets)
        nums = [n for v in values if (n := _num(v)) is not None]
        return sum(nums) / len(nums) if nums else None
    if fn in ("min", "max"):
        return (min if fn == "min" else max)(values, key=_sort_value) if values else None
    if fn in ("make_set", "makeset"):
        limit = _toint(extra[0]) if extra else None
        flat = [item for v in values for item in (v if isinstance(v, list) else [v])]
        found = _distinct([v for v in flat if v is not None])
        return found[:limit] if limit is not None else found
    if fn in ("make_list", "makelist"):
        limit = _toint(extra[0]) if extra else None
        return values[:limit] if limit is not None else values
    if fn == "make_bag":
        limit = _toint(extra[0]) if extra else None
        bag: dict[str, Any] = {}
        for value in values:
            if isinstance(value, dict):
                for key, item in value.items():
                    if limit is not None and len(bag) >= limit:
                        break
                    bag.setdefault(key, item)
        return bag
    if fn == "percentile":
        return _percentile(values, extra[0])
    if fn in ("percentiles", "percentiles_array"):
        pcts = extra[0] if len(extra) == 1 and isinstance(extra[0], list) else extra
        return [_percentile(values, p) for p in pcts]
    if fn in ("stdev", "stdevp", "variance", "variancep"):
        nums = [float(n) for v in values if (n := _num(v)) is not None]
        if not nums:
            return None
        if fn in ("stdev", "variance"):
            if len(nums) < 2:
                return 0.0
            return statistics.stdev(nums) if fn == "stdev" else statistics.variance(nums)
        return statistics.pstdev(nums) if fn == "stdevp" else statistics.pvariance(nums)
    raise ValueError(f"Unsupported summarize aggregation function: {fn}")


AGG_DEFAULT_PREFIX = {
    "dcount": "dcount_",
    "dcountif": "dcountif_",
    "sum": "sum_",
    "sumif": "sumif_",
    "avg": "avg_",
    "avgif": "avgif_",
    "min": "min_",
    "max": "max_",
    "minif": "minif_",
    "maxif": "maxif_",
    "make_set": "set_",
    "make_set_if": "set_",
    "make_list": "list_",
    "make_list_if": "list_",
    "make_bag": "bag_",
    "make_bag_if": "bag_",
    "stdev": "stdev_",
    "variance": "variance_",
    "take_any": "",
    "take_anyif": "",
    "any": "any_",
}


def _default_agg_name(expr: str) -> str:
    """Column name KQL gives an aggregation that has no alias, such as count_ or dcount_X."""
    match = re.fullmatch(r"([A-Za-z_]\w*)\s*\((.*)\)", expr.strip(), re.S)
    if not match:
        return expr.strip()
    fn = match.group(1).lower()
    args = _split_args(match.group(2))
    if fn == "count":
        return "count_"
    if fn == "countif":
        return "countif_"
    column = args[0] if args and IDENT_RE.fullmatch(args[0]) else None
    if column is None:
        return expr.strip()
    if fn == "percentile" and len(args) > 1:
        return f"percentile_{column}_{args[1].replace('.', '_')}"
    if fn in AGG_DEFAULT_PREFIX:
        return AGG_DEFAULT_PREFIX[fn] + column
    return expr.strip()


def _summarize_spec(
    out: dict[str, Any],
    spec: str,
    rows: list[dict[str, Any]],
    env: dict[str, Any],
    group_names: set[str],
) -> None:
    alias, expr = _split_assign(spec)
    call = re.fullmatch(r"([A-Za-z_]\w*)\s*\((.*)\)", expr, re.S)
    fn = call.group(1).lower() if call else ""
    if call and _match_close(expr, expr.index("(")) != len(expr) - 1:
        call, fn = None, ""
    args = _split_args(call.group(2)) if call else []

    if fn in ("arg_max", "arg_min"):
        by_expr, columns = args[0], args[1:]
        best: dict[str, Any] | None = None
        best_key: tuple[int, Any] | None = None
        best_val: Any = None
        for row in rows:
            value = _eval_expr(by_expr, row, env)
            if value is None:
                continue
            key = _sort_value(value)
            if best_key is None or (key > best_key if fn == "arg_max" else key < best_key):
                best, best_key, best_val = row, key, value
        if best is None and rows:
            # When every value is null, Kusto still picks a row from the group.
            best = rows[0]
        prefix = "max_" if fn == "arg_max" else "min_"
        out[alias or (by_expr if IDENT_RE.fullmatch(by_expr) else prefix + by_expr)] = best_val
        for column in columns:
            if column == "*":
                for key, value in (best or {}).items():
                    if key not in group_names and key != by_expr:
                        out[key] = value
                continue
            name, col_expr = _split_assign(column)
            out[name or _default_name(col_expr)] = (
                None if best is None else _eval_expr(col_expr, best, env)
            )
        return
    if fn in ("take_any", "any") and (len(args) > 1 or args == ["*"]):
        first = rows[0] if rows else {}
        for column in args:
            if column == "*":
                out.update({k: v for k, v in first.items() if k not in group_names})
            else:
                name, col_expr = _split_assign(column)
                out[name or _default_name(col_expr)] = (
                    _eval_expr(col_expr, first, env) if rows else None
                )
        return
    if fn == "percentiles" and alias is None and args and IDENT_RE.fullmatch(args[0]):
        values = _eval_agg_call(fn, args, rows, env)
        for pct, value in zip(args[1:], values, strict=False):
            out[f"percentile_{args[0]}_{pct.replace('.', '_')}"] = value
        return
    out[alias or _default_agg_name(expr)] = _eval_expr(expr, {}, env, group=rows)


def _apply_summarize(
    rows: list[dict[str, Any]],
    body: str,
    env: dict[str, Any],
) -> list[dict[str, Any]]:
    body = re.sub(r"^(?:hint\.\w+\s*=\s*\S+\s+)*", "", body.strip())
    by_match = _find_top_kw(body, r"\bby\b")
    agg_part = body[: by_match.start()] if by_match else body
    group_part = body[by_match.end() :] if by_match else ""

    group_specs: list[tuple[str, str]] = []
    for spec in _split_args(group_part):
        name, expr = _split_assign(spec)
        group_specs.append((name or _default_name(expr), expr))
    agg_specs = _split_args(agg_part)

    groups: dict[tuple[Any, ...], tuple[list[Any], list[dict[str, Any]]]] = {}
    for row in rows:
        values = [_eval_expr(expr, row, env) for _, expr in group_specs]
        key = tuple(_hashable(v) for v in values)
        groups.setdefault(key, (values, []))[1].append(row)
    if not group_specs and not groups:
        # Without `by`, summarize returns one row even when there is no input.
        groups[()] = ([], [])

    group_names = {name for name, _ in group_specs}
    result: list[dict[str, Any]] = []
    for values, grp_rows in groups.values():
        out_row = {name: value for (name, _), value in zip(group_specs, values, strict=True)}
        for spec in agg_specs:
            _summarize_spec(out_row, spec, grp_rows, env, group_names)
        result.append(out_row)
    return result


def _eval_agg(fn_expr: str, rows: list[dict[str, Any]], env: dict[str, Any]) -> Any:
    """Evaluate an aggregation expression, such as `round(avg(X), 2)`, over a group."""
    return _eval_expr(fn_expr, {}, env, group=rows)


# ---------------------------------------------------------------------------------------
# Tabular operators
# https://learn.microsoft.com/en-us/kusto/query/queries
# ---------------------------------------------------------------------------------------

JOIN_KINDS = {
    "inner",
    "innerunique",
    "leftouter",
    "rightouter",
    "fullouter",
    "leftsemi",
    "leftanti",
    "anti",
    "leftantisemi",
    "rightsemi",
    "rightanti",
    "rightantisemi",
}
_JOIN_COND_RE = re.compile(r"^\$(left|right)\.(\w+)\s*==\s*\$(left|right)\.(\w+)$")


def _columns(rows: list[dict[str, Any]]) -> list[str]:
    return list(dict.fromkeys(key for row in rows for key in row))


def _join_key(row: dict[str, Any], columns: list[str]) -> tuple[Any, ...]:
    key: list[Any] = []
    for column in columns:
        value = row.get(column)
        if value is None:
            value = ""
        elif _is_timeish(value):
            value = _parse_time(value)
        key.append(_hashable(value))
    return tuple(key)


def _join_conditions(text: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in _split_args(text):
        pieces = [part]
        while (match := _find_top_kw(pieces[-1], r"\band\b")) is not None:
            last = pieces.pop()
            pieces.extend([last[: match.start()].strip(), last[match.end() :].strip()])
        for piece in pieces:
            cond = _JOIN_COND_RE.match(piece.strip())
            if cond:
                sides = {cond.group(1): cond.group(2), cond.group(3): cond.group(4)}
                if set(sides) != {"left", "right"}:
                    raise ValueError(f"Unsupported join condition: {piece}")
                pairs.append((sides["left"], sides["right"]))
            elif IDENT_RE.fullmatch(_column_name(piece)):
                pairs.append((_column_name(piece), _column_name(piece)))
            else:
                raise ValueError(f"Unsupported join condition: {piece}")
    return pairs


def _apply_join(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any], lookup: bool = False
) -> list[dict[str, Any]]:
    """KQL join and lookup. Right columns that clash with left ones get a numeric suffix."""
    rest = body.strip()
    kind = "leftouter" if lookup else "innerunique"
    while (param := re.match(r"^(kind|hint\.\w+)\s*=\s*([\w.]+)\s*", rest, re.I)) is not None:
        if param.group(1).lower() == "kind":
            kind = param.group(2).lower()
        rest = rest[param.end() :]
    allowed = {"leftouter", "inner"} if lookup else JOIN_KINDS
    if kind not in allowed:
        raise ValueError(f"Unsupported {'lookup' if lookup else 'join'} kind: {kind}")
    on_match = _find_top_kw(rest, r"\bon\b")
    if on_match is None:
        raise ValueError(f"join needs an 'on' clause: {body[:80]}")
    right = [dict(r) for r in _run_tabular(rest[: on_match.start()], env)]
    pairs = _join_conditions(rest[on_match.end() :])
    left_keys = [left for left, _ in pairs]
    right_keys = [right_col for _, right_col in pairs]

    index: dict[tuple[Any, ...], list[int]] = {}
    for idx, row in enumerate(right):
        index.setdefault(_join_key(row, right_keys), []).append(idx)
    if kind == "leftsemi":
        return [r for r in rows if _join_key(r, left_keys) in index]
    if kind in ("leftanti", "anti", "leftantisemi"):
        return [r for r in rows if _join_key(r, left_keys) not in index]
    left_index = {_join_key(r, left_keys) for r in rows}
    if kind == "rightsemi":
        return [r for r in right if _join_key(r, right_keys) in left_index]
    if kind in ("rightanti", "rightantisemi"):
        return [r for r in right if _join_key(r, right_keys) not in left_index]

    left_rows = rows
    if kind == "innerunique":
        seen: set[tuple[Any, ...]] = set()
        left_rows = []
        for row in rows:
            key = _join_key(row, left_keys)
            if key not in seen:
                seen.add(key)
                left_rows.append(row)

    left_cols = _columns(rows)
    drop = set(right_keys) if lookup else set()
    used = set(left_cols)
    rename: dict[str, str] = {}
    for column in _columns(right):
        if column in drop:
            continue
        name = column
        suffix = 1
        while name in used:
            name = f"{column}{suffix}"
            suffix += 1
        rename[column] = name
        used.add(name)

    def merge(left: dict[str, Any] | None, right_row: dict[str, Any] | None) -> dict[str, Any]:
        out = dict(left) if left is not None else dict.fromkeys(left_cols)
        for column, name in rename.items():
            out[name] = right_row.get(column) if right_row is not None else None
        return out

    joined: list[dict[str, Any]] = []
    matched: set[int] = set()
    for row in left_rows:
        hits = index.get(_join_key(row, left_keys), [])
        joined.extend(merge(row, right[j]) for j in hits)
        matched.update(hits)
        if not hits and kind in ("leftouter", "fullouter"):
            joined.append(merge(row, None))
    if kind in ("rightouter", "fullouter"):
        joined.extend(merge(None, r) for j, r in enumerate(right) if j not in matched)
    return joined


def _apply_union(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    """KQL union. A leg that names a table missing from the samples adds no rows."""
    rest = body.strip()
    source_col: str | None = None
    while (
        param := re.match(r"^(kind|isfuzzy|withsource|with_source|hint\.\w+)\s*=\s*(\S+?)\s+", rest)
    ) is not None:
        if param.group(1) in ("withsource", "with_source"):
            source_col = param.group(2)
        rest = rest[param.end() :]
    tables = env[TABLES_KEY]
    out = [dict(r) for r in rows]
    for idx, leg in enumerate(_split_args(rest)):
        if "*" in leg and re.fullmatch(r"[\w*]+", leg):
            names = [name for name in list(tables) if fnmatch.fnmatchcase(name, leg)]
            legs = [(name, tables.get(name, [])) for name in names]
        else:
            label = leg if IDENT_RE.fullmatch(leg) else f"union_arg{idx}"
            legs = [(label, _run_tabular(leg, env))]
        for label, leg_rows in legs:
            for row in leg_rows:
                item = dict(row)
                if source_col:
                    item[source_col] = label
                out.append(item)
    return out


def _parse_sort_keys(text: str) -> list[tuple[str, bool, bool]]:
    keys: list[tuple[str, bool, bool]] = []
    for part in _split_args(text):
        match = re.match(
            r"^(.*?)(?:\s+(asc|desc))?(?:\s+nulls\s+(first|last))?\s*$", part, re.S | re.I
        )
        assert match is not None
        desc = (match.group(2) or "desc").lower() == "desc"
        nulls_first = match.group(3).lower() == "first" if match.group(3) else not desc
        keys.append((match.group(1).strip(), desc, nulls_first))
    return keys


def _sort_rows(
    rows: list[dict[str, Any]], keys: list[tuple[str, bool, bool]], env: dict[str, Any]
) -> list[dict[str, Any]]:
    """Stable multi-key sort. KQL sorts descending by default, with nulls last."""
    ordered = list(rows)
    for expr, desc, nulls_first in reversed(keys):
        evaluated = [
            (_eval_expr(expr, row, env, ctx=(ordered, i)), row) for i, row in enumerate(ordered)
        ]
        nulls = [row for value, row in evaluated if value is None]
        present = [(value, row) for value, row in evaluated if value is not None]
        present.sort(key=lambda item: _sort_value(item[0]), reverse=desc)
        sorted_rows = [row for _, row in present]
        ordered = nulls + sorted_rows if nulls_first else sorted_rows + nulls
    return ordered


def _parse_expand_items(
    text: str,
) -> tuple[list[tuple[str, str, str | None]], str | None, int | None, str]:
    rest = text.strip()
    index_col: str | None = None
    bag_mode = "bag"
    while (
        param := re.match(r"^(bagexpansion|with_itemindex|kind)\s*=\s*(\w+)\s*", rest, re.I)
    ) is not None:
        if param.group(1).lower() == "with_itemindex":
            index_col = param.group(2)
        elif param.group(1).lower() in ("bagexpansion", "kind"):
            bag_mode = param.group(2).lower()
        rest = rest[param.end() :]
    limit: int | None = None
    limit_match = _find_top_kw(rest, r"\blimit\s+(\d+)\s*$")
    if limit_match:
        limit = int(limit_match.group(1))
        rest = rest[: limit_match.start()]
    items: list[tuple[str, str, str | None]] = []
    for part in _split_args(rest):
        type_match = re.search(r"\s+to\s+typeof\s*\(\s*(\w+)\s*\)\s*$", part, re.I)
        ctype = None
        if type_match:
            ctype = type_match.group(1).lower()
            part = part[: type_match.start()].strip()
        name, expr = _split_assign(part)
        items.append((name or _default_name(expr), expr, ctype))
    return items, index_col, limit, bag_mode


def _cast(value: Any, ctype: str | None) -> Any:
    """Apply a `to typeof(T)` or datatable column type."""
    if ctype is None or value is None or ctype == "dynamic":
        return value
    if ctype == "string":
        return None if isinstance(value, (dict, list)) else _to_str(value)
    if ctype in ("long", "int"):
        return _toint(value)
    if ctype in ("real", "double", "decimal"):
        return _todouble(value)
    if ctype in ("bool", "boolean"):
        return _tobool(value)
    if ctype == "datetime":
        return _parse_time(value)
    if ctype == "timespan":
        return _parse_timespan(value)
    if ctype == "guid":
        return _to_str(value)
    raise ValueError(f"Unsupported KQL type: {ctype}")


def _expand_cast(value: Any, ctype: str | None) -> Any:
    """`to typeof(T)` only casts: elements of another type become null.

    ISO 8601 strings still count as datetimes and timespan strings as timespans, because
    sample data stores those values as text.
    """
    if ctype is None or value is None or ctype == "dynamic":
        return value
    if ctype == "string":
        return value if isinstance(value, str) else None
    if ctype in ("long", "int"):
        return value if isinstance(value, int) and not isinstance(value, bool) else None
    if ctype in ("real", "double", "decimal"):
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        return float(value) if ok else None
    if ctype in ("bool", "boolean"):
        return value if isinstance(value, bool) else None
    if ctype == "datetime":
        return _parse_time(value) if _is_timeish(value) else None
    if ctype == "timespan":
        return _parse_timespan(value) if isinstance(value, (timedelta, str)) else None
    if ctype == "guid":
        return _toguid(value) if isinstance(value, str) else None
    raise ValueError(f"Unsupported KQL type: {ctype}")


def _expand_row(
    row: dict[str, Any],
    items: list[tuple[str, str, str | None]],
    index_col: str | None,
    limit: int | None,
    bag_mode: str,
    env: dict[str, Any],
) -> list[dict[str, Any]]:
    arrays: list[list[Any]] = []
    for _, expr, _ in items:
        value = _eval_expr(expr, row, env)
        if value is None:
            # A null value expands to one row; an empty array expands to none.
            elements: list[Any] = [None]
        elif isinstance(value, list):
            elements = value
        elif isinstance(value, dict):
            elements = [[k, v] if bag_mode == "array" else {k: v} for k, v in value.items()]
        else:
            elements = [value]
        arrays.append(elements)
    count = max((len(a) for a in arrays), default=0)
    if limit is not None:
        count = min(count, limit)
    expanded: list[dict[str, Any]] = []
    for i in range(count):
        new_row = dict(row)
        for (name, _, ctype), elements in zip(items, arrays, strict=True):
            new_row[name] = _expand_cast(elements[i], ctype) if i < len(elements) else None
        if index_col:
            new_row[index_col] = i
        expanded.append(new_row)
    return expanded


def _apply_mv_expand(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    items, index_col, limit, bag_mode = _parse_expand_items(body)
    return [
        out for row in rows for out in _expand_row(row, items, index_col, limit, bag_mode, env)
    ]


def _apply_mv_apply(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    """mv-apply: expand each row, run the subquery over the expansion, keep other columns."""
    on_match = _find_top_kw(body, r"\bon\s*\(")
    if on_match is None:
        raise ValueError(f"mv-apply needs 'on (subquery)': {body[:80]}")
    open_idx = on_match.end() - 1
    close = _match_close(body, open_idx)
    items, index_col, limit, bag_mode = _parse_expand_items(body[: on_match.start()])
    segments = [s.strip() for s in _split_top(body[open_idx + 1 : close], "|") if s.strip()]
    expanded_names = {name for name, _, _ in items}
    out: list[dict[str, Any]] = []
    for row in rows:
        sub_rows = _expand_row(row, items, index_col, limit, bag_mode, env)
        base = {k: v for k, v in row.items() if k not in expanded_names}
        out.extend({**base, **result} for result in _apply_ops(sub_rows, segments, env))
    return out


def _apply_top_nested(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    clauses: list[tuple[int | None, str, str, str, str, bool]] = []
    for part in _split_args(body):
        part = re.sub(r"^top-nested\b", "", part).strip()
        head = re.match(r"^(?:(\w+)\s+)?of\b\s*", part)
        if head is None:
            raise ValueError(f"Unsupported top-nested clause: {part}")
        count = _toint(_eval_expr(head.group(1), {}, env)) if head.group(1) else None
        rest = part[head.end() :]
        by_match = _find_top_kw(rest, r"\bby\b")
        if by_match is None:
            raise ValueError(f"top-nested needs 'by': {part}")
        of_text = re.sub(r"\s+with\s+others\s*=.*$", "", rest[: by_match.start()], flags=re.S)
        by_text = rest[by_match.end() :].strip()
        order = re.search(r"\s+(asc|desc)\s*$", by_text, re.I)
        desc = True
        if order:
            desc = order.group(1).lower() == "desc"
            by_text = by_text[: order.start()]
        of_name, of_expr = _split_assign(of_text)
        of_name = of_name or _default_name(of_expr)
        agg_name, agg_expr = _split_assign(by_text)
        agg_name = agg_name or f"aggregated_{of_name}"
        clauses.append((count, of_name, of_expr, agg_name, agg_expr, desc))

    def level(
        group: list[dict[str, Any]], depth: int, prefix: dict[str, Any]
    ) -> list[dict[str, Any]]:
        if depth == len(clauses):
            return [prefix]
        count, of_name, of_expr, agg_name, agg_expr, desc = clauses[depth]
        buckets: dict[Any, tuple[Any, list[dict[str, Any]]]] = {}
        for row in group:
            value = _eval_expr(of_expr, row, env)
            buckets.setdefault(_hashable(value), (value, []))[1].append(row)
        scored = [
            (value, _eval_expr(agg_expr, {}, env, group=members), members)
            for value, members in buckets.values()
        ]
        present = [s for s in scored if s[1] is not None]
        present.sort(key=lambda s: _sort_value(s[1]), reverse=desc)
        ranked = present + [s for s in scored if s[1] is None]
        if count is not None:
            ranked = ranked[:count]
        out: list[dict[str, Any]] = []
        for value, score, members in ranked:
            out.extend(level(members, depth + 1, {**prefix, of_name: value, agg_name: score}))
        return out

    return level(rows, 0, {})


def _extend_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    assignments = [_split_assign(a) for a in _split_args(body)]
    new_rows: list[dict[str, Any]] = []
    for i, row in enumerate(rows):
        updated = dict(row)
        for name, expr in assignments:
            updated[name or _default_name(expr)] = _eval_expr(expr, updated, env, ctx=(rows, i))
        new_rows.append(updated)
    return new_rows


def _project_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    specs = [_split_assign(c) for c in _split_args(body)]
    projected: list[dict[str, Any]] = []
    for i, row in enumerate(rows):
        item: dict[str, Any] = {}
        for name, expr in specs:
            if name is None and (IDENT_RE.fullmatch(expr) or _BRACKET_NAME_RE.match(expr)):
                column = _column_name(expr)
                item[column] = row.get(column)
            else:
                item[name or _default_name(expr)] = _eval_expr(expr, row, env, ctx=(rows, i))
        projected.append(item)
    return projected


def _matches_any(column: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(column, p) for p in patterns)


def _project_away(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    patterns = [_column_name(c) for c in _split_args(body)]
    return [{k: v for k, v in row.items() if not _matches_any(k, patterns)} for row in rows]


def _project_keep(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    patterns = [_column_name(c) for c in _split_args(body)]
    return [{k: v for k, v in row.items() if _matches_any(k, patterns)} for row in rows]


def _project_rename(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    renames: dict[str, str] = {}
    for spec in _split_args(body):
        new, old = _split_assign(spec)
        if new is None:
            raise ValueError(f"project-rename needs 'NewName = OldName': {spec}")
        renames[_column_name(old)] = new
    return [{renames.get(k, k): v for k, v in row.items()} for row in rows]


def _project_reorder(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    specs: list[tuple[str, str | None]] = []
    for spec in _split_args(body):
        match = re.match(r"^(.*?)(?:\s+(asc|desc|granny-asc|granny-desc))?$", spec, re.S)
        assert match is not None
        specs.append((_column_name(match.group(1)), match.group(2)))
    out: list[dict[str, Any]] = []
    for row in rows:
        order: list[str] = []
        for pattern, direction in specs:
            found = [k for k in row if fnmatch.fnmatchcase(k, pattern) and k not in order]
            if direction:
                found.sort(key=str.lower, reverse=direction.endswith("desc"))
            order.extend(found)
        order.extend(k for k in row if k not in order)
        out.append({k: row[k] for k in order})
    return out


def _distinct_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    projected = rows if body.strip() == "*" else _project_rows(rows, body, env)
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for row in projected:
        key = tuple((k, _hashable(v)) for k, v in row.items())
        if key not in seen:
            seen.add(key)
            out.append(dict(row))
    return out


def _top_rows(rows: list[dict[str, Any]], body: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    by_match = _find_top_kw(body, r"\bby\b")
    if by_match is None:
        raise ValueError(f"top needs 'by': {body}")
    count = _toint(_eval_expr(body[: by_match.start()], {}, env)) or 0
    keys = _parse_sort_keys(body[by_match.end() :])
    return _sort_rows(rows, keys, env)[:count]


def _order_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    match = re.match(r"^by\b", body.strip())
    if match is None:
        raise ValueError(f"order/sort needs 'by': {body}")
    return _sort_rows(rows, _parse_sort_keys(body.strip()[match.end() :]), env)


def _where_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    return [row for i, row in enumerate(rows) if _truthy(_eval_expr(body, row, env, (rows, i)))]


def _take_rows(rows: list[dict[str, Any]], body: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    return rows[: _toint(_eval_expr(body, {}, env)) or 0]


def _serialize_rows(
    rows: list[dict[str, Any]], body: str, env: dict[str, Any]
) -> list[dict[str, Any]]:
    return _extend_rows(rows, body, env) if body.strip() else rows


def _as_rows(rows: list[dict[str, Any]], body: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    name = re.sub(r"^(?:hint\.\w+\s*=\s*\S+\s+)*", "", body.strip())
    env[name] = _Table(dict(r) for r in rows)
    return rows


_Rows = list[dict[str, Any]]
OPERATORS: dict[str, Callable[[_Rows, str, dict[str, Any]], _Rows]] = {
    "where": _where_rows,
    "filter": _where_rows,
    "extend": _extend_rows,
    "project": _project_rows,
    "project-away": _project_away,
    "project-keep": _project_keep,
    "project-rename": _project_rename,
    "project-reorder": _project_reorder,
    "summarize": _apply_summarize,
    "distinct": _distinct_rows,
    "order": _order_rows,
    "sort": _order_rows,
    "top": _top_rows,
    "top-nested": _apply_top_nested,
    "take": _take_rows,
    "limit": _take_rows,
    "count": lambda rows, body, env: [{"Count": len(rows)}],
    "mv-expand": _apply_mv_expand,
    "mv-apply": _apply_mv_apply,
    "join": lambda rows, body, env: _apply_join(rows, body, env),
    "lookup": lambda rows, body, env: _apply_join(rows, body, env, lookup=True),
    "union": _apply_union,
    "serialize": _serialize_rows,
    "as": _as_rows,
}


def _apply_ops(
    rows: list[dict[str, Any]], segments: list[str], env: dict[str, Any]
) -> list[dict[str, Any]]:
    for seg in segments:
        op_match = re.match(r"^([A-Za-z][A-Za-z0-9-]*)\s*(.*)$", seg.strip(), re.S)
        if not op_match:
            raise ValueError(f"Invalid KQL pipe segment: {seg}")
        op = op_match.group(1).lower()
        handler = OPERATORS.get(op)
        if handler is None:
            raise ValueError(f"Operator '{op}' is not yet supported by kql_harness")
        rows = handler(rows, op_match.group(2).strip(), env)
    return rows


# ---------------------------------------------------------------------------------------
# Sources, statements and user functions
# ---------------------------------------------------------------------------------------


_PARAM_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*:\s*(\([^)]*\)|\w+)\s*(?:=\s*(.+))?$", re.S)


@dataclass
class _Function:
    """A `let F = (params) { body }` user-defined function."""

    params: list[tuple[str, str, str | None]]
    body: str
    env: dict[str, Any]

    def call(self, values: list[Any]) -> Any:
        env = {**self.env, CACHE_KEY: {}}
        for i, (name, _, default) in enumerate(self.params):
            if i < len(values):
                env[name] = values[i]
            else:
                env[name] = None if default is None else _eval_expr(default, {}, env)
        final = _run_statements(self.body, env)
        if final is None:
            return None
        if _is_tabular(final, env):
            return _Table(_run_tabular(final, env))
        return _eval_expr(final, {}, env)

    def call_raw(self, raw_args: list[str], caller_env: dict[str, Any]) -> Any:
        values: list[Any] = []
        for i, text in enumerate(raw_args):
            ptype = self.params[i][1] if i < len(self.params) else ""
            if ptype.startswith("("):
                values.append(_Table(_run_tabular(text, caller_env)))
            else:
                values.append(_eval_expr(text, {}, caller_env))
        return self.call(values)

    def returns_table(self) -> bool:
        env = dict(self.env)
        for name, ptype, _ in self.params:
            env[name] = _Table() if ptype.startswith("(") else None
        final = None
        for stmt in _split_top(self.body, ";"):
            stmt = stmt.strip()
            if not stmt:
                continue
            let_match = LET_RE.match(stmt)
            if let_match:
                env[let_match.group(1)] = _Table() if _is_tabular(let_match.group(2), env) else None
            else:
                final = stmt
        return final is not None and _is_tabular(final, env)


def _parse_function(rhs: str, env: dict[str, Any]) -> _Function | None:
    text = re.sub(r"^view\s+", "", rhs.strip())
    if not text.startswith("("):
        return None
    close = _match_close(text, 0)
    after = text[close + 1 :].strip()
    if close == -1 or not after.startswith("{") or _match_close(after, 0) != len(after) - 1:
        return None
    params: list[tuple[str, str, str | None]] = []
    for part in _split_args(text[1:close]):
        match = _PARAM_RE.match(part)
        if match is None:
            raise ValueError(f"Unsupported function parameter: {part}")
        params.append((match.group(1), match.group(2).lower(), match.group(3)))
    return _Function(params, after[1:-1], env)


def _call_parts(text: str) -> tuple[str, list[str]] | None:
    """Split `Name(args)` into the name and raw arguments, when that is the whole text."""
    match = re.match(r"^([A-Za-z_]\w*)\s*\(", text)
    if match is None or _match_close(text, match.end() - 1) != len(text) - 1:
        return None
    inner = text[match.end() : -1]
    if match.group(1) in TABULAR_ARG_FUNCS or match.group(1) == "view":
        return match.group(1), [inner]
    return match.group(1), _split_args(inner)


_TABULAR_HEADS = re.compile(
    r"^(union|datatable|range|print|materialize|externaldata|find|search|evaluate)\b"
)


def _is_tabular(text: str, env: dict[str, Any]) -> bool:
    """Decide whether a `let` value or operand is a tabular expression."""
    text = text.strip()
    if not text:
        return False
    if len(_split_top(text, "|")) > 1 or len(_split_top(text, ";")) > 1:
        return True
    if _TABULAR_HEADS.match(text) or WATCHLIST_RE.match(text):
        return True
    if _wrapped(text):
        return _is_tabular(text[1:-1], env)
    if IDENT_RE.fullmatch(text):
        if text.lower() in ("true", "false", "null"):
            return False
        value = env.get(text, _MISSING)
        if value is _MISSING:
            return True
        if isinstance(value, _Function):
            return not value.params and value.returns_table()
        return isinstance(value, _Table)
    call = _call_parts(text)
    if call and isinstance(env.get(call[0]), _Function):
        return env[call[0]].returns_table()
    return bool(call and call[0] == "table")


def _parse_datatable(text: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    """`datatable(Col: type, ...) [v1, v2, ...]` as rows."""
    open_idx = text.index("(")
    close = _match_close(text, open_idx)
    rest = text[close + 1 :].strip()
    if not rest.startswith("[") or _match_close(rest, 0) != len(rest) - 1:
        raise ValueError(f"Unsupported datatable: {text[:80]}")
    columns: list[tuple[str, str]] = []
    for part in _split_args(text[open_idx + 1 : close]):
        name, _, ctype = part.partition(":")
        columns.append((_column_name(name), ctype.strip().lower()))
    values = [_eval_expr(v, {}, env) for v in _split_args(rest[1:-1])]
    if not columns or len(values) % len(columns):
        raise ValueError(f"datatable has {len(values)} values for {len(columns)} columns")
    return [
        {name: _cast(values[i + j], ctype) for j, (name, ctype) in enumerate(columns)}
        for i in range(0, len(values), len(columns))
    ]


def _eval_source(head: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    head = head.strip()
    tables = env[TABLES_KEY]
    if _wrapped(head):
        return [dict(r) for r in _run_tabular(head[1:-1], env)]
    union = re.match(r"^union\b(.*)$", head, re.S)
    if union:
        return _apply_union([], union.group(1), env)
    if re.match(r"^datatable\s*\(", head):
        return _parse_datatable(head, env)
    watchlist = WATCHLIST_RE.match(head)
    if watchlist:
        # Samples list watchlist rows under the watchlist alias.
        return [dict(r) for r in tables.get(watchlist.group(1), [])]
    print_match = re.match(r"^print\b(.*)$", head, re.S)
    if print_match:
        printed: dict[str, Any] = {}
        for i, spec in enumerate(_split_args(print_match.group(1))):
            name, expr = _split_assign(spec)
            printed[name or (expr if IDENT_RE.fullmatch(expr) else f"print_{i}")] = _eval_expr(
                expr, {}, env
            )
        return [printed]
    range_match = re.match(r"^range\s+(\w+)\s+from\s+(.+?)\s+to\s+(.+?)\s+step\s+(.+)$", head, re.S)
    if range_match:
        name, start, stop, step = range_match.groups()
        value, end, size = (_eval_expr(x, {}, env) for x in (start, stop, step))
        rows: list[dict[str, Any]] = []
        while _kql_order("<=", value, end):
            if len(rows) >= RANGE_ROW_LIMIT:
                raise ValueError(f"range produces more than {RANGE_ROW_LIMIT} rows")
            rows.append({name: value})
            value = _arith("+", value, size)
        return rows
    call = _call_parts(head)
    if call:
        name, raw_args = call
        if name in ("materialize", "view"):
            return [dict(r) for r in _run_tabular(raw_args[0], env)]
        if name == "table":
            return [dict(r) for r in tables.get(_to_str(_eval_expr(raw_args[0], {}, env)), [])]
        func = env.get(name)
        if isinstance(func, _Function):
            result = func.call_raw(raw_args, env)
            if not isinstance(result, _Table):
                raise ValueError(f"Function {name}() does not return a table")
            return [dict(r) for r in result]
    if IDENT_RE.fullmatch(head):
        value = env.get(head)
        if isinstance(value, _Table):
            return [dict(r) for r in value]
        if isinstance(value, _Function):
            return [dict(r) for r in value.call([])]
        return [dict(r) for r in tables.get(head, [])]
    raise ValueError(f"Unsupported tabular source: {head[:80]}")


def _run_tabular(text: str, env: dict[str, Any]) -> list[dict[str, Any]]:
    text = text.strip()
    if len(_split_top(text, ";")) > 1:
        child = {**env, CACHE_KEY: {}}
        final = _run_statements(text, child)
        return [] if final is None else _run_tabular(final, child)
    segments = [s.strip() for s in _split_top(text, "|")]
    if not segments[0]:
        raise ValueError(f"Missing tabular source: {text[:80]}")
    rows = _eval_source(segments[0], env)
    return _apply_ops(rows, [s for s in segments[1:] if s], env)


def _run_pipeline(
    tabular: str, tables: dict[str, list[dict[str, Any]]], env: dict[str, Any]
) -> list[dict[str, Any]]:
    env.setdefault(TABLES_KEY, tables)
    return _run_tabular(tabular, env)


def _eval_let(rhs: str, env: dict[str, Any]) -> Any:
    func = _parse_function(rhs, env)
    if func is not None:
        return func
    if _is_tabular(rhs, env):
        return _Table(_run_tabular(rhs, env))
    return _eval_expr(rhs, {}, env)


def _run_statements(text: str, env: dict[str, Any]) -> str | None:
    """Bind every `let` in `text` into `env` and return the last tabular statement."""
    final: str | None = None
    for stmt in _split_top(text, ";"):
        stmt = stmt.strip()
        if not stmt:
            continue
        let_match = LET_RE.match(stmt)
        if let_match:
            env[let_match.group(1)] = _eval_let(let_match.group(2).strip(), env)
        elif re.match(r"^(set|declare|alias|restrict)\b", stmt):
            continue
        else:
            final = stmt
    return final


def evaluate_kql(
    query: str,
    tables: dict[str, list[dict[str, Any]]],
    now: datetime | str | None = None,
) -> list[dict[str, Any]]:
    """Execute a KQL query against in-memory table rows. `now` anchors ago()."""
    env: dict[str, Any] = {
        NOW_KEY: _parse_time(now) or datetime.now(UTC),
        TABLES_KEY: tables,
        CACHE_KEY: {},
    }
    final = _run_statements(_strip_comments_only(query), env)
    return [] if final is None else _run_tabular(final, env)


def _infer_kql_type(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "long"
    if isinstance(value, float):
        return "real"
    if isinstance(value, (dict, list)):
        return "dynamic"
    return "string"


def _format_kql_literal(value: Any, kql_type: str) -> str:
    if value is None:
        return '""' if kql_type == "string" else "dynamic(null)"
    if kql_type == "bool":
        return "true" if value else "false"
    if kql_type == "datetime":
        return f"datetime({value})"
    if kql_type in ("long", "real"):
        return str(value)
    if kql_type == "dynamic":
        return f"dynamic({json.dumps(value)})"
    escaped = (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def render_datatable_kql(table_name: str, rows: list[dict[str, Any]], rule_query: str) -> str:
    """Build a standalone KQL datatable(...) test script wrapping a rule query."""
    if not rows:
        return rule_query
    columns: list[tuple[str, str]] = []
    seen: set[str] = set()
    for r in rows:
        for k, v in r.items():
            if k not in seen:
                seen.add(k)
                is_time = k in ("TimeGenerated", "Timestamp") or (
                    table_name == "ThreatIntelIndicators" and k == "ValidUntil"
                )
                columns.append((k, "datetime" if is_time else _infer_kql_type(v)))

    schema_decl = ", ".join(f"{name}:{ktype}" for name, ktype in columns)
    row_literals: list[str] = []
    for r in rows:
        vals = ", ".join(_format_kql_literal(r.get(name), ktype) for name, ktype in columns)
        row_literals.append(f"    {vals}")

    # Ensure rule_query is cleanly checked even if it begins with comments or let statements
    sanitized, _ = strip_kql_comments_and_strings(rule_query)
    _ = _split_top_level(sanitized, ";")

    datatable_block = (
        f"let {table_name} = datatable({schema_decl}) [\n"
        + ",\n".join(row_literals)
        + "\n];\n"
    )
    return datatable_block + rule_query.strip() + "\n"


def _expand_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Expand `_repeat: N` sample rows, replacing {i} in string values with 1 to N."""
    expanded: list[dict[str, Any]] = []
    for row in rows:
        template = {k: v for k, v in row.items() if k != "_repeat"}
        for i in range(1, row.get("_repeat", 1) + 1):
            expanded.append(
                {
                    k: v.replace("{i}", str(i)) if isinstance(v, str) else v
                    for k, v in template.items()
                }
            )
    return expanded


def _case_tables(case: dict[str, Any], table_name: str) -> dict[str, list[dict[str, Any]]]:
    tables = case.get("tables") or {table_name: case.get("rows") or []}
    return {name: _expand_rows(rows) for name, rows in tables.items()}


def _sentinel_case_tables(
    tables: dict[str, list[dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    """Map Defender XDR Timestamp columns to Azure Monitor TimeGenerated for Sentinel runs."""
    out: dict[str, list[dict[str, Any]]] = {}
    for name, rows in tables.items():
        mapped: list[dict[str, Any]] = []
        for row in rows:
            if "Timestamp" in row and "TimeGenerated" not in row:
                mapped.append(
                    {("TimeGenerated" if k == "Timestamp" else k): v for k, v in row.items()}
                )
            else:
                mapped.append(dict(row))
        out[name] = mapped
    return out


def _check_result_columns(
    rule: dict[str, Any],
    hits: list[dict[str, Any]],
    slug: str,
    case_name: str,
    query: str | None = None,
    check_xdr: bool = True,
) -> list[str]:
    """Verify positive KQL output rows contain declared entity, detail and XDR columns."""
    errors: list[str] = []
    if not hits:
        return errors
    active_query = rule["query"] if query is None else query
    actual = set(hits[0].keys())
    for mapping in rule.get("entity_mappings") or []:
        for field in mapping.get("field_mappings") or []:
            col = field["column_name"]
            if col not in actual:
                errors.append(
                    f"{slug} [positive: {case_name}]: entity mapping column '{col}' missing from "
                    "query output"
                )
    for detail, col in (rule.get("custom_details") or {}).items():
        if col not in actual:
            errors.append(
                f"{slug} [positive: {case_name}]: custom detail '{detail}' column '{col}' missing "
                "from query output"
            )
    if check_xdr and "defender_xdr" in (rule.get("targets") or []):
        xdr_mappings = _xdr_entity_mappings(active_query, rule.get("entity_mappings"))
        for group, entries in xdr_mappings.items():
            for entry in entries:
                for col in entry.values():
                    if col not in actual:
                        errors.append(
                            f"{slug} [positive: {case_name}]: Defender XDR {group} mapping column "
                            f"'{col}' missing from query output"
                        )
    parsed = set(_output_columns(active_query))
    extra = sorted(parsed - actual)
    if extra:
        errors.append(
            f"{slug} [positive: {case_name}]: static output columns {extra} not present in query "
            "output"
        )
    return errors


def _iter_hunting_files(repo_root: Path) -> list[Path]:
    """Return all YAML hunting query files under hunting/ sorted by path."""
    hunting_dir = repo_root / "hunting"
    if not hunting_dir.exists():
        return []
    files = list(hunting_dir.rglob("*.yaml")) + list(hunting_dir.rglob("*.yml"))
    return sorted(f for f in files if f.is_file())


def _run_hunting_harness(repo_root: Path, samples_dir: Path) -> list[str]:
    """Run every threat hunting query under hunting/ against its sample dataset."""
    errors: list[str] = []
    hunt_files = _iter_hunting_files(repo_root)
    if not hunt_files:
        return errors

    hunting_samples_dir = samples_dir / "hunting"
    seen_slugs: dict[str, Path] = {}
    expected_samples: set[Path] = set()

    for hunt_file in hunt_files:
        slug = hunt_file.stem
        rel_hunt = hunt_file.relative_to(repo_root).as_posix()
        if slug in seen_slugs:
            other_rel = seen_slugs[slug].relative_to(repo_root).as_posix()
            errors.append(
                f"hunting/{slug}: duplicate hunting query slug shared by {other_rel} and {rel_hunt}"
            )
            continue
        seen_slugs[slug] = hunt_file

        hunt = yaml.safe_load(hunt_file.read_text(encoding="utf-8"))
        sample_file = hunting_samples_dir / f"{slug}.yaml"
        expected_samples.add(sample_file)
        if not sample_file.exists():
            errors.append(
                f"hunting/{slug}: missing sample data file tests/sample_data/hunting/{slug}.yaml"
            )
            continue

        sample = yaml.safe_load(sample_file.read_text(encoding="utf-8"))
        declared_hunt = sample.get("hunting")
        if declared_hunt is not None and declared_hunt != rel_hunt:
            errors.append(
                f"hunting/{slug}: sample data declares hunting '{declared_hunt}', "
                f"expected '{rel_hunt}'"
            )

        table_name = sample.get("table")
        now = sample.get("now")
        query = hunt["query"]
        parsed_cols = set(_output_columns(query))

        pos_cases = sample.get("positive_cases") or []
        neg_cases = sample.get("negative_cases") or []
        if not pos_cases:
            errors.append(f"hunting/{slug}: must define at least one positive test case")
        if not neg_cases:
            errors.append(f"hunting/{slug}: must define at least one negative test case")

        for case in pos_cases:
            case_name = case["name"]
            case_tables = _case_tables(case, table_name)
            dt_kql = query
            for name, rows in case_tables.items():
                dt_kql = render_datatable_kql(name, rows, dt_kql)
            errors.extend(validate_kql(dt_kql, f"hunting/{slug} [datatable positive: {case_name}]"))
            try:
                hits = evaluate_kql(query, case_tables, now)
            except Exception as exc:
                errors.append(f"hunting/{slug} [positive: {case_name}]: execution error: {exc}")
                continue
            if len(hits) == 0:
                errors.append(
                    f"hunting/{slug} [positive: {case_name}]: expected > 0 hits, got 0"
                )
            elif parsed_cols:
                extra = sorted(parsed_cols - set(hits[0].keys()))
                if extra:
                    errors.append(
                        f"hunting/{slug} [positive: {case_name}]: static output columns {extra} "
                        "not present in query output"
                    )

        for case in neg_cases:
            case_name = case["name"]
            case_tables = _case_tables(case, table_name)
            dt_kql = query
            for name, rows in case_tables.items():
                dt_kql = render_datatable_kql(name, rows, dt_kql)
            errors.extend(validate_kql(dt_kql, f"hunting/{slug} [datatable negative: {case_name}]"))
            try:
                hits = evaluate_kql(query, case_tables, now)
            except Exception as exc:
                errors.append(f"hunting/{slug} [negative: {case_name}]: execution error: {exc}")
                continue
            if len(hits) > 0:
                errors.append(
                    f"hunting/{slug} [negative: {case_name}]: expected 0 hits, got {len(hits)}"
                )

    if hunting_samples_dir.exists():
        for existing in sorted(
            list(hunting_samples_dir.glob("*.yaml")) + list(hunting_samples_dir.glob("*.yml"))
        ):
            if existing not in expected_samples:
                rel = existing.relative_to(repo_root).as_posix()
                errors.append(f"{rel}: orphan hunting sample data file with no matching query")

    return errors


def run_harness(repo_root: Path) -> list[str]:
    """Run every detection rule and hunting query against its sample datasets."""
    errors: list[str] = []
    rules_dir = repo_root / "detections" / "rules"
    samples_dir = repo_root / "tests" / "sample_data"

    rule_files = sorted(list(rules_dir.glob("*.yaml")) + list(rules_dir.glob("*.yml")))
    if not rule_files:
        return ["No detection rules found under detections/rules/"]

    for rule_file in rule_files:
        slug = rule_file.stem
        rule = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
        sample_file = samples_dir / f"{slug}.yaml"
        if not sample_file.exists():
            errors.append(f"{slug}: missing sample data file tests/sample_data/{slug}.yaml")
            continue

        sample = yaml.safe_load(sample_file.read_text(encoding="utf-8"))
        # A single-table sample lists rows under `rows`; a multi-table one maps table to rows.
        table_name = sample.get("table")
        now = sample.get("now")
        threshold = int(rule.get("trigger_threshold", 0))
        query = rule["query"]
        sentinel_query: str | None = None
        if "sentinel" in (rule.get("targets") or []):
            rendered_sentinel = _to_sentinel_query(query)
            if rendered_sentinel != query.strip():
                sentinel_query = rendered_sentinel
                errors.extend(validate_kql(sentinel_query, f"{slug} [sentinel]"))

        pos_cases = sample.get("positive_cases") or []
        neg_cases = sample.get("negative_cases") or []
        if not pos_cases:
            errors.append(f"{slug}: must define at least one positive test case")
        if not neg_cases:
            errors.append(f"{slug}: must define at least one negative test case")

        for case in pos_cases:
            case_name = case["name"]
            case_tables = _case_tables(case, table_name)
            dt_kql = query
            for name, rows in case_tables.items():
                dt_kql = render_datatable_kql(name, rows, dt_kql)
            errors.extend(validate_kql(dt_kql, f"{slug} [datatable positive: {case_name}]"))
            try:
                hits = evaluate_kql(query, case_tables, now)
            except Exception as exc:
                errors.append(f"{slug} [positive: {case_name}]: execution error: {exc}")
                continue
            if len(hits) <= threshold:
                errors.append(
                    f"{slug} [positive: {case_name}]: expected > {threshold} hits, got {len(hits)}"
                )
            else:
                errors.extend(_check_result_columns(rule, hits, slug, case_name))

            if sentinel_query is not None:
                try:
                    sentinel_hits = evaluate_kql(
                        sentinel_query, _sentinel_case_tables(case_tables), now
                    )
                except Exception as exc:
                    errors.append(
                        f"{slug} [sentinel positive: {case_name}]: execution error: {exc}"
                    )
                    continue
                if len(sentinel_hits) <= threshold:
                    errors.append(
                        f"{slug} [sentinel positive: {case_name}]: expected > {threshold} hits, "
                        f"got {len(sentinel_hits)}"
                    )
                else:
                    errors.extend(
                        _check_result_columns(
                            rule,
                            sentinel_hits,
                            slug,
                            f"{case_name} (sentinel)",
                            query=sentinel_query,
                            check_xdr=False,
                        )
                    )

        for case in neg_cases:
            case_name = case["name"]
            case_tables = _case_tables(case, table_name)
            dt_kql = query
            for name, rows in case_tables.items():
                dt_kql = render_datatable_kql(name, rows, dt_kql)
            errors.extend(validate_kql(dt_kql, f"{slug} [datatable negative: {case_name}]"))
            try:
                hits = evaluate_kql(query, case_tables, now)
            except Exception as exc:
                errors.append(f"{slug} [negative: {case_name}]: execution error: {exc}")
                continue
            if len(hits) > threshold:
                errors.append(
                    f"{slug} [negative: {case_name}]: expected <= {threshold} hits, got {len(hits)}"
                )

            if sentinel_query is not None:
                try:
                    sentinel_hits = evaluate_kql(
                        sentinel_query, _sentinel_case_tables(case_tables), now
                    )
                except Exception as exc:
                    errors.append(
                        f"{slug} [sentinel negative: {case_name}]: execution error: {exc}"
                    )
                    continue
                if len(sentinel_hits) > threshold:
                    errors.append(
                        f"{slug} [sentinel negative: {case_name}]: expected <= {threshold} hits, "
                        f"got {len(sentinel_hits)}"
                    )

    errors.extend(_run_hunting_harness(repo_root, samples_dir))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run KQL detection test harness against fixtures.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Repository root.")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    errors = run_harness(root)
    if errors:
        print(f"KQL test harness failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    rules_count = len(list((root / "detections" / "rules").glob("*.yaml")))
    hunts_count = len(_iter_hunting_files(root))
    if hunts_count:
        print(
            f"KQL test harness passed for all {rules_count} detection rules "
            f"and {hunts_count} hunting queries."
        )
    else:
        print(f"KQL test harness passed for all {rules_count} detection rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
