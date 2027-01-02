"""Static KQL syntax and structure validation for Sentinel and Defender XDR queries."""

from __future__ import annotations

import re

VALID_PIPE_OPERATORS = {
    "as",
    "consume",
    "count",
    "datatable",
    "distinct",
    "evaluate",
    "extend",
    "externaldata",
    "facet",
    "find",
    "fork",
    "getschema",
    "invoke",
    "join",
    "limit",
    "lookup",
    "make-series",
    "mv-apply",
    "mv-expand",
    "order",
    "parse",
    "parse-kv",
    "parse-where",
    "partition",
    "print",
    "project",
    "project-away",
    "project-keep",
    "project-rename",
    "project-reorder",
    "range",
    "reduce",
    "render",
    "sample",
    "sample-distinct",
    "scan",
    "search",
    "serialize",
    "sort",
    "summarize",
    "take",
    "top",
    "top-hitters",
    "top-nested",
    "union",
    "where",
}

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
OPERATOR_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)")
_LET_BINDING_RE = re.compile(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.S)
_PIPE_OP_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\b(.*)$", re.S)
_WRAPPER_CALL_RE = re.compile(r"^(?:materialize|view)\s*\((.*)\)$", re.S)
_ARG_EXTREME_RE = re.compile(r"^(?:arg_max|arg_min)\s*\((.*)\)$", re.S)
_BIN_CALL_RE = re.compile(r"^(?:bin|bin_at)\s*\((.*)\)$", re.S)
_JOIN_OPTION_RE = re.compile(r"^(?:(?:kind|hint\.[A-Za-z0-9_]+)\s*=\s*\S+\s+)+", re.S)
_REGEX_FLAGS = {"i": re.I, "m": re.M, "s": re.S, "x": re.X}
_SIMPLE_ESCAPES = {
    "\\": "\\",
    '"': '"',
    "'": "'",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
}


def strip_kql_comments_and_strings(query: str) -> tuple[str, list[str]]:
    """Strip // comments and replace string literals with placeholders while checking closure."""
    errors: list[str] = []
    out: list[str] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        # Line comments
        if ch == "/" and i + 1 < n and query[i + 1] == "/":
            while i < n and query[i] != "\n":
                i += 1
            continue
        # Verbatim string @"..." or @'...'
        if ch == "@" and i + 1 < n and query[i + 1] in ("'", '"'):
            quote = query[i + 1]
            i += 2
            closed = False
            while i < n:
                if query[i] == quote:
                    if i + 1 < n and query[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                errors.append(f"unterminated verbatim string literal starting with @{quote}")
            out.append('""')
            continue
        # Multi-line string ```...```
        if query[i : i + 3] == "```":
            end = query.find("```", i + 3)
            if end == -1:
                errors.append("unterminated multi-line string literal (```)")
                break
            i = end + 3
            out.append('""')
            continue
        # Standard single/double quoted strings
        if ch in ("'", '"'):
            quote = ch
            i += 1
            closed = False
            while i < n:
                if query[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if query[i] == quote:
                    i += 1
                    closed = True
                    break
                if query[i] == "\n":
                    break
                i += 1
            if not closed:
                errors.append(f"unterminated string literal ({quote})")
            out.append('""')
            continue
        out.append(ch)
        i += 1
    return "".join(out), errors


def check_balanced_delimiters(sanitized: str) -> list[str]:
    """Verify balanced (), [], {} outside strings and comments."""
    errors: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    for ch in sanitized:
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                errors.append(f"unmatched closing delimiter '{ch}'")
                return errors
            stack.pop()
    if stack:
        errors.append(f"unclosed delimiter(s): {''.join(stack)}")
    return errors


def _split_top_level(text: str, sep: str) -> list[str]:
    """Split text on single-character separator only at delimiter depth 0."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def _strip_outer_parens(expr: str) -> str:
    """Remove redundant balanced outer parentheses from a KQL expression."""
    text = expr.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        matched = True
        for idx, ch in enumerate(text):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            if depth == 0 and idx < len(text) - 1:
                matched = False
                break
        if not matched or depth != 0:
            break
        text = text[1:-1].strip()
    return text


def _split_top_level_keyword(text: str, keywords: tuple[str, ...]) -> tuple[str, str]:
    """Split text at the first top-level occurrence of any keyword."""
    depth = 0
    i = 0
    n = len(text)
    pattern = re.compile(rf"\b(?:{'|'.join(keywords)})\b")
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            match = pattern.match(text, i)
            if match:
                return text[:i].strip(), text[match.end() :].strip()
        i += 1
    return text.strip(), ""


def _extract_column_items(
    text: str,
    *,
    allow_arg_extreme: bool = False,
    allow_bin: bool = False,
    input_columns: list[str] | None = None,
) -> list[str]:
    """Extract output column names from a comma-separated KQL clause."""
    cols: list[str] = []
    for raw in _split_top_level(text, ","):
        part = raw.strip()
        if not part:
            continue
        if "=" in part:
            lhs, _, _ = part.partition("=")
            lhs = lhs.strip()
            if IDENTIFIER_RE.fullmatch(lhs):
                cols.append(lhs)
                continue
        if allow_arg_extreme:
            arg_match = _ARG_EXTREME_RE.fullmatch(part)
            if arg_match:
                for arg in _split_top_level(arg_match.group(1), ","):
                    token = arg.strip()
                    if token == "*" and input_columns:
                        cols.extend(input_columns)
                    elif IDENTIFIER_RE.fullmatch(token):
                        cols.append(token)
                continue
        if allow_bin:
            bin_match = _BIN_CALL_RE.fullmatch(part)
            if bin_match:
                first_arg = _split_top_level(bin_match.group(1), ",")[0].strip()
                if IDENTIFIER_RE.fullmatch(first_arg):
                    cols.append(first_arg)
                continue
        if IDENTIFIER_RE.fullmatch(part):
            cols.append(part)
    return list(dict.fromkeys(cols))


def _output_columns(query: str) -> list[str]:
    """Resolve output column names of a KQL query's final tabular statement."""
    sanitized, _ = strip_kql_comments_and_strings(query)
    statements = [s.strip() for s in _split_top_level(sanitized, ";") if s.strip()]
    lets: dict[str, str] = {}
    tabular_statements: list[str] = []
    for stmt in statements:
        let_match = _LET_BINDING_RE.match(stmt)
        if let_match:
            lets[let_match.group(1)] = let_match.group(2).strip()
        elif not re.match(r"^(?:set|declare|alias|restrict)\b", stmt):
            tabular_statements.append(stmt)
    if not tabular_statements:
        return []

    def resolve(expr: str, visiting: frozenset[str] = frozenset()) -> list[str]:
        text = _strip_outer_parens(expr)
        wrap_match = _WRAPPER_CALL_RE.fullmatch(text)
        if wrap_match:
            text = _strip_outer_parens(wrap_match.group(1))
        segments = [s.strip() for s in _split_top_level(text, "|") if s.strip()]
        if not segments:
            return []

        head = segments[0]
        cols: list[str] = []
        union_match = re.match(r"^union\b(.*)$", head, re.S)
        if union_match:
            body = re.sub(
                r"^(?:(?:kind|withsource|isfuzzy)\s*=\s*\S+\s*,?\s*)+",
                "",
                union_match.group(1).strip(),
            ).strip()
            for branch in _split_top_level(body, ","):
                for col in resolve(branch, visiting):
                    if col not in cols:
                        cols.append(col)
        elif IDENTIFIER_RE.fullmatch(head) and head in lets and head not in visiting:
            cols = resolve(lets[head], visiting | {head})

        for seg in segments[1:]:
            op_match = _PIPE_OP_RE.match(seg)
            if not op_match:
                continue
            op = op_match.group(1).lower()
            rest = op_match.group(2).strip()
            if op == "project":
                cols = _extract_column_items(rest)
            elif op == "summarize":
                aggs, group_by = _split_top_level_keyword(rest, ("by",))
                out = _extract_column_items(group_by, allow_bin=True)
                for col in _extract_column_items(
                    aggs, allow_arg_extreme=True, input_columns=cols
                ):
                    if col not in out:
                        out.append(col)
                cols = out
            elif op == "extend":
                for col in _extract_column_items(rest):
                    if col not in cols:
                        cols.append(col)
            elif op == "distinct":
                if rest != "*":
                    cols = _extract_column_items(rest)
            elif op == "project-away":
                patterns = [p.strip() for p in _split_top_level(rest, ",") if p.strip()]
                cols = [
                    c
                    for c in cols
                    if not any(
                        c.startswith(p[:-1]) if p.endswith("*") else c == p for p in patterns
                    )
                ]
            elif op == "project-keep":
                patterns = [p.strip() for p in _split_top_level(rest, ",") if p.strip()]
                cols = [
                    c
                    for c in cols
                    if any(c.startswith(p[:-1]) if p.endswith("*") else c == p for p in patterns)
                ]
            elif op == "project-rename":
                for part in _split_top_level(rest, ","):
                    if "=" in part:
                        new_name, old_name = (x.strip() for x in part.split("=", 1))
                        cols = [new_name if c == old_name else c for c in cols]
            elif op in ("join", "lookup"):
                rhs_expr, _ = _split_top_level_keyword(
                    _JOIN_OPTION_RE.sub("", rest).strip(), ("on", "where")
                )
                for col in resolve(rhs_expr, visiting):
                    if col not in cols:
                        cols.append(col)
        return cols

    return resolve(tabular_statements[-1])


def _decode_kql_string(literal: str) -> str:
    """Decode a KQL regular, verbatim or multi-line string literal."""
    if literal.startswith("```") and literal.endswith("```"):
        return literal[3:-3]
    if literal.startswith("@") and len(literal) >= 3:
        quote = literal[1]
        return literal[2:-1].replace(quote * 2, quote)
    inner = literal[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        if inner[i] == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[nxt])
                i += 2
                continue
            out.append("\\" + nxt)
            i += 2
            continue
        out.append(inner[i])
        i += 1
    return "".join(out)


def _read_string_literal_at(query: str, start: int) -> tuple[str, int] | None:
    """Read a KQL string literal starting at index `start` (after skipping whitespace)."""
    n = len(query)
    i = start
    while i < n and query[i].isspace():
        i += 1
    if i >= n:
        return None
    if query[i : i + 3] == "```":
        end = query.find("```", i + 3)
        if end == -1:
            return None
        return query[i : end + 3], end + 3
    if query[i] == "@" and i + 1 < n and query[i + 1] in ("'", '"'):
        quote = query[i + 1]
        j = i + 2
        while j < n:
            if query[j] == quote:
                if j + 1 < n and query[j + 1] == quote:
                    j += 2
                    continue
                return query[i : j + 1], j + 1
            j += 1
        return None
    if query[i] in ("'", '"'):
        quote = query[i]
        j = i + 1
        while j < n:
            if query[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if query[j] == quote:
                return query[i : j + 1], j + 1
            if query[j] == "\n":
                return None
            j += 1
        return None
    return None


def _check_re2_pattern(pattern: str, context: str) -> list[str]:
    """Validate RE2 compatibility (Kusto regex engine) and regex syntax.

    https://learn.microsoft.com/en-us/kusto/query/re2
    """
    errors: list[str] = []
    in_char_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if not in_char_class and nxt in "123456789":
                errors.append(
                    f"{context}: KQL RE2 regex does not support backreference '\\{nxt}' "
                    f"in pattern '{pattern[:60]}'"
                )
                return errors
            i += 2
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            if i + 1 < n and pattern[i + 1] == "^":
                i += 1
            if i + 1 < n and pattern[i + 1] == "]":
                i += 1
            i += 1
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            i += 1
            continue
        if (
            not in_char_class
            and ch == "("
            and i + 1 < n
            and pattern[i + 1] == "?"
            and (
                pattern[i : i + 3] in ("(?=", "(?!")
                or pattern[i : i + 4] in ("(?<=", "(?<!")
            )
        ):
            errors.append(
                f"{context}: KQL RE2 regex does not support lookaround assertions "
                f"in pattern '{pattern[:60]}'"
            )
            return errors
        i += 1

    flags = 0

    def _lift(match: re.Match[str]) -> str:
        nonlocal flags
        for ch in match.group(1):
            flags |= _REGEX_FLAGS[ch]
        return ""

    py_pattern = re.sub(r"(?<!\\)\(\?([imsx]+)\)", _lift, pattern.replace(r"\z", r"\Z"))
    try:
        re.compile(py_pattern, flags)
    except re.error as exc:
        errors.append(f"{context}: invalid KQL regex pattern '{pattern[:60]}': {exc}")
    return errors


def _validate_regex_literals(query: str, context: str) -> list[str]:
    """Scan query outside comments and strings for KQL regex operators/functions and validate."""
    errors: list[str] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch == "/" and i + 1 < n and query[i + 1] == "/":
            nl = query.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch in ("'", '"') or (ch == "@" and i + 1 < n and query[i + 1] in ("'", '"')) or (
            query[i : i + 3] == "```"
        ):
            lit = _read_string_literal_at(query, i)
            if lit is None:
                i += 1
            else:
                i = lit[1]
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (query[i].isalnum() or query[i] == "_"):
                i += 1
            word = query[start:i]
            if word == "matches":
                m = re.match(r"\s+regex\b", query[i:])
                if m:
                    lit = _read_string_literal_at(query, i + m.end())
                    if lit is not None:
                        errors.extend(_check_re2_pattern(_decode_kql_string(lit[0]), context))
                        i = lit[1]
            elif word in ("extract", "extract_all"):
                m = re.match(r"\s*\(", query[i:])
                if m:
                    lit = _read_string_literal_at(query, i + m.end())
                    if lit is not None:
                        errors.extend(_check_re2_pattern(_decode_kql_string(lit[0]), context))
                        i = lit[1]
            elif word == "replace_regex":
                m = re.match(r"\s*\(", query[i:])
                if m:
                    # Skip first argument (source expression) to inspect second arg (regex).
                    pos = i + m.end()
                    depth = 0
                    while pos < n:
                        c = query[pos]
                        if c in ("'", '"') or (
                            c == "@" and pos + 1 < n and query[pos + 1] in ("'", '"')
                        ) or query[pos : pos + 3] == "```":
                            lit = _read_string_literal_at(query, pos)
                            pos = lit[1] if lit is not None else pos + 1
                            continue
                        if c in "([{":
                            depth += 1
                        elif c in ")]}":
                            if depth == 0:
                                break
                            depth -= 1
                        elif c == "," and depth == 0:
                            lit = _read_string_literal_at(query, pos + 1)
                            if lit is not None:
                                errors.extend(
                                    _check_re2_pattern(_decode_kql_string(lit[0]), context)
                                )
                                i = lit[1]
                            break
                        pos += 1
            continue
        i += 1
    return errors


def validate_kql(
    query: str,
    context: str,
    targets: list[str] | None = None,
) -> list[str]:
    """Perform static KQL parse and hygiene checks."""
    errors: list[str] = []
    if not query or not query.strip():
        return [f"{context}: KQL query is empty"]

    sanitized, str_errors = strip_kql_comments_and_strings(query)
    for err in str_errors:
        errors.append(f"{context}: {err}")

    for err in check_balanced_delimiters(sanitized):
        errors.append(f"{context}: {err}")

    if errors:
        return errors

    errors.extend(_validate_regex_literals(query, context))

    statements = [s.strip() for s in _split_top_level(sanitized, ";") if s.strip()]
    if not statements:
        return [f"{context}: KQL query contains no executable statements"]

    tabular_statements = []
    for stmt in statements:
        if re.match(r"^let\s+[A-Za-z_][A-Za-z0-9_]*\s*=", stmt):
            # Validate pipe chains inside a tabular let binding if present
            rhs = stmt.split("=", 1)[1].strip()
            if "|" in rhs:
                _validate_pipe_chain(rhs, context, errors)
            continue
        tabular_statements.append(stmt)

    if not tabular_statements:
        errors.append(f"{context}: KQL query has only 'let' statements and no tabular expression")
        return errors

    final_stmt = tabular_statements[-1]
    _validate_pipe_chain(final_stmt, context, errors)

    # Defender XDR custom detections use Timestamp (not TimeGenerated) and must project
    # Timestamp plus an entity or report identifier in query output.
    if targets and "defender_xdr" in targets:
        if re.search(r"\bTimeGenerated\b", sanitized):
            errors.append(
                f"{context}: Defender XDR custom detection query must use 'Timestamp' "
                "instead of 'TimeGenerated'"
            )
        output_cols = set(_output_columns(query))
        xdr_id_cols = ("DeviceId", "ReportId", "AccountObjectId", "AccountSid", "NetworkMessageId")
        if output_cols:
            if "Timestamp" not in output_cols:
                errors.append(
                    f"{context}: Defender XDR custom detection query must project 'Timestamp'"
                )
            if not (output_cols & set(xdr_id_cols)):
                errors.append(
                    f"{context}: Defender XDR custom detection query should project an entity or "
                    f"report identifier ({', '.join(xdr_id_cols)})"
                )
        else:
            if not re.search(r"\bTimestamp\b", sanitized):
                errors.append(
                    f"{context}: Defender XDR custom detection query must reference 'Timestamp'"
                )
            if not any(re.search(rf"\b{col}\b", sanitized) for col in xdr_id_cols):
                errors.append(
                    f"{context}: Defender XDR custom detection query should include an entity or "
                    f"report identifier ({', '.join(xdr_id_cols)})"
                )

    return errors


def _validate_pipe_chain(expr: str, context: str, errors: list[str]) -> None:
    segments = _split_top_level(expr, "|")
    head = segments[0].strip()
    if not head:
        errors.append(f"{context}: empty expression before pipe '|'")
        return

    # Head can be a table name, union, datatable, print, range, find, search, or parenthesized expr.
    head_token_match = re.match(r"^[A-Za-z_]\w*", head)
    if not head.startswith("(") and not head_token_match:
        errors.append(f"{context}: invalid KQL statement start '{head[:40]}'")

    for idx, seg in enumerate(segments[1:], start=1):
        stripped = seg.strip()
        if not stripped:
            errors.append(f"{context}: empty pipe segment (trailing or double '|') at step {idx}")
            continue
        match = OPERATOR_RE.match(stripped)
        if not match:
            errors.append(f"{context}: invalid pipe operator at step {idx}: '{stripped[:30]}'")
            continue
        op = match.group(1).lower()
        if op not in VALID_PIPE_OPERATORS:
            errors.append(f"{context}: unrecognised KQL pipe operator '{op}' at step {idx}")
