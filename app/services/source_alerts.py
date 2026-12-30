"""Verify a bounded subset of source alert queries and project safe replay facts."""

import re
from collections.abc import Mapping
from typing import NamedTuple


_LEVELS = {"low", "medium", "high", "critical"}
_TOKEN = re.compile(r'/\.\*[^/\r\n]{1,160}\.\*/|"[^"\\\r\n]*"|\(|\)|:|(?:\\[:()]|[^\s():"\\])+')
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_LITERAL = re.compile(r"[-a-zA-Z0-9_./:=%,() ]{1,80}")
_REGEX_CHAR = re.compile(r"[-a-zA-Z0-9_ :<>]")
_SETUID_FILTER = re.compile(r"(?:^|\s)-perm\s+-4000(?:\s|$)")
_CASE_PAIR = re.compile(r"\[([a-zA-Z])([a-zA-Z])\]")
_UNSUPPORTED_OPERATORS = {"and", "or", "not", "to"}
_WRAPPER_PATHS = {
    "process.command_line.text": "data.process.command_line",
    "process.executable.text": "data.process.executable",
    "process.command_line": "data.process.command_line",
    "process.executable": "data.process.executable",
    "process.parent.executable": "data.process.parent.executable",
    "http.response.status_code": "data.http.response.status_code",
    "http.request.method": "data.http.request.method",
    "url.path": "data.url.path",
    "user_agent.original": "data.user_agent.original",
    "winlog.event_data.ResponseTicket": "data.winlog.event_data.ResponseTicket",
}
# Only public, fixed vocabulary is eligible for the external projection.
_PUBLIC_TERMS = {
    "message": {"mimilib", "p::d"},
    "winlog.event_data.ResponseTicket": {"mimilib", "p::d"},
    "process.command_line.text": {"dnsrecon", "perm", "4000", "-perm", "-4000", "-perm -4000"},
    "process.command_line": {"dnsrecon", "perm", "4000", "-perm", "-4000", "-perm -4000"},
    "process.executable": {"find", "/usr/bin/find", "dnsrecon", "/usr/bin/dnsrecon"},
    "process.executable.text": {"find", "/usr/bin/find", "dnsrecon", "/usr/bin/dnsrecon"},
    "http.request.method": {"get", "post", "put", "head", "delete", "options", "patch"},
}
_TOOL_NAMES = {"find", "bash", "sh", "dnsrecon", "netstat", "netstat.exe"}
_MAX_MATCHES = 8
_MISSING = object()


class _UnsupportedQuery(ValueError):
    pass


class _Match(NamedTuple):
    state: str
    matches: list[dict]


def _read_path(record: Mapping, path: str):
    """Use a flat ECS key or a nested field, rejecting conflicting representations."""
    value = record
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            value = _MISSING
            break
        value = value[part]
    if path in record:
        flat = record[path]
        if value is not _MISSING and (type(value) is not type(flat) or value != flat):
            return None
        return flat
    return None if value is _MISSING else value


def _observed(raw: Mapping, path: str):
    original = raw.get("source_event")
    if isinstance(original, Mapping):
        return _read_path(original, path)
    # Legacy replay retained selected original fields under the Wazuh data wrapper.
    wrapper_path = _WRAPPER_PATHS.get(path)
    if wrapper_path is not None and isinstance(raw.get("data"), Mapping):
        return _read_path(raw, wrapper_path)
    return _read_path(raw, path)


def _literal(token: str) -> tuple[str, bool]:
    quoted = token.startswith('"') and token.endswith('"')
    if quoted:
        token = token[1:-1]
    if not quoted and token.casefold() in _UNSUPPORTED_OPERATORS:
        raise _UnsupportedQuery
    token = re.sub(r"\\([:()])", r"\1", token)
    contains = token.startswith("*") and token.endswith("*")
    value = token[1:-1] if contains else token
    # Some source rules spell case-insensitive characters as [aA].
    value = _CASE_PAIR.sub(
        lambda pair: pair[1] if pair[1].casefold() == pair[2].casefold() else pair[0],
        value,
    )
    if not _LITERAL.fullmatch(value):
        raise _UnsupportedQuery
    return value, contains


def _pattern(token: str, field: str) -> tuple[re.Pattern, str]:
    if token.startswith("/.*") and token.endswith(".*/"):
        # Only a contains regex with literal characters, single-character dots
        # and ASCII case pairs is supported. Never compile an inbound regex.
        parts = []
        body = token[3:-3]
        while body:
            pair = _CASE_PAIR.match(body)
            if pair and pair[1].casefold() == pair[2].casefold():
                parts.append(re.escape(pair[1]))
                body = body[pair.end():]
                continue
            char, body = body[0], body[1:]
            if char != "." and not _REGEX_CHAR.fullmatch(char):
                raise _UnsupportedQuery
            parts.append(char if char == "." else re.escape(char))
        if not parts or len(parts) > 80:
            raise _UnsupportedQuery
        return re.compile("".join(parts), re.IGNORECASE | re.ASCII), "contains"

    operand, contains = _literal(token)
    pattern = re.escape(operand)
    if not contains and field.endswith(".text"):
        # Replay treats a .text field as ASCII tokens/phrases in the raw text.
        pattern = rf"(?<![A-Za-z0-9_]){pattern}(?![A-Za-z0-9_])"
        return re.compile(pattern, re.IGNORECASE | re.ASCII), "phrase"
    return re.compile(pattern, re.IGNORECASE | re.ASCII), "contains" if contains else "equals"


class _SourceQuery:
    def __init__(self, query: str, record: Mapping):
        self.tokens = []
        end = 0
        for match in _TOKEN.finditer(query):
            if query[end:match.start()].strip() or len(self.tokens) >= 160:
                raise _UnsupportedQuery
            self.tokens.append(match[0])
            end = match.end()
        if query[end:].strip():
            raise _UnsupportedQuery
        self.index = 0
        self.record = record

    def _peek(self) -> str:
        return self.tokens[self.index] if self.index < len(self.tokens) else ""

    def _take(self) -> str:
        token = self._peek()
        if not token:
            raise _UnsupportedQuery
        self.index += 1
        return token

    def _expression(self, field: str | None, depth: int) -> _Match:
        if depth > 12:
            raise _UnsupportedQuery
        alternatives = [self._and(field, depth)]
        while self._peek().casefold() == "or":
            self._take()
            alternatives.append(self._and(field, depth))
        matches = [match for alternative in alternatives for match in alternative.matches]
        if matches:
            return _Match("matched", matches[:_MAX_MATCHES])
        if any(alternative.state == "unverifiable" for alternative in alternatives):
            return _Match("unverifiable", [])
        return _Match("no_match", [])

    def _and(self, field: str | None, depth: int) -> _Match:
        parts = [self._term(field, depth)]
        while self._peek().casefold() == "and":
            self._take()
            parts.append(self._term(field, depth))
        if any(part.state == "no_match" for part in parts):
            return _Match("no_match", [])
        if any(part.state == "unverifiable" for part in parts):
            return _Match("unverifiable", [])
        return _Match("matched", [match for part in parts for match in part.matches][:_MAX_MATCHES])

    def _term(self, field: str | None, depth: int) -> _Match:
        if depth > 12:
            raise _UnsupportedQuery
        token = self._take()
        if token == "(":
            result = self._expression(field, depth + 1)
            if self._take() != ")":
                raise _UnsupportedQuery
            return result
        if self._peek() == ":":
            if field is not None or not _FIELD.fullmatch(token) or token.casefold() in _UNSUPPORTED_OPERATORS:
                raise _UnsupportedQuery
            self._take()
            return self._term(token, depth + 1)
        if not field:
            raise _UnsupportedQuery
        if token.casefold() in _UNSUPPORTED_OPERATORS:
            raise _UnsupportedQuery
        try:
            pattern, operator = _pattern(token, field)
        except _UnsupportedQuery:
            return _Match("unverifiable", [])
        observed = _observed(self.record, field)
        if type(observed) not in (str, int) or len(str(observed)) > 100_000:
            return _Match("unverifiable", [])
        text = str(observed)
        match = pattern.fullmatch(text) if operator == "equals" else pattern.search(text)
        if match is None:
            return _Match("no_match", [])
        return _Match("matched", [{
            "predicate": f"{field}: {token}", "field_path": field, "quote": match[0],
            "operator": operator,
        }])

    def check(self) -> _Match:
        result = self._expression(None, 0)
        if self._peek():
            raise _UnsupportedQuery
        return result


def check_source_query(raw: Mapping) -> dict:
    query = raw.get("query")
    if not isinstance(query, str) or not query.strip() or len(query) > 1200:
        return {"state": "unverifiable", "matches": []}
    try:
        state, matches = _SourceQuery(query, raw).check()
    except _UnsupportedQuery:
        return {"state": "unverifiable", "matches": []}
    return {"state": state, "matches": matches}


def _tool_name(value):
    if not isinstance(value, str):
        return None
    name = value.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].casefold()
    return name if name in _TOOL_NAMES else None


def _public_http_code(value):
    return value if type(value) is int and 100 <= value <= 599 else None


def _public_matches(check: Mapping, raw: Mapping) -> list[dict]:
    matches = []
    for match in check.get("matches", []):
        path, quote = match["field_path"], match["quote"]
        public_term = quote.lower()
        allowed_code = (
            path == "http.response.status_code" and quote.isascii() and len(quote) == 3
            and quote.isdigit() and _public_http_code(int(quote)) is not None
        )
        if not allowed_code and public_term not in _PUBLIC_TERMS.get(path, set()):
            continue
        operator = match["operator"]
        value = f"*{public_term}*" if operator == "contains" else public_term
        ticket = _observed(raw, "winlog.event_data.ResponseTicket")
        opaque = path == "winlog.event_data.ResponseTicket" or (
            path == "message" and isinstance(ticket, str) and public_term in ticket.casefold()
        )
        matches.append({"predicate": f"{path}: {value}", "field_path": path, "quote": quote,
                        "operator": operator, "evidence_kind": "opaque_string_match" if opaque else "field_match"})
    return matches


def cloud_source_context(context: dict) -> dict | None:
    """Project replay context from typed values; no inbound free text is sent."""
    events = context.get("events") or []
    if not any(isinstance(event, dict) and "source_alert" in event for event in events):
        return None
    rows = []
    for event in events:
        if not isinstance(event, dict) or type(event.get("id")) is not int or event["id"] < 1:
            continue
        row = {"id": event["id"]}
        rows.append(row)
        if "source_alert" not in event:
            continue
        source, raw, check = event["source_alert"], event["raw_event"], event["source_check"]
        rating, level = source.get("risk_score"), source.get("severity")
        metrics = {}
        if type(rating) in (int, float) and 0 <= rating <= 100:
            metrics["risk_score"] = rating
        if isinstance(level, str) and level in _LEVELS:
            metrics["severity"] = level
        command_line = _observed(raw, "process.command_line.text")
        observations = {
            "process": _tool_name(_observed(raw, "process.executable")),
            "parent_process": _tool_name(_observed(raw, "process.parent.executable")),
            "http_status": _public_http_code(_observed(raw, "http.response.status_code")),
        }
        if observations["process"] == "find" and isinstance(command_line, str) and _SETUID_FILTER.search(command_line):
            observations["setuid_mode_filter"] = True
        matches = _public_matches(check, raw)
        data = raw.get("data")
        row.update({
            "source_alert": metrics,
            "source_check": {
                "state": "matched" if matches else (
                    "unavailable_for_model" if check["state"] == "matched" else check["state"]
                ),
                "matches": matches,
            },
            "observations": {name: value for name, value in observations.items() if value is not None},
            "reported_replay_copy": isinstance(data, dict) and data.get("replay_copy") is True,
        })
    risk, severity = context.get("risk_score"), context.get("severity")
    return {
        "severity": severity if isinstance(severity, str) and severity in _LEVELS else None,
        "risk_score": risk if type(risk) is int and 0 <= risk <= 100 else None,
        "events_total": context["events_total"] if type(context.get("events_total")) is int else len(rows),
        "events": rows,
    }
