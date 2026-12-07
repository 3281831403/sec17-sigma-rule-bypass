"""Sigma style rule matcher: parse, compile, match, evaluate, report.

Pipeline stages: parse -> compile -> match -> evaluate -> report.

Contract implemented here:

* A rule has exactly three sections: ``title``, ``level``, ``detection``.
  The level is one of ``low``/``medium``/``high``/``critical``.
* The detection section contains exactly one condition string and at least
  one selection. Selection names and rule field names are lowercase
  identifiers; field names may contain dots. Modifiers are only
  ``contains``, ``startswith``, ``endswith`` and ``all``; an unknown
  modifier voids the whole rule at parse time.
* String matching is case-insensitive. Numbers and decimal strings compare
  by numeric value. Booleans never compare equal to strings.
* In plain (equals) matching, ``*`` matches any length (including empty)
  and ``?`` matches exactly one character; every other character is
  literal and is never interpreted as a regex metacharacter.
* A list of patterns matches when any pattern hits by default; with the
  ``all`` modifier every pattern must hit.
* A missing field never matches. An empty pattern only matches when the
  event actually carries the field (and, for exact matching, the value is
  empty). Event field names and rule field names are matched
  case-insensitively.
* Condition grammar: ``and`` binds tighter than ``or``; ``not`` applies
  only to the single term immediately following it (a selection name or a
  parenthesised group); parentheses group explicitly.
* A condition referencing an undeclared selection is a bad rule and is
  rejected at compile time.
* Repeated evaluation of the same event is deterministic and neither
  evaluation nor reporting mutates the rule or the event. The audit record
  contains the title, level, the hit-selection set and the per-selection
  truth values.
* A failure at any stage returns the stage prefix up to and including that
  stage and produces no audit record.
"""

from __future__ import annotations

import re

ERROR = "invalid sigma rule"
STAGES = ("parse", "compile", "match", "evaluate", "report")
LEVELS = ("low", "medium", "high", "critical")
MODIFIERS = ("contains", "startswith", "endswith", "all")
STRING_MODIFIERS = ("contains", "startswith", "endswith")
MAX_CONDITION = 256
MAX_PATTERNS = 16
NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
FIELD = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
TOKEN = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*")
DECIMAL_INT = re.compile(r"^[+-]?\d+$")
DECIMAL_NUMBER = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
RULE_KEYS = ("title", "level", "detection")
BUNDLE_KEYS = ("rule", "event")
MISSING = object()

__all__ = (
    "STAGES",
    "LEVELS",
    "MODIFIERS",
    "profile",
    "parse_rule",
    "compile_rule",
    "match_selection",
    "evaluate",
    "report",
    "run_rule",
)


def _fail():
    raise ValueError(ERROR)


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "matched": False,
        "trace": {},
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the rule grammar."""
    return {
        "stages": list(STAGES),
        "levels": list(LEVELS),
        "modifiers": list(MODIFIERS),
        "wildcards": ["*", "?"],
        "string_match": "case-insensitive",
        "max_condition": MAX_CONDITION,
    }


# ---------------------------------------------------------------------------
# Stage 1: parse -- envelope, sections, selections and field/modifier keys
# ---------------------------------------------------------------------------

def parse_rule(rule):
    """Validate the rule envelope and split detection into selections."""
    if not isinstance(rule, dict) or set(rule) != set(RULE_KEYS):
        _fail()
    title = rule["title"]
    level = rule["level"]
    detection = rule["detection"]
    if not isinstance(title, str) or not 1 <= len(title) <= 128:
        _fail()
    if level not in LEVELS:
        _fail()
    if not isinstance(detection, dict) or "condition" not in detection:
        _fail()
    condition = detection["condition"]
    if not isinstance(condition, str) or not 1 <= len(condition) <= MAX_CONDITION:
        _fail()
    selections = {}
    for name, body in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str) or not NAME.match(name):
            _fail()
        if not isinstance(body, dict) or not body:
            _fail()
        fields = []
        for key, value in body.items():
            if not isinstance(key, str) or not key:
                _fail()
            parts = key.split("|")
            # Rule field names are case-insensitive; fold them to the
            # canonical lowercase form before validating the identifier.
            field = parts[0].lower()
            if not FIELD.match(field):
                _fail()
            modifiers = parts[1:]
            for modifier in modifiers:
                if modifier not in MODIFIERS:
                    # Unknown modifier voids the entire rule.
                    _fail()
            if isinstance(value, list):
                if not 1 <= len(value) <= MAX_PATTERNS:
                    _fail()
                patterns = list(value)
            else:
                patterns = [value]
            for pattern in patterns:
                if not isinstance(pattern, (str, int)) or isinstance(pattern, bool):
                    _fail()
            fields.append((field, tuple(modifiers), patterns))
        selections[name] = fields
    if not selections:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "title": title,
        "level": level,
        "selections": selections,
        "condition": condition,
        "audit": [],
    }


# ---------------------------------------------------------------------------
# Condition grammar: or < and < not < primary (name | '(' condition ')')
# ---------------------------------------------------------------------------

def _parse_condition(condition):
    tokens = TOKEN.findall(condition)
    if not tokens:
        _fail()
    node = _parse_or(tokens)
    if tokens:
        # Leftover tokens (bad operator sequence, stray punctuation, ...).
        _fail()
    return node


def _peek(tokens):
    return tokens[0] if tokens else None


def _parse_or(tokens):
    node = _parse_and(tokens)
    while _peek(tokens) == "or":
        tokens.pop(0)
        node = ("or", node, _parse_and(tokens))
    return node


def _parse_and(tokens):
    node = _parse_not(tokens)
    while _peek(tokens) == "and":
        tokens.pop(0)
        node = ("and", node, _parse_not(tokens))
    return node


def _parse_not(tokens):
    if _peek(tokens) == "not":
        tokens.pop(0)
        # ``not`` binds to exactly one following term; recursing here lets
        # that term be a name, a parenthesised group, or another not.
        return ("not", _parse_not(tokens))
    return _parse_primary(tokens)


def _parse_primary(tokens):
    token = _peek(tokens)
    if token is None:
        _fail()
    if token == "(":
        tokens.pop(0)
        node = _parse_or(tokens)
        if _peek(tokens) != ")":
            _fail()
        tokens.pop(0)
        return node
    if token in ("and", "or", "not", ")"):
        _fail()
    tokens.pop(0)
    return ("name", token)


def _check_names(node, names):
    kind = node[0]
    if kind == "name":
        if node[1] not in names:
            # A condition may only reference selections declared in the
            # detection section; reject such rules at compile time.
            _fail()
        return
    if kind == "not":
        _check_names(node[1], names)
        return
    _check_names(node[1], names)
    _check_names(node[2], names)


# ---------------------------------------------------------------------------
# Stage 2: compile -- parse the condition and build executable conditions
# ---------------------------------------------------------------------------

def _modifier(modifiers):
    for modifier in STRING_MODIFIERS:
        if modifier in modifiers:
            return modifier
    return "equals"


def compile_rule(parsed):
    """Compile the selections and the condition into an executable form."""
    if parsed.get("stage") != "parse":
        return parsed
    names = set(parsed["selections"])
    ast = _parse_condition(parsed["condition"])
    _check_names(ast, names)
    compiled = {}
    for name, fields in parsed["selections"].items():
        conditions = []
        for field, modifiers, patterns in fields:
            condition = {
                "field": field,
                # ``all`` is the list quantifier: present -> every pattern
                # must hit; absent -> any pattern may hit.
                "all": "all" in modifiers,
                "modifier": _modifier(modifiers),
                "patterns": [],
            }
            for pattern in patterns:
                if isinstance(pattern, int) and not isinstance(pattern, bool):
                    condition["patterns"].append(("number", pattern))
                else:
                    condition["patterns"].append(("text", pattern))
            conditions.append(condition)
        compiled[name] = conditions
    return {
        "state": "compiled",
        "stage": "compile",
        "stages": list(STAGES[:2]),
        "title": parsed["title"],
        "level": parsed["level"],
        "selections": compiled,
        "ast": ast,
        "audit": [],
    }


# ---------------------------------------------------------------------------
# Matching primitives
# ---------------------------------------------------------------------------

def _glob_regex(pattern):
    """Translate the restricted wildcard grammar to a fully anchored regex.

    ``*`` stands for any run of characters (possibly empty), ``?`` for
    exactly one character. Every other character is escaped so that pattern
    text is matched literally and never acts as a regex metacharacter.
    """
    pieces = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        elif char == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(char))
    pieces.append("$")
    return re.compile("".join(pieces), re.IGNORECASE | re.DOTALL)


# Backward-compatible private alias for the glob compiler.
_glob = _glob_regex


def _text(value):
    """String form used by the string modifiers.

    Booleans are their own type and have no string form under the contract;
    other non-string/non-number values (lists, dicts, None) do not match.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return None


def _decimal_number(value):
    """Numeric value of a number or a decimal string.

    Returns None for values that are not numeric (including booleans, which
    must not be coerced into numbers).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        candidate = value.strip()
        if DECIMAL_INT.match(candidate):
            return int(candidate)
        if DECIMAL_NUMBER.match(candidate):
            return float(candidate)
    return None


def _equal(field_value, pattern):
    """Equality for a numeric rule pattern against an event value.

    Numbers and decimal strings are compared by numeric value, so the rule
    ``{"port": 445}`` matches the event field ``"445"``. Booleans and
    non-numeric strings never match.
    """
    number = _decimal_number(field_value)
    if number is None:
        return False
    return number == pattern


def _field_match(field_value, kind, pattern, modifier):
    if kind == "number":
        return _equal(field_value, pattern)
    text = _text(field_value)
    if text is None:
        return False
    if modifier == "equals":
        # Plain value matching is wildcard/glob matching, case-insensitive.
        return _glob_regex(pattern).match(text) is not None
    needle = pattern.lower()
    haystack = text.lower()
    if modifier == "contains":
        return needle in haystack
    if modifier == "startswith":
        return haystack.startswith(needle)
    if modifier == "endswith":
        return haystack.endswith(needle)
    return False


def _lookup_field(event, field):
    """Find ``field`` in the event ignoring name case.

    Returns ``(present, value)``. A case-insensitive name match counts as
    present even when the value is None or an empty string; absence is
    reported via the MISSING sentinel by the caller.
    """
    for key, value in event.items():
        if isinstance(key, str) and key.lower() == field:
            return True, value
    return False, MISSING


# ---------------------------------------------------------------------------
# Stage 3: match -- one compiled selection against one event
# ---------------------------------------------------------------------------

def match_selection(compiled_selection, event):
    """Match one selection body against the event."""
    if not isinstance(compiled_selection, list) or not isinstance(event, dict):
        _fail()
    for condition in compiled_selection:
        field = condition["field"]
        present, value = _lookup_field(event, field)
        if not present:
            # Missing fields never match, regardless of the pattern
            # (including an empty or ``*`` pattern).
            return False
        results = [
            _field_match(value, kind, pattern, condition["modifier"])
            for kind, pattern in condition["patterns"]
        ]
        if condition["all"]:
            matched = all(results)
        else:
            matched = any(results)
        if not matched:
            return False
    return True


# ---------------------------------------------------------------------------
# Stage 4: evaluate -- every selection trace plus the condition verdict
# ---------------------------------------------------------------------------

def _eval_node(node, trace):
    kind = node[0]
    if kind == "name":
        return trace[node[1]]
    if kind == "not":
        return not _eval_node(node[1], trace)
    if kind == "and":
        return _eval_node(node[1], trace) and _eval_node(node[2], trace)
    return _eval_node(node[1], trace) or _eval_node(node[2], trace)


def evaluate(compiled, event):
    """Evaluate every selection and the condition for one event."""
    if compiled.get("stage") != "compile":
        return compiled
    if not isinstance(event, dict):
        _fail()
    trace = {}
    for name, body in compiled["selections"].items():
        trace[name] = match_selection(body, event)
    matched = bool(_eval_node(compiled["ast"], trace))
    return {
        "state": "evaluated",
        "stage": "evaluate",
        "stages": list(STAGES[:3]),
        "title": compiled["title"],
        "level": compiled["level"],
        "matched": matched,
        "trace": trace,
        "audit": [],
    }


# ---------------------------------------------------------------------------
# Stage 5: report -- the reproducible audit record
# ---------------------------------------------------------------------------

def report(evaluated):
    """Emit the audit record for the verdict."""
    if evaluated.get("stage") != "evaluate":
        return evaluated
    state = dict(evaluated)
    state["state"] = "valid"
    state["stage"] = "report"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "title": evaluated["title"],
            "level": evaluated["level"],
            "matched": evaluated["matched"],
            # Per-selection truth values, in declaration order.
            "trace": dict(evaluated["trace"]),
            # The hit-selection set, sorted so records are reproducible.
            "hits": sorted(name for name, hit in evaluated["trace"].items() if hit),
        }
    ]
    return state


# ---------------------------------------------------------------------------
# Driver: run the whole pipeline with stage-prefix failure handling
# ---------------------------------------------------------------------------

def run_rule(bundle):
    """Drive parse, compile, evaluate and report with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_rule(bundle["rule"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_rule")
    try:
        compiled = compile_rule(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("compile", "malformed_condition")
    try:
        evaluated = evaluate(compiled, bundle["event"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("evaluate", "malformed_event")
    return report(evaluated)
