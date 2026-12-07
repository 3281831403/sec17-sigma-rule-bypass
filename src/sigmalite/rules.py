"""Sigma style rule matcher: parse, compile, match, evaluate, report."""

from __future__ import annotations

import re

ERROR = "invalid sigma rule"
STAGES = ("parse", "compile", "match", "evaluate", "report")
LEVELS = ("low", "medium", "high", "critical")
MODIFIERS = ("contains", "startswith", "endswith", "all")
MAX_CONDITION = 256
MAX_PATTERNS = 16
NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
FIELD = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
TOKEN = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*")
RULE_KEYS = ("title", "level", "detection")
BUNDLE_KEYS = ("rule", "event")
MISSING = object()

__all__ = (
    "STAGES",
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
            field = parts[0].lower()
            if not FIELD.match(field):
                _fail()
            modifiers = parts[1:]
            for modifier in modifiers:
                if modifier not in MODIFIERS:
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


def _parse_condition(condition):
    tokens = TOKEN.findall(condition)
    if not tokens:
        _fail()
    node = _parse_or(tokens)
    if tokens:
        _fail()
    return node


def _peek(tokens):
    return tokens[0] if tokens else None


def _parse_or(tokens):
    node = _parse_not(tokens)
    while _peek(tokens) in ("or", "and"):
        operator = tokens.pop(0)
        node = (operator, node, _parse_not(tokens))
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
        return ("not", _parse_or(tokens))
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


def _glob(pattern):
    pieces = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        else:
            pieces.append(char)
    pieces.append("$")
    return re.compile("".join(pieces), re.IGNORECASE)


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
            condition = {"field": field, "all": "any" in modifiers, "patterns": []}
            for pattern in patterns:
                if isinstance(pattern, int):
                    condition["patterns"].append(("number", pattern))
                else:
                    condition["patterns"].append(("text", pattern))
            condition["modifier"] = _modifier(modifiers)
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


def _modifier(modifiers):
    for modifier in ("contains", "startswith", "endswith"):
        if modifier in modifiers:
            return modifier
    return "equals"


def _check_names(node, names):
    kind = node[0]
    if kind == "name":
        if node[1] in ("and", "or", "not"):
            _fail()
        return
    if kind == "not":
        _check_names(node[1], names)
        return
    _check_names(node[1], names)
    _check_names(node[2], names)


def _text(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value
    return None


def _equal(field_value, pattern):
    if isinstance(pattern, bool) or isinstance(field_value, bool):
        return field_value is pattern
    if isinstance(pattern, int):
        return field_value == pattern
    if isinstance(field_value, int):
        return str(field_value) == pattern
    return isinstance(field_value, str) and field_value == pattern


def _field_match(field_value, kind, pattern, modifier):
    if kind == "number":
        return _equal(field_value, pattern)
    text = _text(field_value)
    if text is None:
        return False
    if modifier == "equals":
        return _glob(pattern).match(text) is not None
    lowered = text
    target = pattern
    if modifier == "contains":
        return target in lowered
    if modifier == "startswith":
        return lowered.startswith(target)
    return target in lowered


def match_selection(compiled_selection, event):
    """Match one selection body against the event."""
    if not isinstance(compiled_selection, list) or not isinstance(event, dict):
        _fail()
    lowered = dict(event)
    for condition in compiled_selection:
        value = lowered.get(condition["field"], "")
        results = [
            _field_match(value, kind, pattern, condition["modifier"])
            for kind, pattern in condition["patterns"]
        ]
        if condition["all"]:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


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
            "trace": dict(evaluated["trace"]),
            "hits": sorted(name for name, hit in evaluated["trace"].items() if hit),
        }
    ]
    return state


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