"""Public acceptance tests for the Sigma rule exercise."""

from __future__ import annotations

import pytest

from sigmalite import (
    STAGES,
    compile_rule,
    evaluate,
    match_selection,
    parse_rule,
    profile,
    run_rule,
)

RULE = {
    "title": "PowerShell Download",
    "level": "high",
    "detection": {
        "sel_image": {"image|endswith": "\\powershell.exe"},
        "sel_cmd": {"command|contains": "downloadstring"},
        "condition": "sel_image and sel_cmd",
    },
}
EVENT = {"image": "C:\\Windows\\System32\\powershell.exe", "command": "powershell -downloadstring http://x"}


def rule(selection, condition="sel", level="high"):
    return {"title": "t", "level": level, "detection": {"sel": selection, "condition": condition}}


def hit(selection, event, condition="sel"):
    compiled = compile_rule(parse_rule(rule(selection, condition)))
    return match_selection(compiled["selections"]["sel"], event)


def multi(detection, event):
    return evaluate(compile_rule(parse_rule({"title": "t", "level": "high", "detection": detection})), event)[
        "matched"
    ]


def test_profile_and_parse():
    front = profile()
    assert front["stages"] == ["parse", "compile", "match", "evaluate", "report"]
    assert front["levels"] == ["low", "medium", "high", "critical"]
    assert front["modifiers"] == ["contains", "startswith", "endswith", "all"]
    assert front["wildcards"] == ["*", "?"]

    parsed = parse_rule(RULE)
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert list(parsed["selections"]) == ["sel_image", "sel_cmd"]
    assert parsed["selections"]["sel_image"] == [("image", ("endswith",), ["\\powershell.exe"])]
    assert parsed["condition"] == "sel_image and sel_cmd"

    with pytest.raises(ValueError):
        parse_rule(rule({"image": "x"}, level="info"))

    with pytest.raises(ValueError):
        compile_rule(parse_rule(rule({"image": "x"}, condition="sel and ghost")))


def test_selection_modifiers():
    assert hit({"image|endswith": "\\powershell.exe"}, {"image": "C:\\Windows\\powershell.exe"}) is True
    assert hit({"image|endswith": "\\powershell.exe"}, {"image": "C:\\tmp\\powershell.exe.bak"}) is False

    assert hit({"command|contains": "downloadstring"}, {"command": "PowerShell -DownloadString http://x"}) is True
    assert hit({"command|startswith": "CMD"}, {"command": "cmd /c whoami"}) is True


def test_all_modifier_and_numbers():
    both = {"command|contains|all": ["downloadstring", "-enc"]}
    assert hit(both, {"command": "downloadstring -enc x"}) is True
    assert hit(both, {"command": "downloadstring only"}) is False

    assert hit({"port": 445}, {"port": "445"}) is True
    assert hit({"port": 445}, {"port": 445}) is True
    assert hit({"port": 445}, {"port": "4450"}) is False


def test_condition_precedence():
    detection = {
        "sel_a": {"a": "1"},
        "sel_b": {"b": "1"},
        "sel_c": {"c": "1"},
        "condition": "sel_a or sel_b and sel_c",
    }
    assert multi(detection, {"a": "1", "b": "0", "c": "0"}) is True
    assert multi(detection, {"a": "0", "b": "1", "c": "0"}) is False

    negation = {"sel_a": {"a": "1"}, "sel_b": {"b": "1"}, "condition": "not sel_a and sel_b"}
    assert multi(negation, {"a": "1", "b": "0"}) is False
    assert multi(negation, {"a": "0", "b": "1"}) is True


def test_pipeline_and_missing_fields():
    assert hit({"path": "*"}, {}) is False
    assert hit({"path": "*"}, {"path": "/tmp/x"}) is True

    out = run_rule({"rule": RULE, "event": EVENT})
    assert out["state"] == "valid" and out["stage"] == "report"
    assert out["matched"] is True and out["stages"] == list(STAGES)
    assert out["audit"][0]["hits"] == ["sel_cmd", "sel_image"]
    assert out["audit"][0]["level"] == "high"

    blank = run_rule({"rule": RULE, "event": {"command": "powershell -downloadstring x"}})
    assert blank["matched"] is False and blank["trace"]["sel_image"] is False