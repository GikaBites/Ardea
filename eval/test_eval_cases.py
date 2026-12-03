"""The sample cases in eval/samples/cases load, build a context and pick a playbook (no model needed)."""
import pathlib

import pytest

import playbooks
from agent import _enrichment_fields
from alert_context import build_context
from harness import load_case
from playbooks import render_enrichment

CASES = sorted((pathlib.Path(__file__).parent / "samples" / "cases").glob("*.json"))
VERDICTS = {"True Positive", "Benign Positive", "False Positive", "Needs Human Review"}


def test_there_are_enough_cases():
    assert len(CASES) >= 20


@pytest.mark.parametrize("path", CASES, ids=lambda p: p.stem)
def test_case_is_well_formed(path):
    case = load_case(path)
    exp = case["expected"]
    assert case["name"] == path.stem
    assert exp["verdict"] in VERDICTS and set(exp.get("acceptable", [])) <= VERDICTS
    # a closing verdict is never "acceptable" for a malicious case
    if exp["verdict"] == "True Positive":
        assert not {"Benign Positive", "False Positive"} & set(exp.get("acceptable", []))
    ctx = build_context(case["alert"])
    assert ctx["rule"]["name"] and ctx["entities"]["hosts"]
    pb = playbooks.resolve(ctx)
    plan = render_enrichment(pb.get("enrichment", []), _enrichment_fields(ctx))
    assert plan, "every case gets some pre-collected evidence"
    for tool, _ in plan:
        assert tool in case["fixtures"], f"{tool} runs before the model but the case has no fixture for it"


def test_default_playbook_collects_the_process_tree():
    """Saves the model a whole turn on most alerts: it almost always asks for the tree first."""
    tools = [s["tool"] for s in playbooks._load()["default"]["enrichment"]]
    assert "get_process_tree" in tools
