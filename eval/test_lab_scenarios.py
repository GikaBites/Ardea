"""Home SOC lab (lab/scenarios.py): every simulated alert has the events Ardea's queries look for.

Needs nothing: builds the events in memory.
"""
import importlib.util
import pathlib
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lab_scenarios", ROOT / "lab" / "scenarios.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def starts(events):
    return [e for idx, e in events if idx == sc.PROCESS_INDEX]


def test_each_rule_has_exactly_one_matching_attack_event():
    events = starts(sc.attacks(NOW))
    checks = {
        "ardea-lab-office-powershell": lambda p: p["name"] == "powershell.exe" and p["parent"]["name"] == "WINWORD.EXE",
        "ardea-lab-schtask-create": lambda p: p["name"] == "schtasks.exe" and "/create" in p["args"],
        "ardea-lab-lsass-comsvcs": lambda p: p["name"] == "rundll32.exe" and "comsvcs" in p["command_line"],
        "ardea-lab-whoami": lambda p: p["name"] == "whoami.exe",
        "ardea-lab-service-create": lambda p: p["name"] == "sc.exe" and "create" in p["args"],
    }
    assert set(checks) == {r["id"] for r in sc.RULES}
    for rule_id, match in checks.items():
        assert sum(1 for e in events if match(e["process"])) == 1, rule_id


def test_process_trees_link_up():
    events = starts(sc.attacks(NOW))
    ids = {e["process"]["entity_id"] for e in events}
    stage2 = next(e for e in events if e["process"]["name"] == "upd.exe")
    ps = next(e for e in events if e["process"]["name"] == "powershell.exe")
    word = next(e for e in events if e["process"]["name"] == "WINWORD.EXE")
    assert stage2["process"]["parent"]["entity_id"] == ps["process"]["entity_id"]
    assert ps["process"]["parent"]["entity_id"] == word["process"]["entity_id"]
    assert len(ids) == len(events)                       # every process has its own id


def test_history_is_older_and_explains_the_benign_ones():
    hist = starts(sc.history(NOW))
    assert all(e["@timestamp"] < "2026-12-10" for e in hist)
    assert sum(1 for e in hist if e["process"]["name"] == "whoami.exe" and e["host"]["name"] == "srv-files-01") >= 25
    assert any(e["process"]["name"] == "schtasks.exe" and e["host"]["name"] == "ws-sales-07" for e in hist)
    # the attacks have no history: nothing like them happened before
    assert not any(e["process"]["name"] in ("rundll32.exe", "upd.exe", "sc.exe") for e in hist)
