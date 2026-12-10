"""Alert noise report (noise-report/ardea-noise-report.py): read-only searches, correct sums, no network.

Needs nothing: Elastic is replaced by canned answers.
"""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("noise_report", ROOT / "noise-report" / "ardea-noise-report.py")
nr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nr)

OVERVIEW = {
    "hits": {"total": {"value": 100}},
    "aggregations": {
        "status": {"buckets": [{"key": "open", "doc_count": 60}, {"key": "closed", "doc_count": 40}]},
        "severity": {"buckets": [{"key": "low", "doc_count": 90}, {"key": "high", "doc_count": 10}]},
        "hosts": {"value": 4},
        "rules_count": {"value": 2},
        "per_day": {"buckets": [{"key_as_string": "2026-12-01T00:00:00.000Z", "doc_count": 70},
                                {"key_as_string": "2026-12-02T00:00:00.000Z", "doc_count": 30}]},
        "rules": {"buckets": [
            {"key": "Noisy rule", "doc_count": 80, "hosts": {"value": 1}},
            {"key": "Rare rule", "doc_count": 20, "hosts": {"value": 4}},
        ]},
    },
}
PATTERNS = {
    "Noisy rule": [{"key": ["ws-1", "-", "SYSTEM"], "doc_count": 75}],
    "Rare rule": [],
}


def fake_search(calls):
    def search(args, body):
        calls.append(body)
        rule_filter = [f for f in body["query"]["bool"]["filter"] if "term" in f]
        if not rule_filter:
            return OVERVIEW
        rule = rule_filter[0]["term"][nr.RULE]
        return {"aggregations": {"patterns": {"buckets": PATTERNS[rule]}}}
    return search


def args(**kw):
    a = nr.argparse.Namespace(url="https://es:9200", days=30, top=10, repeat=5, minutes=6, index=nr.ALERTS_INDEX)
    a.__dict__.update(kw)
    return a


def test_report_sums_and_wording(monkeypatch):
    calls = []
    monkeypatch.setattr(nr, "search", fake_search(calls))
    a = args()
    overview, total, rules, repeats = nr.collect(a)
    text = nr.report(a, overview, total, rules, repeats)
    assert "75 alerts (75%) were repeats" in text
    assert "about 10 hours" in text            # 100 alerts x 6 min
    assert "host ws-1  program (none)  user SYSTEM" in text
    assert "60 alerts are still open" in text
    assert "The top 3 rules made 100% of all alerts." in text
    assert "nothing was sent anywhere" in text


def test_only_searches_and_building_blocks_left_out(monkeypatch):
    calls = []
    monkeypatch.setattr(nr, "search", fake_search(calls))
    nr.collect(args())
    assert len(calls) == 3                        # overview + one per listed rule
    for body in calls:
        assert body["size"] == 0                  # counts only: no alert content is read
        assert {"exists": {"field": "kibana.alert.building_block_type"}} in body["query"]["bool"]["must_not"]


def test_no_alerts(monkeypatch):
    empty = {"hits": {"total": {"value": 0}}, "aggregations": {"rules": {"buckets": []}}}
    monkeypatch.setattr(nr, "search", lambda a, b: empty)
    a = args()
    overview, total, rules, repeats = nr.collect(a)
    assert "No detection alerts" in nr.report(a, overview, total, rules, repeats)
