"""Isolating machines: rules match the right alerts, the safety limits hold, only the four allowed Kibana calls
are made, and release requests from the Isolated machines page are sent. Real Postgres (EMPTY database ending
in '_test'); Kibana is faked."""
import json
import os
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

if not os.environ.get("POSTGRES_DB", "").endswith("_test"):
    pytest.skip("set POSTGRES_DB to an empty database ending in _test", allow_module_level=True)

import appsettings  # noqa: E402
import db  # noqa: E402
import isolation  # noqa: E402
import licensing  # noqa: E402

INIT_SQL = pathlib.Path(__file__).resolve().parents[1] / "db" / "init.sql"
SINCE = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
RANSOM = {"id": "r1", "name": "Ransomware", "enabled": True, "when": "arrival", "min_severity": "high",
          "rule_names": ["Ransomware - Detected*"], "since": SINCE}
TP = {"id": "r2", "name": "Real attacks", "enabled": True, "when": "verdict", "verdicts": ["True Positive"],
      "min_confidence": 80, "since": SINCE}


class FakeKibana:
    def __init__(self, machines):
        self.machines = machines
        self.calls = []
        self.status = 200

    def __call__(self, method, url, params=None, json=None, headers=None, timeout=None, verify=None):
        path = url.split("cloud.kb.example", 1)[1]
        self.calls.append((method, path, json))
        assert headers["Authorization"] == "ApiKey iso-key" and headers["kbn-xsrf"]
        if path.startswith("/s/"):
            path = "/" + path.split("/", 3)[3]
        if path == "/api/endpoint/metadata":
            data = [{"host_status": "healthy", "last_checkin": "2026-12-16T05:00:00Z",
                     "metadata": {"agent": {"id": aid}, "host": {"hostname": name, "os": {"name": "Windows"},
                                                                 "ip": ["10.0.0.5", "fe80::1"]},
                                  "Endpoint": {"state": {"isolation": iso}}}} for aid, name, iso in self.machines]
            return Resp(self.status, {"data": data, "total": len(data)})
        if path in ("/api/endpoint/action/isolate", "/api/endpoint/action/unisolate"):
            return Resp(self.status, {"action": "act-1", "data": {"id": "act-1", "status": "pending"}})
        if path == "/api/endpoint/action/act-1":
            agent = self.calls[-2][2]["endpoint_ids"][0] if len(self.calls) > 1 and self.calls[-2][2] else "a1"
            return Resp(200, {"data": {"id": "act-1", "isCompleted": True, "wasSuccessful": True,
                                       "agentState": {agent: {"isCompleted": True, "wasSuccessful": True}}}})
        raise AssertionError(f"unexpected Kibana call {method} {path}")


class Resp:
    def __init__(self, status, data):
        self.status_code, self._data = status, data

    def json(self):
        return self._data


@pytest.fixture
def conn(monkeypatch):
    c = db.get_connection()
    if not c.execute("SELECT to_regclass('public.alerts') AS t").fetchone()["t"]:
        c.execute(INIT_SQL.read_text())
    with c.transaction():
        appsettings.ensure_schema(c.execute)
    db.ensure_schema(c)
    for t in ("isolation_actions", "isolation_hosts", "isolation_sync", "isolation_checked", "investigation_steps",
              "triage_results", "notifications", "alert_occurrences", "alerts"):
        c.execute(f"DELETE FROM {t}")
    licensing.set_tier("pro")
    overlay = {appsettings.FLEETS_KEY: json.dumps([{"id": "cloud", "name": "Elastic Cloud",
                                                    "kibana_url": "https://cloud.kb.example", "siems": ["hq"]}]),
               appsettings.fleet_secret_name("cloud"): "iso-key",
               appsettings.ISOLATION_RULES_KEY: json.dumps([RANSOM, TP]),
               "ISOLATION_MODE": "on", "ISOLATION_PROTECTED_HOSTS": "dc-*", "ISOLATION_MAX_PER_HOUR": "3",
               "ISOLATION_NOTIFY": "false"}
    monkeypatch.setattr(appsettings, "OVERLAY", overlay)
    kibana = FakeKibana([("a1", "ws-17", False), ("a2", "ws-18.corp.local", False), ("a3", "dc-01", False),
                         ("a4", "twin", False), ("a5", "twin", False)] + [(f"b{i}", f"pc-{i}", False) for i in range(6)])
    monkeypatch.setattr(isolation.requests, "request", kibana)
    c.kibana = kibana
    yield c
    c.close()


def alert(c, aid, host, rule="Ransomware - Detected - Elastic Defend", severity="critical", agent=None, siem="hq",
          age=timedelta(minutes=1)):
    c.execute("""INSERT INTO alerts (alert_id, timestamp, status, siem, elastic_id, rule_name, host_name, severity,
                                     agent_id)
                 VALUES (%s, %s, 'new', %s, %s, %s, %s, %s, %s)""",
              (aid, datetime.now(timezone.utc) - age, siem, aid, rule, host, severity, agent))


def verdict(c, aid, v="True Positive", confidence=90):
    c.execute("""INSERT INTO triage_results (alert_id, verdict, confidence, response) VALUES (%s, %s, %s, '{}')""",
              (aid, v, confidence))


def actions(c):
    return c.execute("SELECT * FROM isolation_actions ORDER BY id").fetchall()


def test_rule_matching():
    a = {"siem": "hq", "rule_name": "Ransomware - Detected - Elastic Defend", "host_name": "ws-1",
         "severity": "critical", "inserted_at": datetime.now(timezone.utc)}
    assert isolation.rule_matches(RANSOM, a, "arrival")
    assert not isolation.rule_matches(RANSOM, a, "verdict")
    assert not isolation.rule_matches(RANSOM, {**a, "severity": "medium"}, "arrival")
    assert not isolation.rule_matches(RANSOM, {**a, "rule_name": "Other"}, "arrival")
    assert not isolation.rule_matches({**RANSOM, "enabled": False}, a, "arrival")
    assert not isolation.rule_matches({**RANSOM, "siems": ["branch"]}, a, "arrival")
    assert not isolation.rule_matches({**RANSOM, "hosts": ["srv-*"]}, a, "arrival")
    assert not isolation.rule_matches(RANSOM, {**a, "inserted_at": datetime(2026, 1, 1, tzinfo=timezone.utc)},
                                      "arrival")                       # collected before the rule was saved
    v = {**a, "verdict": "True Positive", "confidence": 85}
    assert isolation.rule_matches(TP, v, "verdict")
    assert not isolation.rule_matches(TP, {**v, "confidence": 70}, "verdict")
    assert not isolation.rule_matches(TP, {**v, "verdict": "Needs Human Review"}, "verdict")
    assert isolation.host_matches("DC-01.corp.local", ["dc-*"])
    assert not isolation.host_matches("ws-dc", ["dc-*"])


def test_arrival_rule_isolates_and_the_machine_confirms(conn):
    alert(conn, "hq:1", "ws-17", agent="a1")
    alert(conn, "hq:2", "ws-17", rule="Something else")
    assert isolation.apply_rules(conn) == 1
    assert isolation.run_queued(conn, isolation.fleets()) == 1
    a = actions(conn)
    assert len(a) == 1 and a[0]["status"] == "sent" and a[0]["agent_id"] == "a1" and a[0]["rule_name"] == "Ransomware"
    sent = [c for c in conn.kibana.calls if c[1] == "/api/endpoint/action/isolate"]
    assert sent[0][2]["endpoint_ids"] == ["a1"] and "Ransomware" in sent[0][2]["comment"]
    isolation.check_sent(conn, isolation.fleets())
    assert actions(conn)[0]["status"] == "done"
    host = conn.execute("SELECT isolated FROM isolation_hosts WHERE agent_id = 'a1'").fetchone()
    assert host["isolated"]
    # a second matching alert on the same machine does nothing; the same alert is never checked twice
    alert(conn, "hq:3", "ws-17", agent="a1")
    assert isolation.apply_rules(conn) == 0 and len(actions(conn)) == 1


def test_found_by_name_when_the_agent_id_is_missing(conn):
    alert(conn, "hq:1", "ws-18")                  # short name; Fleet knows ws-18.corp.local
    assert isolation.apply_rules(conn) == 1
    assert actions(conn)[0]["agent_id"] == "a2"


def test_verdict_rule_waits_for_the_verdict(conn):
    alert(conn, "hq:1", "ws-17", rule="Suspicious PowerShell", severity="medium")
    assert isolation.apply_rules(conn) == 0
    verdict(conn, "hq:1", confidence=60)
    assert isolation.apply_rules(conn) == 0           # not sure enough
    alert(conn, "hq:2", "ws-17", rule="Suspicious PowerShell", severity="medium")
    verdict(conn, "hq:2", confidence=95)
    assert isolation.apply_rules(conn) == 1 and actions(conn)[0]["alert_id"] == "hq:2"


def test_safety_never_list_unknown_twins_old_alerts_and_other_siems(conn):
    alert(conn, "hq:1", "dc-01")
    alert(conn, "hq:2", "twin")
    alert(conn, "hq:3", "nowhere")
    alert(conn, "hq:4", "ws-17", age=timedelta(days=2))
    alert(conn, "branch:5", "ws-17", siem="branch")
    assert isolation.apply_rules(conn) == 0
    got = {a["alert_id"]: a for a in actions(conn)}
    assert got["hq:1"]["status"] == "skipped" and "never isolate" in got["hq:1"]["detail"]
    assert got["hq:2"]["status"] == "skipped" and "not sure which one" in got["hq:2"]["detail"]
    assert got["hq:3"]["status"] == "skipped" and "no machine" in got["hq:3"]["detail"]
    assert "hq:4" not in got                                       # too old: ignored
    assert "No Fleet connection" in got["branch:5"]["detail"]
    assert not [c for c in conn.kibana.calls if c[0] == "POST"]


def test_at_most_n_per_hour(conn):
    for i in range(5):
        alert(conn, f"hq:{i}", f"pc-{i}")
    assert isolation.apply_rules(conn) == 3
    statuses = [a["status"] for a in actions(conn)]
    assert statuses.count("queued") == 3 and statuses.count("skipped") == 2
    assert "limit of 3" in actions(conn)[-1]["detail"]


def test_practice_mode_isolates_nothing(conn):
    appsettings.OVERLAY["ISOLATION_MODE"] = "practice"
    alert(conn, "hq:1", "ws-17")
    assert isolation.apply_rules(conn) == 1
    assert actions(conn)[0]["status"] == "practice"
    isolation.run_queued(conn, isolation.fleets())
    assert not [c for c in conn.kibana.calls if c[0] == "POST"]
    alert(conn, "hq:2", "ws-17")                       # the same machine is not listed again the same day
    assert isolation.apply_rules(conn) == 0


def test_off_and_community_edition_do_nothing(conn):
    alert(conn, "hq:1", "ws-17")
    appsettings.OVERLAY["ISOLATION_MODE"] = "off"
    assert isolation.apply_rules(conn) == 0
    appsettings.OVERLAY["ISOLATION_MODE"] = "on"
    licensing.set_tier("community")
    assert isolation.apply_rules(conn) == 0 and actions(conn) == []
    licensing.set_tier("msp")


def test_release_from_the_page_works_in_every_edition(conn):
    licensing.set_tier("community")
    isolation.sync(conn, isolation.fleets()[0])
    conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, action, source, requested_by, comment)
                    VALUES ('cloud', 'a1', 'ws-17', 'release', 'person', 'ana', 'Cleaned')""")
    assert isolation.tick(conn, now_mono=1e9)
    calls = [c for c in conn.kibana.calls if c[1] == "/api/endpoint/action/unisolate"]
    assert calls and calls[0][2]["endpoint_ids"] == ["a1"] and "Released in Ardea by ana: Cleaned" in calls[0][2]["comment"]
    licensing.set_tier("msp")


def test_kibana_refusal_is_recorded_without_secrets(conn):
    conn.kibana.status = 403
    conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, action, source, requested_by)
                    VALUES ('cloud', 'a1', 'ws-17', 'release', 'person', 'ana')""")
    isolation.run_queued(conn, isolation.fleets())
    a = actions(conn)[0]
    assert a["status"] == "failed" and "Host isolation: All" in a["detail"] and "iso-key" not in a["detail"]
    assert isolation.sync(conn, isolation.fleets()[0]) == 0
    s = conn.execute("SELECT ok, detail FROM isolation_sync").fetchone()
    assert s["ok"] is False and "Endpoint list: Read" in s["detail"]


def test_sync_reads_machines_and_isolation_state(conn):
    conn.kibana.machines = [("a1", "WS-17", True), ("a2", "ws-18", False)]
    assert isolation.sync(conn, isolation.fleets()[0]) == 2
    rows = {r["agent_id"]: r for r in conn.execute("SELECT * FROM isolation_hosts").fetchall()}
    assert rows["a1"]["isolated"] and rows["a1"]["host_name"] == "ws-17" and rows["a1"]["ip"] == "10.0.0.5"
    assert not rows["a2"]["isolated"]
    ok, detail = isolation.test("cloud")
    assert ok and "2 machines" in detail


def test_only_four_kibana_calls_are_possible():
    fleet = isolation.Fleet(id="x", name="X", kibana_url="https://k.example", api_key="k")
    for method, path in (("DELETE", "/api/endpoint/metadata"), ("POST", "/api/fleet/agents/x/unenroll"),
                         ("GET", "/api/endpoint/action/../../x"), ("POST", "/api/endpoint/action/execute")):
        with pytest.raises(isolation.IsolationError):
            isolation._call(fleet, method, path)


def test_space_goes_into_the_address(conn):
    appsettings.OVERLAY[appsettings.FLEETS_KEY] = json.dumps([{"id": "cloud", "name": "C", "space": "soc",
                                                               "kibana_url": "https://cloud.kb.example"}])
    isolation.sync(conn, isolation.fleets()[0])
    assert conn.kibana.calls[0][1].startswith("/s/soc/api/endpoint/metadata")


def test_the_team_hears_once_per_machine_and_reason(conn, monkeypatch):
    told = []
    monkeypatch.setattr(isolation, "_tell_team", lambda row: told.append(row["host_name"]))
    for i in range(4):
        alert(conn, f"hq:{i}", "dc-01")
    isolation.apply_rules(conn)
    assert told == ["dc-01"] and len(actions(conn)) == 4
