"""Isolating machines: Fleet connections and isolation rules on the SIEMs settings page, and the Isolated
machines page (every edition) with Release. Same throwaway '_test' database as test_settings.py."""
import json
import os
import sys

import pytest

if not os.environ.get("POSTGRES_DB", "").endswith("_test"):
    pytest.skip("set POSTGRES_DB to an empty database ending in _test", allow_module_level=True)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import appsettings as A  # noqa: E402
import editions  # noqa: E402
from db import get_connection  # noqa: E402
from test_settings import BASE, PASSWORD, _user, key, login, post, rows  # noqa: E402,F401

FLEET = {"id": "cloud", "name": "Elastic Cloud", "kibana_url": "https://cloud.kb.example", "space": "",
         "api_key": "isolation-key-123456", "confirm_password": PASSWORD}


@pytest.fixture
def clean(key):
    with get_connection() as conn:
        with conn.transaction():
            A.ensure_schema(conn.execute)
        for t in ("isolation_actions", "isolation_hosts", "isolation_sync"):
            conn.execute(f"DELETE FROM {t}")
        conn.execute("DELETE FROM app_settings WHERE name IN (%s, %s, %s) OR name LIKE 'FLEET.%%'",
                     (A.FLEETS_KEY, A.ISOLATION_RULES_KEY, "ISOLATION_MODE"))
        conn.execute("DELETE FROM users WHERE username = 'iso.limited'")
        conn.commit()
    _user("set.viewer", "viewer")
    return key


def _form(c, path, data):
    """POST with repeated fields (checkbox lists)."""
    return c.post(path, base_url=BASE, headers={"Origin": BASE}, data={"csrf_token": c.csrf, **data})


def test_fleet_connection_add_seal_and_change(clean):
    c = login("set.admin")
    r = _form(c, "/admin/settings/isolation/fleets/save", {**FLEET, "siems": ["hq", "lab"]})
    assert r.status_code == 200, r.get_data(as_text=True)
    got = rows()
    item = json.loads(got[A.FLEETS_KEY]["value"])[0]
    assert item == {"id": "cloud", "name": "Elastic Cloud", "kibana_url": "https://cloud.kb.example",
                    "space": "default", "siems": ["hq", "lab"]}
    assert A.unseal(clean, "FLEET.cloud.api_key", got["FLEET.cloud.api_key"]["value"],
                    "https://cloud.kb.example") == "isolation-key-123456"
    html = c.get("/admin/settings/siems", base_url=BASE).get_data(as_text=True)
    assert "Where your machines are managed" in html and 'data-test="fleet:cloud"' in html
    # a SIEM can be managed by one Fleet connection only
    r = _form(c, "/admin/settings/isolation/fleets/save", {**FLEET, "id": "other", "siems": ["hq"]})
    assert r.status_code == 400 and "already managed by Elastic Cloud" in r.get_data(as_text=True)
    # a new Kibana address drops the key, so it is never sent to another address
    r = _form(c, "/admin/settings/isolation/fleets/save", {"fleet_id": "cloud", "name": "Elastic Cloud",
                                                           "kibana_url": "https://elsewhere.example",
                                                           "confirm_password": PASSWORD})
    assert "cleared because the Kibana address changed" in r.get_data(as_text=True)
    assert "FLEET.cloud.api_key" not in rows()
    # the password is needed
    r = _form(c, "/admin/settings/isolation/fleets/save", {**FLEET, "id": "x2", "confirm_password": "wrong"})
    assert r.status_code == 400
    r = _form(c, "/admin/settings/isolation/fleets/cloud/delete", {"confirm_password": PASSWORD})
    assert r.status_code == 200 and json.loads(rows()[A.FLEETS_KEY]["value"]) == []


def test_bad_fleet_values_are_refused(clean):
    c = login("set.admin")
    for bad in ({"kibana_url": "ftp://x"}, {"id": "Bad Id"}, {"space": "a/b"}):
        r = _form(c, "/admin/settings/isolation/fleets/save", {**FLEET, **bad})
        assert r.status_code == 400, bad
    assert A.FLEETS_KEY not in rows()


def test_isolation_rules_are_paid_and_validated(clean, monkeypatch):
    c = login("set.admin")
    monkeypatch.setattr(editions, "has", lambda f: f != "isolation")
    html = c.get("/admin/settings/siems", base_url=BASE).get_data(as_text=True)
    assert "Isolation rules" in html and "With Ardea Pro or MSP" in html
    assert _form(c, "/admin/settings/isolation/rules/save", {"name": "x"}).status_code == 403
    monkeypatch.setattr(editions, "has", lambda f: True)
    # acting on arrival with no rule name and no severity would isolate on every alert: refused
    r = _form(c, "/admin/settings/isolation/rules/save", {"name": "All", "when": "arrival", "min_severity": ""})
    assert r.status_code == 400 and "every alert" in r.get_data(as_text=True)
    r = _form(c, "/admin/settings/isolation/rules/save", {
        "name": "Ransomware", "enabled": "true", "when": "arrival", "min_severity": "high",
        "rule_names": "Ransomware - Detected - Elastic Defend\nMalware*", "hosts": "ws-*"})
    assert r.status_code == 200, r.get_data(as_text=True)
    rule = json.loads(rows()[A.ISOLATION_RULES_KEY]["value"])[0]
    assert rule["when"] == "arrival" and rule["rule_names"] == ["Ransomware - Detected - Elastic Defend", "Malware*"]
    assert rule["hosts"] == ["ws-*"] and rule["min_severity"] == "high" and rule["since"]
    r = _form(c, "/admin/settings/isolation/rules/save", {
        "rule_id": rule["id"], "name": "Ransomware", "when": "verdict", "verdicts": ["True Positive"],
        "min_confidence": "90", "min_severity": ""})
    rule = json.loads(rows()[A.ISOLATION_RULES_KEY]["value"])[0]
    assert rule["when"] == "verdict" and rule["min_confidence"] == 90 and not rule["enabled"]
    # the global settings: practice mode by default, saved through the generic settings form
    r = _form(c, "/admin/settings/isolation", {"ISOLATION_MODE": "on", "ISOLATION_MAX_PER_HOUR": "2",
                                               "ISOLATION_PROTECTED_HOSTS": "dc-*", "ISOLATION_NOTIFY": "true"})
    assert r.status_code == 200 and rows()["ISOLATION_MODE"]["value"] == "on"
    html = c.get("/admin/settings/siems", base_url=BASE).get_data(as_text=True)
    assert "Ardea says True Positive (90% sure or more)" in html
    assert _form(c, f"/admin/settings/isolation/rules/{rule['id']}/delete", {}).status_code == 200
    assert json.loads(rows()[A.ISOLATION_RULES_KEY]["value"]) == []


def _isolated_machine():
    with get_connection() as conn:
        conn.execute("""INSERT INTO app_settings (name, value) VALUES (%s, %s)
                        ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value""",
                     (A.FLEETS_KEY, json.dumps([{"id": "cloud", "name": "Elastic Cloud",
                                                 "kibana_url": "https://cloud.kb.example", "siems": ["hq"]}])))
        conn.execute("""INSERT INTO isolation_hosts (fleet, agent_id, host_name, os, status, isolated)
                        VALUES ('cloud', 'agent-1', 'ws-17', 'Windows', 'healthy', TRUE),
                               ('cloud', 'agent-2', 'ws-18', 'Windows', 'healthy', FALSE)""")
        conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, siem, action, source, rule_name,
                                                       alert_id, status, finished_at)
                        VALUES ('cloud', 'agent-1', 'ws-17', 'hq', 'isolate', 'rule', 'Ransomware', 'hq:abc', 'done',
                                NOW())""")
        conn.commit()


def test_isolated_page_shows_and_releases(clean):
    _isolated_machine()
    with get_connection() as conn:     # isolated in Elastic, not by Ardea
        conn.execute("""INSERT INTO isolation_hosts (fleet, agent_id, host_name, isolated)
                        VALUES ('cloud', 'agent-3', 'srv-9', TRUE)""")
        conn.commit()
    c = login("set.analyst")
    html = c.get("/isolated", base_url=BASE).get_data(as_text=True)
    assert "Isolated now (2)" in html and "ws-17" in html and 'Rule "Ransomware"' in html
    assert "srv-9" in html and "In Elastic, outside" in html
    r = post(c, "/isolated/release", {"fleet": "cloud", "agent_id": "agent-1", "comment": "Cleaned"})
    assert r.status_code == 303
    with get_connection() as conn:
        a = conn.execute("SELECT * FROM isolation_actions WHERE action = 'release'").fetchone()
    assert a["status"] == "queued" and a["requested_by"] == "set.analyst" and a["comment"] == "Cleaned"
    # twice: refused while the first is on its way
    r = post(c, "/isolated/release", {"fleet": "cloud", "agent_id": "agent-1"})
    assert "already+on+its+way" in r.headers["Location"]
    assert "Release on its way" in c.get("/isolated", base_url=BASE).get_data(as_text=True)
    # unknown machine or Fleet: 404
    assert post(c, "/isolated/release", {"fleet": "cloud", "agent_id": "nope"}).status_code == 404
    assert post(c, "/isolated/release", {"fleet": "other", "agent_id": "agent-1"}).status_code == 404


def test_isolate_by_hand_needs_a_reason(clean):
    _isolated_machine()
    c = login("set.analyst")
    r = post(c, "/isolated/isolate", {"host": "ws-18", "comment": ""})
    assert "Write+why" in r.headers["Location"]
    r = post(c, "/isolated/isolate", {"host": "WS-18", "comment": "Suspicious"})
    assert r.headers["Location"].endswith("done=isolate")
    with get_connection() as conn:
        a = conn.execute("SELECT * FROM isolation_actions WHERE source = 'person'").fetchone()
    assert a["agent_id"] == "agent-2" and a["action"] == "isolate"


def test_viewers_see_but_cannot_act(clean):
    _isolated_machine()
    c = login("set.viewer")
    html = c.get("/isolated", base_url=BASE).get_data(as_text=True)
    assert "ws-17" in html and "Release</button>" not in html
    assert post(c, "/isolated/release", {"fleet": "cloud", "agent_id": "agent-1"}).status_code == 403
    assert post(c, "/isolated/isolate", {"host": "ws-18", "comment": "x"}).status_code == 403


def test_users_limited_to_other_siems_do_not_see_the_machines(clean):
    _isolated_machine()
    import auth
    from sqlalchemy import text
    _user("iso.limited", "analyst")
    with auth.engine.begin() as conn:
        conn.execute(text("UPDATE users SET siem_access = ARRAY['branch'] WHERE username = 'iso.limited'"))
    c = login("iso.limited")
    html = c.get("/isolated", base_url=BASE).get_data(as_text=True)
    assert "ws-17" not in html and "cannot see any of the machines" in html
    assert post(c, "/isolated/release", {"fleet": "cloud", "agent_id": "agent-1"}).status_code == 404


def test_page_without_fleet_explains_the_setup(clean):
    c = login("set.admin")
    html = c.get("/isolated", base_url=BASE).get_data(as_text=True)
    assert "does not know where your Elastic Defend agents are managed" in html
    assert 'href="/isolated"' in html                       # in the menu
    assert c.get("/admin/settings/isolation", base_url=BASE).status_code == 302


def _alert(aid, host, siem="hq", agent=None):
    with get_connection() as conn:
        conn.execute("DELETE FROM alerts WHERE alert_id = %s", (aid,))
        conn.execute("""INSERT INTO alerts (alert_id, timestamp, status, siem, rule_name, host_name, agent_id)
                        VALUES (%s, NOW(), 'done', %s, 'Ransomware', %s, %s)""", (aid, siem, host, agent))
        conn.execute("INSERT INTO siems (id, name) VALUES ('hq', 'Head office') ON CONFLICT DO NOTHING")
        conn.commit()


def _json(c, path, data):
    return c.post(path, base_url=BASE, json=data, headers={"Origin": BASE, "X-CSRF-Token": c.csrf})


def test_isolate_button_on_an_alert(clean):
    _isolated_machine()
    _alert("hq:iso1", "ws-18.corp.local")                  # found by the short name
    c = login("set.analyst")
    assert '"canIsolate": true' in c.get("/", base_url=BASE).get_data(as_text=True)
    assert _json(c, "/api/alerts/hq:iso1/isolate", {"comment": ""}).status_code == 400
    r = _json(c, "/api/alerts/hq:iso1/isolate", {"comment": "Ransomware note found"})
    assert r.status_code == 200 and r.get_json()["host"] == "ws-18"
    with get_connection() as conn:
        a = conn.execute("SELECT * FROM isolation_actions WHERE source = 'person'").fetchone()
    assert (a["agent_id"], a["alert_id"], a["siem"], a["requested_by"]) == ("agent-2", "hq:iso1", "hq", "set.analyst")
    r = _json(c, "/api/alerts/hq:iso1/isolate", {"comment": "again"})
    assert r.status_code == 409 and "already on its way" in r.get_json()["error"]
    _alert("hq:iso2", "ws-17")                             # already isolated
    assert "already isolated" in _json(c, "/api/alerts/hq:iso2/isolate", {"comment": "x"}).get_json()["error"]
    _alert("hq:iso3", "nowhere")
    assert "no machine" in _json(c, "/api/alerts/hq:iso3/isolate", {"comment": "x"}).get_json()["error"]
    _alert("br:iso4", "ws-18", siem="branch")              # a SIEM no Fleet connection manages
    assert "No Fleet connection" in _json(c, "/api/alerts/br:iso4/isolate", {"comment": "x"}).get_json()["error"]


def test_isolate_button_hidden_for_viewers_and_without_fleet(clean):
    c = login("set.analyst")
    assert '"canIsolate": false' in c.get("/", base_url=BASE).get_data(as_text=True)
    _isolated_machine()
    _alert("hq:iso5", "ws-18")
    v = login("set.viewer")
    assert '"canIsolate": false' in v.get("/", base_url=BASE).get_data(as_text=True)
    assert _json(v, "/api/alerts/hq:iso5/isolate", {"comment": "x"}).status_code == 403


def test_alert_button_follows_the_machine_and_releases(clean):
    _isolated_machine()                                    # ws-17 isolated, ws-18 not
    c = login("set.analyst")
    _alert("hq:iso6", "ws-17")
    _alert("hq:iso7", "ws-18")
    _alert("hq:iso8", "nowhere")
    assert c.get("/api/alerts/hq:iso6/machine", base_url=BASE).get_json() == {"state": "isolated", "host": "ws-17"}
    assert c.get("/api/alerts/hq:iso7/machine", base_url=BASE).get_json()["state"] == "not_isolated"
    unknown = c.get("/api/alerts/hq:iso8/machine", base_url=BASE).get_json()
    assert unknown["state"] == "unknown" and "no machine" in unknown["problem"]
    assert "not isolated" in _json(c, "/api/alerts/hq:iso7/release", {"comment": ""}).get_json()["error"]
    r = _json(c, "/api/alerts/hq:iso6/release", {"comment": ""})          # a reason is optional to release
    assert r.status_code == 200 and r.get_json()["host"] == "ws-17"
    with get_connection() as conn:
        a = conn.execute("SELECT * FROM isolation_actions WHERE source = 'person'").fetchone()
    assert (a["action"], a["agent_id"], a["alert_id"], a["comment"]) == ("release", "agent-1", "hq:iso6", None)
    assert c.get("/api/alerts/hq:iso6/machine", base_url=BASE).get_json()["state"] == "releasing"
    _json(c, "/api/alerts/hq:iso7/isolate", {"comment": "Ransomware"})
    assert c.get("/api/alerts/hq:iso7/machine", base_url=BASE).get_json()["state"] == "isolating"
    v = login("set.viewer")
    assert v.get("/api/alerts/hq:iso6/machine", base_url=BASE).status_code == 403
    assert _json(v, "/api/alerts/hq:iso6/release", {}).status_code == 403
    assert c.get("/api/alerts/hq:nothere/machine", base_url=BASE).status_code == 404
