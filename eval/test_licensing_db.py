"""The licence check state machine against a real Postgres (the licence server is faked).

Needs an EMPTY throwaway database whose name ends in '_test' (POSTGRES_* like publisher/tests).
"""
import base64
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

if not os.environ.get("POSTGRES_DB", "").endswith("_test"):
    pytest.skip("set POSTGRES_DB to an empty database ending in _test", allow_module_level=True)

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import appsettings  # noqa: E402
import db  # noqa: E402
import licensing  # noqa: E402
import packs  # noqa: E402

KEY = Ed25519PrivateKey.generate()
PUBLIC = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw)).decode()


def polar_key(status="granted", benefit="ben-pro"):
    return {"organization_id": "org-ardea", "status": status, "benefit_id": benefit, "expires_at": None,
            "customer": {"name": "Acme", "email": "it@acme.example"}}


class FakeServer:
    def __init__(self):
        self.calls, self.mode = [], "ok"

    def __call__(self, path, data):
        self.calls.append((path.rsplit("/", 1)[-1], dict(data)))
        if self.mode == "down":
            raise licensing.LicenseUnreachable("licence server not reachable (ConnectTimeout)")
        if self.mode == "expired":
            return 200, polar_key(status="revoked")
        if path.endswith("/activate"):
            return 200, {"id": "act-1", "license_key": polar_key()}
        return 200, polar_key()


@pytest.fixture
def conn(monkeypatch, tmp_path):
    monkeypatch.setattr(licensing, "EDITION", {"release_public_key": PUBLIC,
                                               "polar": {"organization_id": "org-ardea", "benefits": {"ben-pro": "pro"}}})
    monkeypatch.setattr(licensing, "OFFLINE_FILE", tmp_path / "ardea.license")
    monkeypatch.delenv("ARDEA_TRIAL", raising=False)
    server = FakeServer()
    monkeypatch.setattr(licensing, "_call", server)
    c = db.get_connection()
    c.execute("DROP TABLE IF EXISTS license_state")
    licensing.ensure_schema(c)
    appsettings.ensure_schema(c.execute)
    c.server = server
    yield c
    c.execute("DROP TABLE IF EXISTS license_state")
    licensing.ensure_schema(c)
    c.close()


def row(c):
    return c.execute("SELECT * FROM license_state").fetchone()


def test_no_key_and_no_trial_is_community(conn, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    monkeypatch.setenv("ARDEA_TRIAL", "off")
    r = licensing.refresh(conn)
    assert licensing.effective_tier(r) == "community" and licensing.tier() == "community"
    assert r["trial_ends_at"] is None and conn.server.calls == []


# --------------------------------------------------------------------------- the free 30-day Pro trial
@pytest.fixture
def verdict(conn):
    """Adds the installation's first verdict."""
    def add():
        conn.execute("INSERT INTO alerts (alert_id, timestamp, status) VALUES ('trial-1', NOW(), 'done') ON CONFLICT DO NOTHING")
        conn.execute("INSERT INTO triage_results (alert_id, verdict) VALUES ('trial-1', 'Benign Positive')")
    conn.execute("DELETE FROM triage_results")
    yield add
    conn.execute("DELETE FROM triage_results WHERE alert_id = 'trial-1'")
    conn.execute("DELETE FROM alerts WHERE alert_id = 'trial-1'")


def days(r):
    return (r["valid_until"] - datetime.now(timezone.utc)) / timedelta(days=1)


def test_trial_clock_starts_with_the_first_verdict(conn, verdict, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    r = licensing.refresh(conn)
    assert licensing.tier() == "pro" and r["source"] == "trial" and r["trial_ends_at"] is None
    assert 29.9 < days(r) <= 30
    verdict()
    r = licensing.refresh(conn)
    ends = r["trial_ends_at"]
    assert ends and 29.9 < days(r) <= 30
    conn.execute("UPDATE license_state SET trial_ends_at = trial_ends_at - interval '10 days'")
    r = licensing.refresh(conn)                       # the end does not move once the clock runs
    assert r["trial_ends_at"] == r["valid_until"] == ends - timedelta(days=10)
    assert conn.server.calls == []                    # nobody is asked and nothing is sent


def test_trial_is_pro_without_the_playbook_pack_and_never_msp(conn, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    licensing.refresh(conn)
    assert licensing.has("incidents") and licensing.has("notifications") and licensing.has("isolation")
    assert not licensing.has("playbook_pack") and not licensing.has("multi_siem")
    ok, detail = packs.install_latest(conn, "test")
    assert not ok and "with a licence (this installation runs the free Pro trial)" in detail


def test_after_the_trial_it_is_community_for_good(conn, verdict, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    verdict()
    licensing.refresh(conn)
    conn.execute("UPDATE license_state SET trial_ends_at = NOW() - interval '1 second', valid_until = NOW() - interval '1 second'")
    for _ in range(2):
        r = licensing.refresh(conn)
        assert licensing.tier() == "community" and r["valid_until"] is None and not licensing.has("incidents")


def test_a_licence_ends_the_trial_and_no_trial_follows_it(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-1")
    r = licensing.refresh(conn)
    assert licensing.tier() == "pro" and r["source"] == "key" and r["trial_notice"] == 0
    monkeypatch.delenv("ARDEA_LICENSE_KEY")
    licensing.refresh(conn)
    assert licensing.tier() == "community"


def test_a_mistyped_key_does_not_cost_the_trial(conn, verdict, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    verdict()
    licensing.refresh(conn)
    conn.server.mode = "expired"
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-TYPO")
    r = licensing.refresh(conn)
    assert licensing.tier() == "pro" and r["source"] == "trial" and r["last_error"]
    conn.server.mode = "ok"
    r = licensing.refresh(conn, force=True)
    assert r["source"] == "key" and licensing.tier() == "pro" and r["last_error"] is None


def test_a_mistyped_key_before_the_first_verdict_does_not_cost_the_trial(conn, verdict, monkeypatch):
    conn.server.mode = "expired"
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-TYPO")
    for _ in range(3):                                # the key is not checked again each time
        r = licensing.refresh(conn)
        assert licensing.tier() == "pro" and r["source"] == "trial" and r["trial_ends_at"] is None and r["last_error"]
    monkeypatch.delenv("ARDEA_LICENSE_KEY")
    verdict()
    r = licensing.refresh(conn)
    assert licensing.tier() == "pro" and 29.9 < days(r) <= 30 and r["trial_ends_at"] and r["trial_notice"] is None


def test_switching_the_trial_off_works_with_a_mistyped_key_too(conn, monkeypatch):
    conn.server.mode = "expired"
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-TYPO")
    licensing.refresh(conn)
    monkeypatch.setenv("ARDEA_TRIAL", "off")
    r = licensing.refresh(conn)
    assert licensing.tier() == "community" and r["last_error"]
    monkeypatch.setenv("ARDEA_TRIAL", "on")
    licensing.refresh(conn)
    assert licensing.tier() == "pro"


def test_the_team_hears_7_days_and_1_day_before_the_end(conn, verdict, monkeypatch):
    monkeypatch.delenv("ARDEA_LICENSE_KEY", raising=False)
    monkeypatch.setenv("NOTIFY_CHANNELS", "smtp")
    sent = []

    def send(kind, title, body, link, urgent):
        sent.append((title, body))
        return [("smtp", None)]
    verdict()
    licensing.refresh(conn)
    assert licensing.tell_trial_end(conn, send) is None                       # 30 days left
    for left, title in (("6 days", "in 7 days"), ("20 hours", "tomorrow")):
        conn.execute(f"UPDATE license_state SET trial_ends_at = NOW() + interval '{left}'")
        assert licensing.tell_trial_end(conn, send) and licensing.tell_trial_end(conn, send) is None
        assert title in sent[-1][0] and "messages about real attacks" in sent[-1][1] and "no data is deleted" in sent[-1][1]
    assert len(sent) == 2 and "single sign-on" not in sent[-1][1]
    conn.execute("CREATE TABLE auth_events (event TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())")
    conn.execute("INSERT INTO auth_events (event) VALUES ('sso_login')")
    assert any(use.startswith("single sign-on") for use in licensing.trial_uses(conn))
    conn.execute("DROP TABLE auth_events")
    monkeypatch.setenv("NOTIFY_CHANNELS", "")
    conn.execute("UPDATE license_state SET trial_notice = NULL")
    assert licensing.tell_trial_end(conn, send) is None                       # nowhere to send it


def test_activate_then_daily_validate(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-1")
    r = licensing.refresh(conn)
    assert licensing.effective_tier(r) == "pro" and licensing.tier() == "pro"
    assert conn.server.calls[0][0] == "activate" and conn.server.calls[0][1]["label"].startswith("Ardea ")
    assert r["instance_id"] == "act-1" and r["customer"] == "Acme" and r["last_error"] is None
    assert timedelta(days=29) < r["valid_until"] - datetime.now(timezone.utc) <= timedelta(days=30)
    licensing.refresh(conn)                                     # not due yet: no call
    assert len(conn.server.calls) == 1
    licensing.refresh(conn, force=True)
    assert conn.server.calls[-1] == ("validate", {"key": "KEY-1", "organization_id": "org-ardea",
                                                  "activation_id": "act-1"})


def test_server_down_keeps_the_last_good_result(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-1")
    good = licensing.refresh(conn)
    conn.server.mode = "down"
    r = licensing.refresh(conn, force=True)
    assert licensing.effective_tier(r) == "pro" and r["valid_until"] == good["valid_until"]
    assert "not reachable" in r["last_error"]
    # ... until the 30-day grace runs out
    conn.execute("UPDATE license_state SET valid_until = NOW() - interval '1 second'")
    licensing.refresh(conn, force=True)
    assert licensing.tier() == "community"


def test_ended_licence_keeps_features_72_hours_then_stops(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-1")
    licensing.refresh(conn)
    conn.server.mode = "expired"
    r = licensing.refresh(conn, force=True)
    left = r["valid_until"] - datetime.now(timezone.utc)
    assert licensing.effective_tier(r) == "pro" and timedelta(hours=71) < left <= timedelta(hours=72)
    assert r["status"] == "invalid" and "revoked" in r["last_error"]
    r2 = licensing.refresh(conn, force=True)                    # a second "no" never extends the grace
    assert r2["valid_until"] <= r["valid_until"]


def test_new_key_grants_nothing_until_confirmed(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-1")
    licensing.refresh(conn)
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "KEY-2")
    conn.server.mode = "down"
    r = licensing.refresh(conn)
    assert licensing.effective_tier(r) == "community" and r["status"] == "unverified"
    conn.server.mode = "ok"
    r = licensing.refresh(conn)                                 # failed checks are retried within the hour
    conn.execute("UPDATE license_state SET last_checked_at = NOW() - interval '2 hours'")
    r = licensing.refresh(conn)
    assert licensing.effective_tier(r) == "pro" and conn.server.calls[-1][0] == "activate"


def test_offline_licence_wins(conn, monkeypatch):
    monkeypatch.setenv("ARDEA_LICENSE_KEY", "")
    payload = {"customer": "Air-gapped Ltd", "tier": "msp", "expires": "2030-01-01T00:00:00Z"}
    sig = base64.b64encode(KEY.sign(licensing.signed_message("license", payload))).decode()
    licensing.OFFLINE_FILE.write_text(json.dumps({"payload": payload, "signature": sig}))
    r = licensing.refresh(conn)
    assert licensing.effective_tier(r) == "msp" and r["source"] == "offline" and conn.server.calls == []
