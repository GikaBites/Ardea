"""Editions in the web UI: SSO sign-in (Pro), branding (MSP), the licence panel, and that a missing or
expired licence never weakens security. Same throwaway '_test' database as test_auth.py."""
import os
import re
import sys

import pytest

if not os.environ.get("POSTGRES_DB", "").endswith("_test"):
    pytest.skip("set POSTGRES_DB to an empty database ending in _test", allow_module_level=True)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app as app_module  # noqa: E402
import auth  # noqa: E402
import editions  # noqa: E402
from sqlalchemy import text  # noqa: E402

BASE = "https://localhost"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def set_license(tier, valid_hours=24 * 30):
    with auth.engine.begin() as c:
        c.execute(text("INSERT INTO license_state (id, install_id) VALUES (1, 'test') ON CONFLICT (id) DO NOTHING"))
        c.execute(text("""UPDATE license_state SET tier = :t, source = :s,
                          valid_until = CASE WHEN CAST(:h AS INT) IS NULL THEN NULL ELSE NOW() + make_interval(hours => CAST(:h AS INT)) END
                          WHERE id = 1"""),
                  {"t": tier, "s": "none" if tier == "community" else "key", "h": valid_hours})
    editions.reset_cache()


def user(name, role="analyst"):
    with auth.engine.begin() as c:
        exists = c.execute(text("SELECT 1 FROM users WHERE username = :u"), {"u": name}).first()
    if not exists:
        auth.create_user("test", name, role, None)
    return name


def get(c, path, sso=None, **kw):
    headers = {app_module.SSO_HEADER: sso} if sso else {}
    return c.get(path, base_url=BASE, headers=headers, **kw)


@pytest.fixture(autouse=True)
def _sso_on(monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "SSO_ENABLED", True)
    monkeypatch.setattr(app_module, "BRAND_DIR", str(tmp_path))
    monkeypatch.setenv("ARDEA_BRAND_NAME", "Acme SOC")
    app_module._sso_warned["done"] = False
    yield
    set_license("community", None)


def test_community_ignores_sso_header():
    set_license("community", None)
    user("sso.analyst")
    r = get(app_module.app.test_client(), "/", sso="sso.analyst")
    assert r.status_code == 302 and r.headers["Location"].startswith("/login")


def test_expired_licence_is_community():
    set_license("pro", valid_hours=-1)
    assert editions.edition() == "community"
    r = get(app_module.app.test_client(), "/", sso=user("sso.analyst"))
    assert r.status_code == 302


def test_pro_sso_signs_in_existing_user_without_password_change():
    set_license("pro")
    c = app_module.app.test_client()
    r = get(c, "/", sso="SSO.Analyst")                       # case-insensitive, like the login form
    assert r.status_code == 200
    cookie = r.headers["Set-Cookie"]
    assert cookie.startswith(auth.COOKIE_NAME) and "HttpOnly" in cookie and "Secure" in cookie
    assert get(c, "/api/alerts", sso="sso.analyst").status_code == 200      # no forced password change
    with auth.engine.begin() as conn:
        events = [e for (e,) in conn.execute(text(
            "SELECT event FROM auth_events WHERE actor = 'sso.analyst' ORDER BY id DESC LIMIT 1"))]
    assert events == ["sso_login"]


def test_sso_unknown_invalid_and_disabled_users_are_refused():
    set_license("pro")
    c = app_module.app.test_client()
    r = get(c, "/", sso="nobody.here")
    assert r.status_code == 403 and "no active Ardea account" in r.get_data(as_text=True)
    assert auth.COOKIE_NAME not in r.headers.get("Set-Cookie", "")
    assert get(c, "/", sso="evil@example.com").status_code == 403           # not a valid username
    assert get(c, "/api/alerts", sso="nobody.here").get_json() == {"error": "sso_no_account"}
    name = user("sso.disabled")
    with auth.engine.begin() as conn:
        conn.execute(text("UPDATE users SET disabled = TRUE WHERE username = :u"), {"u": name})
    assert get(c, "/", sso=name).status_code == 403


def test_sso_switches_user_and_never_reuses_the_previous_session():
    set_license("pro")
    c = app_module.app.test_client()
    assert get(c, "/", sso=user("sso.analyst")).status_code == 200
    first = c.get_cookie(auth.COOKIE_NAME).value
    r = get(c, "/", sso=user("sso.viewer", "viewer"))
    assert r.status_code == 200
    assert auth.load_session(first) is None                   # the first user's session was ended
    assert auth.load_session(c.get_cookie(auth.COOKIE_NAME).value)["username"] == "sso.viewer"


def test_sso_session_still_needs_csrf_for_changes():
    set_license("pro")
    c = app_module.app.test_client()
    get(c, "/", sso=user("sso.analyst"))
    r = c.post("/logout", base_url=BASE, headers={"Origin": BASE, app_module.SSO_HEADER: "sso.analyst"})
    assert r.status_code == 403


def test_sso_off_by_default_even_with_licence(monkeypatch):
    set_license("msp")
    monkeypatch.setattr(app_module, "SSO_ENABLED", False)
    r = get(app_module.app.test_client(), "/", sso=user("sso.analyst"))
    assert r.status_code == 302


def test_branding_needs_msp(tmp_path):
    (tmp_path / "logo.png").write_bytes(PNG)
    set_license("pro")
    c = app_module.app.test_client()
    assert get(c, "/branding/logo").status_code == 404
    html = get(c, "/login").get_data(as_text=True)
    assert "<title>Sign in · Ardea</title>" in html and "Acme SOC" not in html

    set_license("msp")
    r = get(c, "/branding/logo")
    assert r.status_code == 200 and r.mimetype == "image/png"
    html = get(c, "/login").get_data(as_text=True)
    assert "<title>Sign in · Acme SOC</title>" in html and 'src="/branding/logo"' in html


def test_branding_rejects_svg_and_fake_images(tmp_path):
    set_license("msp")
    (tmp_path / "logo.png").write_bytes(b"<svg onload=alert(1)>")                # not really a PNG
    assert get(app_module.app.test_client(), "/branding/logo").status_code == 404
    (tmp_path / "logo.svg").write_bytes(b"<svg/>")
    assert get(app_module.app.test_client(), "/branding/logo").status_code == 404


def test_users_page_shows_edition():
    set_license("msp")
    c = app_module.app.test_client()
    get(c, "/", sso=user("sso.admin", "admin"))
    html = get(c, "/admin/users", sso="sso.admin").get_data(as_text=True)
    assert re.search(r"Edition: <span[^>]*>MSP</span>", html)
    assert "Several SIEMs: on" in html
    set_license("community", None)
    html = get(c, "/admin/users").get_data(as_text=True)           # existing session keeps working
    assert re.search(r"Edition: <span[^>]*>Community</span>", html) and "Several SIEMs: off" in html


def set_trial(hours, started=True, notice=None):
    set_license("pro", hours)
    with auth.engine.begin() as c:
        c.execute(text("""UPDATE license_state SET source = 'trial', trial_notice = :n,
                                 trial_ends_at = CASE WHEN :s THEN valid_until END WHERE id = 1"""),
                  {"s": started, "n": notice})
    editions.reset_cache()


@pytest.fixture
def no_trial():
    yield
    with auth.engine.begin() as c:
        c.execute(text("UPDATE license_state SET trial_ends_at = NULL, trial_notice = NULL"))
    editions.reset_cache()


def test_trial_licence_page_shows_the_days_and_what_happens_after(no_trial):
    user("trial.admin", "admin")
    c = app_module.app.test_client()
    set_trial(24 * 22 + 3)
    html = get(c, "/admin/settings/licence", sso="trial.admin").get_data(as_text=True)
    assert "Free trial" in html and "23 days left" in html and "no data is deleted" in html
    assert "You use 0 of 6 Pro features" in html and "Keep Pro for €49 a month" in html
    assert get(c, "/api/status", sso="trial.admin").get_json()["trial"] == 23
    assert get(c, "/incidents", sso="trial.admin").get_data(as_text=True).count("PRO feature") == 0
    assert "not in the free trial" in get(c, "/admin/settings/playbooks", sso="trial.admin").get_data(as_text=True)
    set_trial(24 * 30, started=False)
    html = get(c, "/admin/settings/licence", sso="trial.admin").get_data(as_text=True)
    assert "The clock starts with Ardea" in html
    assert get(c, "/api/status", sso="trial.admin").get_json()["trial"] is None      # nothing to count down yet


def test_only_admins_see_the_trial_countdown(no_trial):
    set_trial(24 * 5)
    assert get(app_module.app.test_client(), "/api/status", sso=user("sso.analyst")).get_json()["trial"] is None


def test_after_the_trial_locked_pages_say_what_comes_back(no_trial):
    with app_module.app.test_request_context():
        set_trial(-1, notice=1)
        assert editions.edition() == "community" and not editions.has("incidents")
        assert editions.trial()["on"] is False
        set_trial(-1, notice=0)                              # a licence was used, there was no trial
        assert editions.trial() is None
    set_trial(24, notice=1)                                  # signed in while single sign-on still works
    c = app_module.app.test_client()
    user("trial.admin", "admin")
    get(c, "/", sso="trial.admin")
    with auth.engine.begin() as conn:
        conn.execute(text("UPDATE license_state SET valid_until = NOW() - interval '1 day', trial_ends_at = NOW() - interval '1 day'"))
    editions.reset_cache()
    html = get(c, "/incidents").get_data(as_text=True)
    assert "You had this until" in html and "Get Ardea Pro for €49 a month" in html


def test_no_trial_no_countdown():
    set_license("pro")
    assert editions.trial() is None and editions.has("playbook_pack")
    set_license("community", None)
    assert editions.trial() is None


def test_per_user_siem_restrictions_survive_a_lapsed_licence():
    """A lapsed licence must never widen what a user can see."""
    set_license("community", None)
    restricted = {"role": "analyst", "siem_access": ["hq"]}
    assert not auth.can_see_siem(restricted, "branch")
    assert auth.can_see_siem(restricted, "hq")


def test_every_feature_has_a_label():
    import editions
    assert set(editions.LABELS) == set(editions.FEATURES)
