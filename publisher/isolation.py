"""The Isolated machines page: every machine Elastic Defend has isolated (by an Ardea rule, by a person in Ardea,
or directly in Elastic), with a Release button, and a history of isolations. Every edition.

The publisher cannot open the Kibana API keys, so it never talks to Elastic: it shows the list the worker read
(isolation_hosts) and queues isolate / release requests (isolation_actions) that the worker sends.
"""
import json
import re

from flask import Blueprint, abort, g, jsonify, redirect, render_template, request

import appsettings as A
import auth
import editions
from db import get_connection

bp = Blueprint("isolation", __name__)
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
ACTIVE = ("queued", "sending", "sent")
_schema = {"ok": False}


def _connect():
    conn = get_connection()
    if not _schema["ok"]:
        with conn.transaction():
            A.ensure_schema(conn.execute)
        _schema["ok"] = True
    return conn


def _fleets(conn) -> list[dict]:
    row = conn.execute("SELECT value FROM app_settings WHERE name = %s AND NOT secret", (A.FLEETS_KEY,)).fetchone()
    try:
        items = json.loads(row["value"]) if row else []
    except ValueError:
        items = []
    return [f for f in items if isinstance(f, dict) and A.SIEM_ID_RE.match(str(f.get("id", "")))]


def visible_fleets(user, fleets) -> list[dict]:
    """A user limited to some SIEMs sees a Fleet connection only if every SIEM it manages is theirs: a Fleet
    shared by several customers would otherwise show one customer the other's machines."""
    if user["role"] == "admin" or user.get("siem_access") is None:
        return fleets
    return [f for f in fleets if f.get("siems") and all(auth.can_see_siem(user, s) for s in f["siems"])]


def _can_act() -> bool:
    return g.user["role"] in auth.FEEDBACK_ROLES


def _comment(form) -> str:
    text = (form.get("comment") or "").strip()[:300]
    return CTRL_RE.sub(" ", text)


def page_data(conn, user) -> dict:
    fleets = _fleets(conn)
    visible = visible_fleets(user, fleets)
    ids = [f["id"] for f in visible]
    names = {f["id"]: f.get("name") or f["id"] for f in fleets}
    isolated = conn.execute("""
        SELECT h.*, a.source, a.rule_name, a.requested_by, a.alert_id, a.created_at AS isolated_at,
               r.status AS release_status, r.requested_by AS released_by
        FROM isolation_hosts h
        LEFT JOIN LATERAL (SELECT * FROM isolation_actions x WHERE x.fleet = h.fleet AND x.agent_id = h.agent_id
                           AND x.action = 'isolate' AND x.status IN ('sent', 'done')
                           ORDER BY x.id DESC LIMIT 1) a ON TRUE
        LEFT JOIN LATERAL (SELECT * FROM isolation_actions y WHERE y.fleet = h.fleet AND y.agent_id = h.agent_id
                           AND y.action = 'release' AND y.status IN ('queued', 'sending', 'sent')
                           ORDER BY y.id DESC LIMIT 1) r ON TRUE
        WHERE h.fleet = ANY(%s) AND h.isolated
        ORDER BY a.created_at DESC NULLS LAST, h.host_name""", (ids,)).fetchall()
    shown = {(r["fleet"], r["agent_id"]) for r in isolated}
    pending = [r for r in conn.execute("""
        SELECT * FROM isolation_actions WHERE action = 'isolate' AND status = ANY(%s) AND fleet = ANY(%s)
        ORDER BY id DESC""", (list(ACTIVE), ids)).fetchall() if (r["fleet"], r["agent_id"]) not in shown]
    if user["role"] == "admin" or user.get("siem_access") is None:
        history = conn.execute("SELECT * FROM isolation_actions ORDER BY id DESC LIMIT 100").fetchall()
    else:
        history = conn.execute("""SELECT * FROM isolation_actions WHERE fleet = ANY(%s) OR siem = ANY(%s)
                                  ORDER BY id DESC LIMIT 100""", (ids, list(user["siem_access"]))).fetchall()
    sync = {r["fleet"]: r for r in conn.execute("SELECT * FROM isolation_sync WHERE fleet = ANY(%s)", (ids,)).fetchall()}
    machines = conn.execute("""SELECT fleet, agent_id, host_name, isolated FROM isolation_hosts WHERE fleet = ANY(%s)
                               AND NOT isolated ORDER BY host_name LIMIT 5000""", (ids,)).fetchall()
    return {"fleets": visible, "fleet_names": names, "isolated": isolated, "pending": pending, "history": history,
            "sync": sync, "machines": machines, "any_fleets": bool(fleets)}


@bp.get("/isolated")
def isolated_page():
    with _connect() as conn:
        data = page_data(conn, g.user)
    return render_template("isolated.html", **data, can_act=_can_act(), can_rules=editions.has("isolation"),
                           done=request.args.get("done", "")[:20], error=request.args.get("error", "")[:300])


def _machine(conn, fleet_id: str, agent_id: str):
    fleets = visible_fleets(g.user, _fleets(conn))
    if not any(f["id"] == fleet_id for f in fleets):
        abort(404)
    row = conn.execute("SELECT * FROM isolation_hosts WHERE fleet = %s AND agent_id = %s",
                       (fleet_id, agent_id)).fetchone()
    if row is None:
        abort(404)
    return row


def _queue(action: str, fleet_id: str, agent_id: str, comment: str):
    if not _can_act():
        abort(403)
    with _connect() as conn:
        machine = _machine(conn, fleet_id, agent_id)
        busy = conn.execute("""SELECT action FROM isolation_actions WHERE fleet = %s AND agent_id = %s
                               AND status = ANY(%s) LIMIT 1""", (fleet_id, agent_id, list(ACTIVE))).fetchone()
        if busy:
            return redirect("/isolated?error=Something+is+already+on+its+way+for+that+machine.+Wait+a+minute.",
                            code=303)
        conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, action, source, comment, requested_by)
                        VALUES (%s, %s, %s, %s, 'person', %s, %s)""",
                     (fleet_id, agent_id, machine["host_name"], action, comment or None, g.user["username"]))
    auth.audit(g.user["username"], f"machine_{action}", target=machine["host_name"] or agent_id, detail=comment)
    return redirect(f"/isolated?done={action}", code=303)


@bp.post("/isolated/release")
def release():
    return _queue("release", (request.form.get("fleet") or "")[:32], (request.form.get("agent_id") or "")[:100],
                  _comment(request.form))


@bp.post("/isolated/isolate")
def isolate():
    if not _can_act():
        abort(403)
    comment = _comment(request.form)
    if not comment:
        return redirect("/isolated?error=Write+why+you+isolate+the+machine.", code=303)
    host = (request.form.get("host") or "").strip().lower()[:255]
    with _connect() as conn:
        fleets = [f["id"] for f in visible_fleets(g.user, _fleets(conn))]
        rows = conn.execute("""SELECT fleet, agent_id FROM isolation_hosts WHERE fleet = ANY(%s)
                               AND (host_name = %s OR agent_id = %s)""", (fleets, host, host)).fetchall() if host else []
    if len(rows) != 1:
        msg = "No+machine+with+that+name." if not rows else "Several+machines+have+that+name:+use+its+agent+ID."
        return redirect(f"/isolated?error={msg}", code=303)
    return _queue("isolate", rows[0]["fleet"], rows[0]["agent_id"], comment)


def can_isolate_from_alerts(user) -> bool:
    """Show "Isolate this machine" on alerts: analysts and admins, once a Fleet connection they can see exists."""
    if user["role"] not in auth.FEEDBACK_ROLES:
        return False
    try:
        with _connect() as conn:
            return bool(visible_fleets(user, _fleets(conn)))
    except Exception:
        return False


def _short(name):
    return (name or "").strip().lower().split(".")[0]


def machine_for_alert(conn, fleets, alert) -> tuple[dict | None, str]:
    """The machine an alert is about, in the Fleet connection that manages its SIEM: by the alert's agent id,
    else by its host name (full or short). Two machines with the same name are never guessed."""
    fleet = next((f for f in fleets if alert["siem"] and alert["siem"] in (f.get("siems") or [])), None)
    if fleet is None:
        return None, "No Fleet connection manages this SIEM's machines (Settings → SIEMs → Isolate machines)."
    if alert.get("agent_id"):
        row = conn.execute("""SELECT * FROM isolation_hosts WHERE fleet = %s AND (agent_id = %s OR other_id = %s)
                              LIMIT 1""", (fleet["id"], alert["agent_id"], alert["agent_id"])).fetchone()
        if row:
            return row, ""
    host = (alert.get("host_name") or "").strip().lower()
    if not host:
        return None, "This alert names no machine."
    names = sorted({host, _short(host)})
    rows = conn.execute("""SELECT * FROM isolation_hosts WHERE fleet = %s
                           AND (host_name = ANY(%s) OR split_part(host_name, '.', 1) = ANY(%s))""",
                        (fleet["id"], names, names)).fetchall()
    if not rows:
        return None, f"{fleet.get('name') or fleet['id']} has no machine with Elastic Defend called {host}."
    if len({r["agent_id"] for r in rows}) > 1:
        return None, f"Several machines are called {host}: isolate it on the Isolated machines page by its agent ID."
    return rows[0], ""


def _alert_machine(conn, alert_id: str):
    """(machine row or None, problem) for the machine an alert is about, as this user may see it."""
    alert = conn.execute("SELECT alert_id, siem, host_name, agent_id FROM alerts WHERE alert_id = %s",
                         (alert_id,)).fetchone()
    if alert is None:
        abort(404)
    alert = dict(alert)
    if alert["siem"] is None:
        first = conn.execute("SELECT id FROM siems ORDER BY position, id LIMIT 1").fetchone()
        alert["siem"] = first["id"] if first else None
    machine, problem = machine_for_alert(conn, visible_fleets(g.user, _fleets(conn)), alert)
    return machine, problem, alert


def _on_its_way(conn, machine):
    row = conn.execute("""SELECT action FROM isolation_actions WHERE fleet = %s AND agent_id = %s AND status = ANY(%s)
                          ORDER BY id DESC LIMIT 1""", (machine["fleet"], machine["agent_id"], list(ACTIVE))).fetchone()
    return row["action"] if row else None


def machine_state(alert_id: str):
    """GET /api/alerts/<id>/machine: which button the alert shows. state is isolated, not_isolated,
    isolating, releasing or unknown (no Fleet connection or machine found; problem says why)."""
    if not _can_act():
        abort(403)
    with _connect() as conn:
        machine, problem, _ = _alert_machine(conn, alert_id)
        if machine is None:
            return jsonify(state="unknown", problem=problem)
        busy = _on_its_way(conn, machine)
    name = machine["host_name"] or machine["agent_id"]
    if busy:
        return jsonify(state="isolating" if busy == "isolate" else "releasing", host=name)
    return jsonify(state="isolated" if machine["isolated"] else "not_isolated", host=name)


def act_from_alert(alert_id: str, action: str, comment: str):
    """POST /api/alerts/<id>/isolate or /release (the alert's access was checked by the caller)."""
    if not _can_act():
        abort(403)
    if action == "isolate" and not comment:
        return jsonify(error="Write why you isolate the machine."), 400
    with _connect() as conn:
        machine, problem, alert = _alert_machine(conn, alert_id)
        if machine is None:
            return jsonify(error=problem), 409
        name = machine["host_name"] or machine["agent_id"]
        if action == "isolate" and machine["isolated"]:
            return jsonify(error=f"{name} is already isolated."), 409
        if action == "release" and not machine["isolated"]:
            return jsonify(error=f"{name} is not isolated."), 409
        if _on_its_way(conn, machine):
            return jsonify(error=f"Something is already on its way for {name}. Wait a minute."), 409
        conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, siem, action, source, alert_id,
                                                       comment, requested_by)
                        VALUES (%s, %s, %s, %s, %s, 'person', %s, %s, %s)""",
                     (machine["fleet"], machine["agent_id"], machine["host_name"], alert["siem"], action, alert_id,
                      comment or None, g.user["username"]))
    auth.audit(g.user["username"], f"machine_{action}", target=name, detail=f"{alert_id[:120]}: {comment}")
    return jsonify(ok=True, host=name)


@bp.get("/api/alerts/<alert_id>/machine")
def alert_machine(alert_id):
    import app as main
    main.require_alert_access(alert_id)
    return machine_state(alert_id)


@bp.post("/api/alerts/<alert_id>/isolate")
def alert_isolate(alert_id):
    import app as main
    main.require_alert_access(alert_id)
    return act_from_alert(alert_id, "isolate", _comment(request.get_json(silent=True) or {}))


@bp.post("/api/alerts/<alert_id>/release")
def alert_release(alert_id):
    import app as main
    main.require_alert_access(alert_id)
    return act_from_alert(alert_id, "release", _comment(request.get_json(silent=True) or {}))


@bp.post("/isolated/refresh")
def refresh():
    with _connect() as conn:
        for f in visible_fleets(g.user, _fleets(conn)):
            conn.execute("""INSERT INTO isolation_sync (fleet, requested_at) VALUES (%s, NOW())
                            ON CONFLICT (fleet) DO UPDATE SET requested_at = NOW()""", (f["id"],))
    return redirect("/isolated?done=refresh", code=303)
