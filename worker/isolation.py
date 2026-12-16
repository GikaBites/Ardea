"""Isolate machines with Elastic Defend: automatic isolation rules, and isolate / release requests.

Ardea's SIEM client (elastic.py) can only search. Isolating needs a separate key, made for this alone, on the
Kibana where the Elastic Defend agents are managed (Fleet). That can be the SIEM's own Kibana, or another
cluster that is not a SIEM in Ardea (for example agents managed from Elastic Cloud while their logs go to a
self-hosted SIEM). Each "Fleet connection" on the Settings page names the SIEMs whose machines it manages.

This client can call four Kibana APIs and nothing else: list the machines, isolate, release, and read the
status of an action it started. Every action is stored in isolation_actions, so the Isolated machines page
shows who isolated what and why.

Safety:
  - Rules only look at alerts collected after the rule was saved, and at most 24 hours old.
  - "Practice" mode (the default) writes down what would be isolated and isolates nothing.
  - Machines on the "never isolate" list are never isolated by a rule.
  - At most ISOLATION_MAX_PER_HOUR machines per hour are isolated by rules; the rest are skipped and the team
    is told.
  - A person can always release a machine, in every edition.
"""
import fnmatch
import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import requests

import appsettings
import config
import licensing

log = logging.getLogger("isolation")

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
STAGES = ("arrival", "verdict")
MAX_ALERT_AGE = timedelta(hours=24)
LOOK_BACK = timedelta(hours=2)          # how far back rules look for alerts they have not checked yet
SYNC_EVERY = 300                        # seconds between two readings of a Fleet's machine list
STALE_FOR_LOOKUP = timedelta(minutes=2)
PAGE_SIZE = 500
MAX_PAGES = 40                          # 20,000 machines per Fleet connection
API_VERSION = "2023-10-31"
TIMEOUT = 20
VERDICTS = ("True Positive", "Needs Human Review", "Benign Positive", "False Positive")

_ALLOWED = (
    ("GET", re.compile(r"^/api/endpoint/metadata$")),
    ("POST", re.compile(r"^/api/endpoint/action/isolate$")),
    ("POST", re.compile(r"^/api/endpoint/action/unisolate$")),
    ("GET", re.compile(r"^/api/endpoint/action/[A-Za-z0-9_-]{1,100}$")),
)


class IsolationError(Exception):
    """A problem talking to Kibana; the message is safe to show (no secret, no address)."""


# --------------------------------------------------------------------------- configuration
@dataclass(frozen=True)
class Fleet:
    id: str
    name: str
    kibana_url: str
    api_key: str = field(default="", repr=False)
    space: str = "default"
    ca_cert: str = ""
    siems: tuple = ()

    @property
    def verify(self):
        return self.ca_cert or True

    @property
    def base(self) -> str:
        space = self.space if self.space and self.space != "default" else ""
        return self.kibana_url + (f"/s/{space}" if space else "")


def fleets() -> list[Fleet]:
    out = []
    for f in appsettings.fleets_data():
        url = str(f.get("kibana_url") or "").rstrip("/")
        if not url.startswith(("https://", "http://")):
            continue
        out.append(Fleet(id=f["id"], name=str(f.get("name") or f["id"])[:60], kibana_url=url,
                         api_key=f.get("api_key") or "", space=str(f.get("space") or "default"),
                         ca_cert=f.get("ca_cert") or "", siems=tuple(f.get("siems") or ())))
    return out


def fleet_for_siem(siem_id: str | None, all_fleets=None) -> Fleet | None:
    """The Fleet connection that manages the machines of this SIEM (the first one that names it)."""
    for f in all_fleets if all_fleets is not None else fleets():
        if siem_id and siem_id in f.siems:
            return f
    return None


def mode() -> str:
    m = appsettings.env("ISOLATION_MODE", "practice")
    return m if m in ("off", "practice", "on") else "practice"


def _int(name: str, default: int) -> int:
    try:
        return max(1, int(appsettings.env(name, str(default))))
    except ValueError:
        return default


def protected_patterns() -> list[str]:
    return [p.lower() for p in appsettings.lines("ISOLATION_PROTECTED_HOSTS")]


# --------------------------------------------------------------------------- matching
def _names(host: str | None) -> set[str]:
    host = (host or "").strip().lower()
    return {host, host.split(".")[0]} - {""}


def host_matches(host: str | None, patterns) -> bool:
    names = _names(host)
    return any(fnmatch.fnmatchcase(n, p.strip().lower()) for n in names for p in patterns if p.strip())


def _rule_name_matches(name: str | None, wanted) -> bool:
    wanted = [w.strip().lower() for w in wanted or [] if str(w).strip()]
    if not wanted:
        return True
    name = (name or "").strip().lower()
    return any(fnmatch.fnmatchcase(name, w) if "*" in w else name == w for w in wanted)


def _parse_time(value) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def rule_matches(rule: dict, alert: dict, stage: str) -> bool:
    """Does this isolation rule want this alert's machine isolated, at this stage?
    `alert` has siem, rule_name, host_name, severity, inserted_at and, at the verdict stage, verdict and
    confidence."""
    if not rule.get("enabled", True):
        return False
    when = rule.get("when") if rule.get("when") in STAGES else "verdict"
    if when != stage:
        return False
    since = _parse_time(rule.get("since"))
    if since and alert.get("inserted_at") and alert["inserted_at"] < since:
        return False                                # only alerts collected after the rule was saved
    if rule.get("siems") and alert.get("siem") not in rule["siems"]:
        return False
    if not _rule_name_matches(alert.get("rule_name"), rule.get("rule_names")):
        return False
    min_sev = SEVERITY_RANK.get(str(rule.get("min_severity") or "").lower(), 0)
    if min_sev and SEVERITY_RANK.get(str(alert.get("severity") or "").lower(), 0) < min_sev:
        return False
    if rule.get("hosts") and not host_matches(alert.get("host_name"), rule["hosts"]):
        return False
    if stage == "verdict":
        verdicts = rule.get("verdicts") or ["True Positive"]
        if alert.get("verdict") not in verdicts:
            return False
        if int(rule.get("min_confidence") or 0) > int(alert.get("confidence") or 0):
            return False
    return True


# --------------------------------------------------------------------------- Kibana
def _call(fleet: Fleet, method: str, path: str, *, params=None, body=None) -> dict:
    if not any(method == m and rx.match(path) for m, rx in _ALLOWED):
        raise IsolationError("this request is not allowed")       # never reached: a programming error
    if not fleet.api_key:
        raise IsolationError(f"no API key is saved for {fleet.name}")
    headers = {"Authorization": f"ApiKey {fleet.api_key}", "kbn-xsrf": "ardea", "Content-Type": "application/json",
               "elastic-api-version": API_VERSION}
    try:
        r = requests.request(method, fleet.base + path, params=params, json=body, headers=headers,
                             timeout=TIMEOUT, verify=fleet.verify)
    except requests.exceptions.SSLError:
        raise IsolationError(f"{fleet.name}: TLS certificate not trusted (add its CA certificate)") from None
    except requests.RequestException as exc:
        raise IsolationError(f"{fleet.name}: Kibana not reachable ({type(exc).__name__})") from None
    if r.status_code in (401, 403):
        what = {"/api/endpoint/metadata": "read the list of machines (Endpoint list: Read)",
                "/api/endpoint/action/isolate": "isolate machines (Host isolation: All)",
                "/api/endpoint/action/unisolate": "release machines (Host isolation: All)"}.get(
                    path, "read response actions (Response actions history: Read)")
        raise IsolationError(f"{fleet.name}: the API key may not {what} (HTTP {r.status_code})")
    if r.status_code == 404:
        raise IsolationError(f"{fleet.name}: Kibana answered 404. Is this the Kibana address (not Elasticsearch), "
                             "with Elastic Defend installed, and is the space right?")
    if r.status_code >= 400:
        message = ""
        try:
            message = str(r.json().get("message") or "")[:200]
        except ValueError:
            pass
        raise IsolationError(f"{fleet.name}: Kibana refused (HTTP {r.status_code}){': ' + message if message else ''}")
    try:
        return r.json()
    except ValueError:
        raise IsolationError(f"{fleet.name}: Kibana's answer was not JSON. Is this the Kibana address?") from None


def _dig(d, *path):
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return d


def _host_row(item: dict) -> dict | None:
    md = item.get("metadata") or {}
    agent_id = _dig(md, "agent", "id") or _dig(md, "elastic", "agent", "id")
    if not agent_id:
        return None
    other = _dig(md, "elastic", "agent", "id")
    ips = _dig(md, "host", "ip") or []
    ep = md.get("Endpoint") or {}
    isolated = bool(_dig(ep, "state", "isolation"))
    if _dig(ep, "state", "isolation") is None:
        isolated = bool(_dig(ep, "configuration", "isolation"))
    return {"agent_id": str(agent_id)[:100], "other_id": str(other)[:100] if other and other != agent_id else None,
            "host_name": str(_dig(md, "host", "hostname") or _dig(md, "host", "name") or "")[:255].lower() or None,
            "os": str(_dig(md, "host", "os", "name") or _dig(md, "host", "os", "full") or "")[:100] or None,
            "ip": ", ".join(str(i) for i in (ips if isinstance(ips, list) else [ips]) if ":" not in str(i))[:200]
                  or None,
            "status": str(item.get("host_status") or "")[:30] or None,
            "isolated": isolated, "last_checkin": _parse_time(item.get("last_checkin"))}


def list_machines(fleet: Fleet, page_size: int = PAGE_SIZE) -> list[dict]:
    out = []
    for page in range(MAX_PAGES):
        data = _call(fleet, "GET", "/api/endpoint/metadata", params={"page": page, "pageSize": page_size})
        items = data.get("data") or []
        out += [row for row in map(_host_row, items) if row]
        if len(items) < page_size or len(out) >= int(data.get("total") or 0):
            break
    return out


def sync(conn, fleet: Fleet) -> int:
    """Read the machines of one Fleet connection into isolation_hosts. Returns how many. Never raises."""
    try:
        rows = list_machines(fleet)
    except IsolationError as exc:
        conn.execute("""INSERT INTO isolation_sync (fleet, synced_at, ok, detail) VALUES (%s, NOW(), FALSE, %s)
                        ON CONFLICT (fleet) DO UPDATE SET synced_at = NOW(), ok = FALSE, detail = EXCLUDED.detail""",
                     (fleet.id, str(exc)[:300]))
        conn.commit()
        log.warning("isolation: %s", exc)
        return 0
    with conn.transaction():
        conn.execute("DELETE FROM isolation_hosts WHERE fleet = %s", (fleet.id,))
        for r in rows:
            conn.execute("""INSERT INTO isolation_hosts (fleet, agent_id, other_id, host_name, os, ip, status, isolated,
                                                         last_checkin)
                            VALUES (%(fleet)s, %(agent_id)s, %(other_id)s, %(host_name)s, %(os)s, %(ip)s, %(status)s,
                                    %(isolated)s, %(last_checkin)s) ON CONFLICT DO NOTHING""", {**r, "fleet": fleet.id})
        conn.execute("""INSERT INTO isolation_sync (fleet, synced_at, ok, detail, hosts) VALUES (%s, NOW(), TRUE, NULL, %s)
                        ON CONFLICT (fleet) DO UPDATE SET synced_at = NOW(), ok = TRUE, detail = NULL,
                                                          hosts = EXCLUDED.hosts""", (fleet.id, len(rows)))
    if not conn.autocommit:
        conn.commit()
    return len(rows)


def find_machine(conn, fleet: Fleet, agent_id: str | None, host_name: str | None):
    """The machine an alert is about: by its agent id, else by name. (row, problem)."""
    if agent_id:
        row = conn.execute("""SELECT * FROM isolation_hosts WHERE fleet = %s AND (agent_id = %s OR other_id = %s)
                              LIMIT 1""", (fleet.id, agent_id, agent_id)).fetchone()
        if row:
            return row, None
    names = _names(host_name)
    if not names:
        return None, "the alert names no machine"
    rows = conn.execute("""SELECT * FROM isolation_hosts WHERE fleet = %s
                           AND (host_name = ANY(%s) OR split_part(host_name, '.', 1) = ANY(%s))
                           ORDER BY last_checkin DESC NULLS LAST""", (fleet.id, list(names), list(names))).fetchall()
    if not rows:
        return None, f"{fleet.name} has no machine with Elastic Defend called {host_name}"
    if len({r["agent_id"] for r in rows}) > 1:
        return None, f"{fleet.name} has {len(rows)} machines called {host_name}: not sure which one"
    return rows[0], None


def _synced_at(conn, fleet_id: str):
    row = conn.execute("SELECT synced_at, requested_at FROM isolation_sync WHERE fleet = %s", (fleet_id,)).fetchone()
    return row or {"synced_at": None, "requested_at": None}


def _lookup(conn, fleet: Fleet, agent_id, host_name):
    row, problem = find_machine(conn, fleet, agent_id, host_name)
    if row is None:
        synced = _synced_at(conn, fleet.id)["synced_at"]
        if synced is None or datetime.now(timezone.utc) - synced > STALE_FOR_LOOKUP:
            sync(conn, fleet)
            row, problem = find_machine(conn, fleet, agent_id, host_name)
    return row, problem


# --------------------------------------------------------------------------- sending actions
def _comment(action: dict) -> str:
    if action["source"] == "rule":
        return (f"Isolated by Ardea: the isolation rule \"{action['rule_name']}\" matched an alert from the rule "
                f"\"{action.get('comment') or ''}\" (Ardea alert {action.get('alert_id') or ''}).")[:1000]
    verb = "Isolated" if action["action"] == "isolate" else "Released"
    return (f"{verb} in Ardea by {action.get('requested_by') or 'a person'}"
            + (f": {action['comment']}" if action.get("comment") else "."))[:1000]


def send(conn, action: dict, fleet: Fleet) -> None:
    """Send one queued action to Kibana and record the result. Never raises."""
    path = "/api/endpoint/action/isolate" if action["action"] == "isolate" else "/api/endpoint/action/unisolate"
    body = {"endpoint_ids": [action["agent_id"]], "comment": _comment(action)}
    try:
        data = _call(fleet, "POST", path, body=body)
    except IsolationError as exc:
        _finish(conn, action["id"], "failed", str(exc))
        return
    aid = str(data.get("action") or _dig(data, "data", "id") or "")[:100] or None
    conn.execute("""UPDATE isolation_actions SET status = 'sent', elastic_action_id = %s,
                    detail = 'Sent to Elastic: waiting for the machine to confirm' WHERE id = %s""", (aid, action["id"]))
    conn.commit()


def _finish(conn, action_id: int, status: str, detail: str):
    row = conn.execute("""UPDATE isolation_actions SET status = %s, detail = %s, finished_at = NOW() WHERE id = %s
                          RETURNING *""", (status, (detail or "")[:500], action_id)).fetchone()
    if row and status == "done" and row["agent_id"]:
        conn.execute("UPDATE isolation_hosts SET isolated = %s WHERE fleet = %s AND agent_id = %s",
                     (row["action"] == "isolate", row["fleet"], row["agent_id"]))
    conn.commit()
    if row and row["source"] == "rule" and status in ("done", "failed"):
        _tell_team(row)


def check_sent(conn, all_fleets) -> None:
    """Ask Kibana how the actions it is still carrying out are doing."""
    by_id = {f.id: f for f in all_fleets}
    rows = conn.execute("""SELECT * FROM isolation_actions WHERE status = 'sent' ORDER BY id LIMIT 50""").fetchall()
    for a in rows:
        fleet = by_id.get(a["fleet"])
        age = datetime.now(timezone.utc) - a["created_at"]
        if fleet is None or not a["elastic_action_id"]:
            _finish(conn, a["id"], "done" if fleet else "failed",
                    "Sent to Elastic." if fleet else "Its Fleet connection was removed.")
            continue
        try:
            data = _dig(_call(fleet, "GET", f"/api/endpoint/action/{a['elastic_action_id']}"), "data") or {}
        except IsolationError as exc:
            if age > timedelta(hours=1):
                _finish(conn, a["id"], "done", f"Sent to Elastic; its status could not be read ({exc}).")
            continue
        state = (data.get("agentState") or {}).get(a["agent_id"]) or {}
        complete = data.get("isCompleted", state.get("isCompleted"))
        if complete:
            if data.get("wasSuccessful", state.get("wasSuccessful")):
                _finish(conn, a["id"], "done", "The machine confirmed." if a["action"] == "isolate"
                        else "The machine confirmed: it is back on the network.")
            else:
                errors = state.get("errors") or data.get("errors") or []
                _finish(conn, a["id"], "failed", "The machine reported a failure" +
                        (f": {'; '.join(str(e) for e in errors)[:300]}" if errors else "."))
        elif data.get("isExpired"):
            _finish(conn, a["id"], "failed", "The machine did not answer in time (is it switched off?).")


def run_queued(conn, all_fleets) -> int:
    """Isolate and release requests from people (Isolated machines page) and from rules."""
    by_id = {f.id: f for f in all_fleets}
    conn.execute("""UPDATE isolation_actions SET status = 'failed', finished_at = NOW(),
                    detail = 'Interrupted while it was being sent: check the machine in Elastic'
                    WHERE status = 'sending' AND created_at < NOW() - interval '10 minutes'""")
    n = 0
    while True:
        a = conn.execute("""UPDATE isolation_actions SET status = 'sending' WHERE id = (
                                SELECT id FROM isolation_actions WHERE status = 'queued' ORDER BY id LIMIT 1
                                FOR UPDATE SKIP LOCKED) RETURNING *""").fetchone()
        conn.commit()
        if a is None:
            return n
        n += 1
        fleet = by_id.get(a["fleet"])
        if fleet is None:
            _finish(conn, a["id"], "failed", "Its Fleet connection is not set up (Settings → SIEMs).")
            continue
        send(conn, dict(a), fleet)


# --------------------------------------------------------------------------- rules
def _tell_team(row) -> None:
    if appsettings.env("ISOLATION_NOTIFY", "true") != "true":
        return
    if not licensing.has("notifications") or not config.NOTIFY_CHANNELS:
        return
    import notifier
    host = row["host_name"] or row["agent_id"] or "a machine"
    if row["status"] == "done":
        title, urgent = f"Isolated {host}", True
        body = (f"Ardea isolated {host} from the network because the isolation rule \"{row['rule_name']}\" matched "
                f"an alert. Release it on the Isolated machines page once it is safe.")
    elif row["status"] == "skipped":
        title, urgent = f"Did not isolate {host}", True
        body = f"The isolation rule \"{row['rule_name']}\" matched an alert on {host}, but: {row['detail']}"
    else:
        title, urgent = f"Could not isolate {host}", True
        body = f"The isolation rule \"{row['rule_name']}\" matched an alert on {host}, but isolating failed: {row['detail']}"
    link = f"{config.ARDEA_PUBLIC_URL}/isolated" if config.ARDEA_PUBLIC_URL else None
    for channel, error in notifier.send_message("isolation", title, body, link, urgent):
        if error:
            log.error("isolation message via %s failed: %s", channel, error)


def _candidates(conn, stage: str) -> list[dict]:
    if stage == "arrival":
        q = """SELECT a.alert_id, a.siem, a.rule_name, a.host_name, a.severity, a.agent_id, a.inserted_at, a.timestamp
               FROM alerts a
               WHERE a.inserted_at > NOW() - %(back)s
                 AND NOT EXISTS (SELECT 1 FROM isolation_checked c WHERE c.alert_id = a.alert_id AND c.stage = 'arrival')
               ORDER BY a.inserted_at LIMIT 500"""
    else:
        q = """SELECT a.alert_id, a.siem, a.rule_name, a.host_name, a.severity, a.agent_id, a.inserted_at, a.timestamp,
                      t.verdict, t.confidence
               FROM triage_results t JOIN alerts a USING (alert_id)
               WHERE t.updated_at > NOW() - %(back)s
                 AND NOT EXISTS (SELECT 1 FROM isolation_checked c WHERE c.alert_id = a.alert_id AND c.stage = 'verdict')
               ORDER BY t.updated_at LIMIT 500"""
    return conn.execute(q, {"back": LOOK_BACK}).fetchall()


def _recent_rule_isolations(conn) -> int:
    return conn.execute("""SELECT count(*) AS n FROM isolation_actions WHERE source = 'rule' AND action = 'isolate'
                           AND status IN ('queued', 'sending', 'sent', 'done', 'practice')
                           AND created_at > NOW() - interval '1 hour'""").fetchone()["n"]


def _busy_with(conn, fleet_id: str, agent_id: str) -> bool:
    """Is this machine isolated already, or is an isolation for it on its way? Then another match does nothing.
    In practice mode, a machine "isolated" for practice in the last day counts as isolated too."""
    host = conn.execute("SELECT isolated FROM isolation_hosts WHERE fleet = %s AND agent_id = %s",
                        (fleet_id, agent_id)).fetchone()
    if host and host["isolated"]:
        return True
    row = conn.execute("""SELECT 1 FROM isolation_actions WHERE fleet = %s AND agent_id = %s AND action = 'isolate'
                          AND (status IN ('queued', 'sending', 'sent')
                               OR (status = 'practice' AND created_at > NOW() - interval '1 day'))
                          LIMIT 1""", (fleet_id, agent_id)).fetchone()
    return row is not None


def _record(conn, alert, rule, fleet, machine, status, detail):
    row = conn.execute("""INSERT INTO isolation_actions (fleet, agent_id, host_name, siem, action, source, rule_name,
                                                         alert_id, comment, status, detail, finished_at)
                          VALUES (%s, %s, %s, %s, 'isolate', 'rule', %s, %s, %s, %s, %s, %s)
                          ON CONFLICT DO NOTHING RETURNING *""",
                       (fleet.id if fleet else None, machine["agent_id"] if machine else alert.get("agent_id"),
                        (machine["host_name"] if machine else None) or alert.get("host_name"), alert.get("siem"),
                        (rule.get("name") or "Isolation rule")[:100], alert["alert_id"],
                        (alert.get("rule_name") or "")[:300], status, (detail or "")[:500],
                        None if status == "queued" else datetime.now(timezone.utc))).fetchone()
    if row and status == "skipped" and mode() == "on":
        told = conn.execute("""SELECT 1 FROM isolation_actions WHERE status = 'skipped' AND id <> %s
                               AND host_name IS NOT DISTINCT FROM %s AND created_at > NOW() - interval '1 hour'
                               AND (detail = %s OR detail LIKE 'Not isolated: the limit%%')
                               LIMIT 1""", (row["id"], row["host_name"], row["detail"])).fetchone()
        if not told:                                # one message per machine and reason an hour, not per alert
            _tell_team(row)
    return row


def apply_rules(conn, now: datetime | None = None) -> int:
    """Check new alerts and new verdicts against the isolation rules. Returns how many machines were queued for
    isolation (or recorded in practice mode). Pro and MSP."""
    current = mode()
    rules = [r for r in appsettings.isolation_rules() if r.get("enabled", True)]
    if current == "off" or not rules or not licensing.has("isolation"):
        return 0
    now = now or datetime.now(timezone.utc)
    all_fleets = fleets()
    protected = protected_patterns()
    limit = _int("ISOLATION_MAX_PER_HOUR", 3)
    n = 0
    for stage in STAGES:
        if not any((r.get("when") if r.get("when") in STAGES else "verdict") == stage for r in rules):
            continue
        for alert in _candidates(conn, stage):
            alert = dict(alert)
            conn.execute("INSERT INTO isolation_checked (alert_id, stage) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                         (alert["alert_id"], stage))
            conn.commit()
            ts = alert.get("timestamp")
            if ts and now - ts > MAX_ALERT_AGE:
                continue                                    # an old alert collected late: never isolate for it
            rule = next((r for r in rules if rule_matches(r, alert, stage)), None)
            if rule is None:
                continue
            host = alert.get("host_name")
            if host and host_matches(host, protected):
                _record(conn, alert, rule, None, None, "skipped",
                        f"{host} is on the \"never isolate\" list.")
                continue
            fleet = fleet_for_siem(alert.get("siem"), all_fleets)
            if fleet is None:
                _record(conn, alert, rule, None, None, "skipped",
                        "No Fleet connection manages this SIEM's machines (Settings → SIEMs → Isolate machines).")
                continue
            machine, problem = _lookup(conn, fleet, alert.get("agent_id"), host)
            if machine is None:
                _record(conn, alert, rule, fleet, None, "skipped", f"Not isolated: {problem}.")
                continue
            if host_matches(machine["host_name"], protected):
                _record(conn, alert, rule, fleet, machine, "skipped",
                        f"{machine['host_name']} is on the \"never isolate\" list.")
                continue
            if _busy_with(conn, fleet.id, machine["agent_id"]):
                continue
            if _recent_rule_isolations(conn) >= limit:
                _record(conn, alert, rule, fleet, machine, "skipped",
                        f"Not isolated: the limit of {limit} machine{'s' if limit != 1 else ''} per hour was reached.")
                continue
            if current == "practice":
                _record(conn, alert, rule, fleet, machine, "practice",
                        "Practice mode: this machine would have been isolated.")
            else:
                _record(conn, alert, rule, fleet, machine, "queued", "Waiting to be sent to Elastic.")
            n += 1
    return n


# --------------------------------------------------------------------------- the loop
_state = {"rules_at": 0.0, "sent_at": 0.0, "purge_at": 0.0}


def tick(conn, now_mono: float | None = None) -> bool:
    """Called every few seconds by the worker-tasks service (or the worker when that service is not running).
    Sends what people asked for at once; checks rules every 15 s; refreshes machine lists every 5 minutes or
    when someone clicks Refresh. Returns True if it did something. Never raises."""
    t = time.monotonic() if now_mono is None else now_mono
    did = False
    try:
        all_fleets = fleets()
        did = run_queued(conn, all_fleets) > 0
        if t - _state["rules_at"] >= 15:
            _state["rules_at"] = t
            if apply_rules(conn):
                did = True
                run_queued(conn, all_fleets)
        if t - _state["sent_at"] >= 20:
            _state["sent_at"] = t
            check_sent(conn, all_fleets)
        for f in all_fleets:
            s = _synced_at(conn, f.id)
            due = s["synced_at"] is None or (datetime.now(timezone.utc) - s["synced_at"]).total_seconds() > SYNC_EVERY
            asked = s["requested_at"] is not None and (s["synced_at"] is None or s["requested_at"] > s["synced_at"])
            if f.api_key and (due or asked):
                sync(conn, f)
                did = True
        if t - _state["purge_at"] >= 3600:
            _state["purge_at"] = t
            conn.execute("DELETE FROM isolation_checked WHERE at < NOW() - interval '3 days'")
            conn.execute("DELETE FROM isolation_hosts WHERE NOT (fleet = ANY(%s))", ([f.id for f in all_fleets],))
            conn.commit()
    except Exception:
        log.exception("isolation step failed")
        try:
            conn.rollback()
        except Exception:
            pass
    return did


def test(fleet_id: str) -> tuple[bool, str]:
    """The Test button of a Fleet connection on the Settings page."""
    fleet = next((f for f in fleets() if f.id == fleet_id), None)
    if fleet is None:
        return False, "This Fleet connection is not saved yet."
    if not fleet.api_key:
        return False, "No API key is saved for it."
    try:
        data = _call(fleet, "GET", "/api/endpoint/metadata", params={"page": 0, "pageSize": 1})
    except IsolationError as exc:
        return False, str(exc) + "."
    total = int(data.get("total") or 0)
    return True, (f"Kibana answered: {total} machine{'s' if total != 1 else ''} with Elastic Defend. Whether the key "
                  "may isolate is checked the first time a machine is isolated or released.")


def describe() -> str:
    return json.dumps({"mode": mode(), "fleets": len(fleets()), "rules": len(appsettings.isolation_rules())})
