"""The test buttons on the Settings page. The publisher queues a test; the worker runs it here, because only
the worker can open the secrets. Results say what worked and why not, never a secret or a full URL."""
import logging
import re

import requests

import appsettings
import config
import siems as siem_config

log = logging.getLogger("settings")
KINDS = re.compile(r"^(llm|licence|pack:install|digest|health|siem:[a-z0-9][a-z0-9_-]{0,31}|"
                   r"fleet:[a-z0-9][a-z0-9_-]{0,31}|notify:[a-z]+)$")


def _scrub(text: str) -> str:
    """Remove every known secret from a message before it is stored."""
    text = str(text)[:400]
    for name, value in appsettings.OVERLAY.items():
        is_secret = name.startswith(("SIEM.", "FLEET.")) or (appsettings.BY_NAME.get(name) and appsettings.BY_NAME[name].secret)
        if is_secret and value and len(value) >= 4:
            text = text.replace(value, "•••")
    for name in ("ARDEA_LICENSE_KEY", "SMTP_PASSWORD", "NTFY_TOKEN", "SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL",
                 "WEBHOOK_SECRET", "JIRA_API_TOKEN", "THEHIVE_API_KEY", "BRAVE_API_KEY", "GOOGLE_API_KEY"):
        v = appsettings.from_env(name)
        if v and len(v) >= 4:
            text = text.replace(v, "•••")
    return re.sub(r"https?://\S+", "<url>", text)


def _llm() -> tuple[bool, str]:
    from ollama import Client
    try:
        names = sorted(m.model for m in Client(host=config.LLM_URL, timeout=10).list().models)
    except Exception as exc:
        return False, f"Ollama is not reachable ({type(exc).__name__})."
    if config.MODEL in names or f"{config.MODEL}:latest" in names:
        return True, f"Ollama answered. Model {config.MODEL} is installed ({len(names)} models in total)."
    return False, f"Ollama answered, but {config.MODEL} is not installed. Installed: {', '.join(names[:12]) or 'none'}."


def _siem(siem_id: str) -> tuple[bool, str]:
    try:
        siems = {s.id: s for s in siem_config.load(ui_data=appsettings.siems_data())}
    except siem_config.SiemConfigError as exc:
        return False, f"The SIEM settings are not valid: {exc}"
    siem = siems.get(siem_id)
    if siem is None:
        return False, "This SIEM is not saved yet, or it is switched off."
    parts, ok = [], True
    for label, key, index, needs in (
            ("Fetcher key", siem.fetcher_api_key, siem.alerts_index, [f"{siem.alerts_index}*"]),
            ("Worker key", siem.worker_api_key, siem.events_indices[0],
             [f"{siem.alerts_index}*", *siem.events_indices])):
        if not key:
            parts.append(f"{label}: not set.")
            ok = False
            continue
        try:
            r = requests.post(f"{siem.url}/{index}*/_search?ignore_unavailable=true&allow_no_indices=true",
                              json={"size": 0, "track_total_hits": False}, timeout=10, verify=siem.verify,
                              headers={"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
        except requests.exceptions.SSLError:
            parts.append(f"{label}: TLS certificate not trusted. Add the cluster's CA certificate.")
            ok = False
            continue
        except requests.RequestException as exc:
            parts.append(f"{label}: cluster not reachable ({type(exc).__name__}).")
            ok = False
            continue
        if r.status_code == 200:
            # A search on an index the key cannot read still answers 200 (with nothing in it), so ask Elastic
            # what the key may read. This catches the alerts key pasted into the investigating box.
            missing = _cannot_read(siem, key, needs)
            if missing:
                which = "collecting alerts" if label == "Fetcher key" else "investigating"
                hint = (" Did you paste the key for collecting alerts here?" if label == "Worker key"
                        and f"{siem.alerts_index}*" not in missing else "")
                parts.append(f"{label}: it cannot read {', '.join(missing)}.{hint} Create it with the request "
                             f"for {which} shown when you click Change.")
                ok = False
            else:
                parts.append(f"{label}: OK.")
        elif r.status_code == 403 and "field and document level security" in r.text:
            parts.append(f"{label}: this cluster has the free Elastic licence, which cannot hide fields. "
                         "Click Change, choose the free licence and create this key again with the request shown.")
            ok = False
        elif r.status_code in (401, 403):
            parts.append(f"{label}: refused (HTTP {r.status_code}). Check that you copied the whole key, or click "
                         "Change and create it again with the request shown.")
            ok = False
        else:
            parts.append(f"{label}: HTTP {r.status_code}.")
            ok = False
    return ok, " ".join(parts)


def _cannot_read(siem, key: str, names: list[str]) -> list[str]:
    """The index patterns this API key may not read. Empty when it may read all of them, or when Elastic
    does not answer the question (then the search above is the only check)."""
    try:
        r = requests.post(f"{siem.url}/_security/user/_has_privileges", timeout=10, verify=siem.verify,
                          json={"index": [{"names": names, "privileges": ["read"]}]},
                          headers={"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
        if r.status_code != 200:
            return []
        index = r.json().get("index") or {}
        return [n for n in names if not (index.get(n) or {}).get("read", True)]
    except (requests.RequestException, ValueError, AttributeError):
        return []


def _notify(channel: str) -> tuple[bool, str]:
    import licensing
    import notifier
    if not licensing.has("notifications"):
        return False, f"Notifications need Ardea Pro or MSP (this installation runs {licensing.tier().title()})."
    if channel not in notifier.SENDERS:
        return False, "Unknown channel."
    test = notifier.build_payload({"alert_id": "test", "verdict": "True Positive", "severity": "High",
                                   "confidence": 99, "rule_name": "Ardea notification test", "hostname": "test-host",
                                   "summary": "This is a test notification from the Ardea Settings page.",
                                   "key_findings": [{"claim": "Test finding", "stance": "suspicious"}]})
    try:
        sender, target = notifier.resolve(channel)
        sender(test, target)
    except Exception as exc:
        return False, f"Sending failed: {exc}"
    return True, "Test message sent. Check that it arrived."


def _licence(conn) -> tuple[bool, str]:
    import licensing
    row = licensing.refresh(conn, force=True)
    tier = licensing.effective_tier(row).upper()
    if row.get("last_error"):
        return tier != "COMMUNITY", f"Edition {tier}. {row['last_error']}"
    return True, f"Edition {tier}" + (f", {row['product']}" if row.get("product") else "") + "."


def _digest(conn) -> tuple[bool, str]:
    import digest
    import licensing
    if not licensing.has("digest"):
        return False, f"The handover digest needs Ardea Pro or MSP (this installation runs {licensing.tier().title()})."
    results = digest.send_now(conn)
    if not results:
        return False, "No notification channel is set up: choose one under Notifications → Send verdicts to."
    failed = [f"{c}: {e}" for c, e in results if e]
    sent = [c for c, e in results if not e]
    if failed:
        return bool(sent), ("Sent via " + ", ".join(sent) + ". " if sent else "") + "Failed: " + "; ".join(failed)
    return True, "Digest sent via " + ", ".join(sent) + ". Check that it arrived."


def _health(conn) -> tuple[bool, str]:
    import health
    import licensing
    if not licensing.has("source_health"):
        return False, f"Source monitoring needs Ardea Pro or MSP (this installation runs {licensing.tier().title()})."
    health.run_due(conn, force=True)
    rows = conn.execute("SELECT h.siem, h.status, h.detail, h.last_event_at, h.quiet_hosts, s.name "
                        "FROM source_health h LEFT JOIN siems s ON s.id = h.siem ORDER BY h.siem").fetchall()
    if not rows:
        return False, "No SIEM is configured yet."
    parts = []
    for r in rows:
        name = r["name"] or r["siem"]
        if r["status"] == "ok":
            newest = f"newest event {r['last_event_at']:%d/%m %H:%M} UTC" if r["last_event_at"] else "checked"
            parts.append(f"{name}: OK, {newest}.")
        else:
            parts.append(f"{name}: {r['detail'] or r['status']}.")
        if r["quiet_hosts"]:
            parts.append(f"Quiet watched hosts: {', '.join(h['host'] for h in r['quiet_hosts'][:10])}.")
    return all(r["status"] == "ok" and not r["quiet_hosts"] for r in rows), " ".join(parts)


def queued(conn) -> bool:
    """True when a test is waiting. The caller then reloads the settings first, so a test run right after
    Save uses the values just saved."""
    try:
        return conn.execute("SELECT 1 FROM settings_tests WHERE status = 'queued' LIMIT 1").fetchone() is not None
    except Exception:
        return False


def run_pending(conn, limit: int = 3):
    """Run queued tests. Called from the worker loop; never raises."""
    for _ in range(limit):
        try:
            row = conn.execute("""UPDATE settings_tests SET status = 'running'
                                  WHERE id = (SELECT id FROM settings_tests WHERE status = 'queued'
                                              ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
                                  RETURNING id, kind, requested_by""").fetchone()
        except Exception:
            log.exception("cannot read settings tests")
            return
        if not row:
            return
        kind = row["kind"]
        appsettings.activity(conn, config.SERVICE, "testing", f"Running a settings test ({kind.split(':')[0]})")
        try:
            if not KINDS.match(kind):
                ok, detail = False, "Unknown test."
            elif kind == "llm":
                ok, detail = _llm()
            elif kind == "licence":
                ok, detail = _licence(conn)
            elif kind == "digest":
                ok, detail = _digest(conn)
            elif kind == "health":
                ok, detail = _health(conn)
            elif kind == "pack:install":
                import packs
                ok, detail = packs.install_latest(conn, row.get("requested_by") or "admin")
            elif kind.startswith("siem:"):
                ok, detail = _siem(kind[5:])
            elif kind.startswith("fleet:"):
                import isolation
                ok, detail = isolation.test(kind[6:])
            else:
                ok, detail = _notify(kind[7:])
        except Exception as exc:
            ok, detail = False, f"The test failed: {type(exc).__name__}"
            log.exception("settings test %s failed", kind)
        conn.execute("UPDATE settings_tests SET status = %s, detail = %s, finished_at = NOW() WHERE id = %s",
                     ("ok" if ok else "failed", _scrub(detail), row["id"]))
    conn.execute("DELETE FROM settings_tests WHERE requested_at < NOW() - interval '1 day'")
