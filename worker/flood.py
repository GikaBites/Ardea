"""Flood guard: when one rule fires again and again with the same program, investigate a few, reuse the rest.

A "pattern" is the same SIEM, rule, program and parent program (the host and account may differ, which is
what a burst across many machines looks like). Alerts without a program (PowerShell script logs, Windows
events such as 4799) form a pattern by SIEM, rule, account and what the alert is about (detail_key: the same
script, file, registry key, group or event code). Every computer account (NAME$) counts as one account, so the
same event from the machines themselves is one burst. When at least FLOOD_SAMPLE alerts of the pattern were fully
investigated in the last FLOOD_WINDOW_HOURS and every one of them got the same verdict, the next alert of the
pattern gets that verdict without the model, with the investigated alerts named in its summary.

Never reused:
  * a True Positive (every host of a real attack is investigated), so nothing is ever closed this way that the
    model would have called an attack;
  * when any alert of the pattern was a True Positive, or an analyst disagreed with one of its verdicts;
  * a closing verdict (Benign / False Positive) below the confidence needed to close;
  * a closing verdict for an alert with a high-impact tactic (credential access, lateral movement, impact,
    exfiltration): there only 'Needs Human Review' is reused, so the alert still goes to a person, it just
    doesn't wait hours for the model to say so again;
  * alerts with text that tries to instruct the model;
  * alerts with neither a program nor an account (nothing to compare).
Every FLOOD_RECHECK_EVERY reused alerts, one is investigated in full again, so a pattern that changes is noticed.

When a burst's verdict can be reused, the worker gives it straight away to the alerts of the same pattern that
are still waiting (waiting_siblings), so they leave the queue at once instead of hours later.
"""
import hashlib
import logging
import re
from datetime import timedelta

import appsettings
import config

log = logging.getLogger("flood")
PROTECTED_TACTICS = {"Credential Access", "Lateral Movement", "Impact", "Exfiltration"}
REUSABLE = ("Benign Positive", "False Positive", "Needs Human Review")


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(appsettings.env(name, str(default)) or default)))
    except ValueError:
        return default


def enabled() -> bool:
    return appsettings.env("FLOOD_GUARD", "true").strip().lower() == "true"


HIGH_IMPACT = "high-impact tactic"


def blocked(ctx: dict) -> str | None:
    """Why a burst verdict can't simply be reused for this alert (HIGH_IMPACT: only 'Needs Human Review' can)."""
    if ctx.get("injection_markers"):                 # checked first: never reused, not even for review
        return "text that tries to instruct the model"
    tactics = {m.get("tactic") for m in ctx["rule"].get("mitre") or []}
    if tactics & PROTECTED_TACTICS:
        return HIGH_IMPACT
    return None


_VOLATILE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*|\b\d{5,}\b"
    r"|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b", re.I)
DETAIL_FIELDS = ("powershell.file.script_block_hash", "file.path", "registry.path", "group.name",
                 "winlog.event_data.TargetUserName", "event.code")


def _get(src: dict, dotted: str):
    if dotted in src:
        return src[dotted]
    cur = src
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def detail_key(src: dict) -> str:
    """What an alert is about besides its program: the script, file, registry key, group and event code, with
    ids, dates and long numbers taken out. Two alerts with the same key are about the same thing."""
    parts = []
    for name in DETAIL_FIELDS:
        value = _get(src, name)
        value = value[0] if isinstance(value, list) and value else value
        parts.append(_VOLATILE.sub("#", str(value).strip().lower()) if value not in (None, "", []) else "")
    if not parts[0]:
        text = _get(src, "powershell.file.script_block_text")
        if text:
            parts[0] = hashlib.sha256(_VOLATILE.sub("#", str(text).strip().lower()).encode()).hexdigest()
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def account(user) -> str:
    """The account as the burst pattern sees it: lower case, and every computer account (NAME$) is the same."""
    user = (user or "").strip().lower()
    return "<computer account>" if user.endswith("$") else user


def _pattern(row: dict, with_detail: bool = True) -> tuple[str, dict] | None:
    """SQL condition on alerts `a` and its parameters for this alert's pattern, or None when it has none.
    with_detail=False leaves out detail_key (not known yet for alerts still waiting in the queue)."""
    params = {"siem": row.get("siem"), "rule": row.get("rule_name"), "id": row["alert_id"]}
    base = "a.siem IS NOT DISTINCT FROM %(siem)s AND a.rule_name = %(rule)s AND a.alert_id <> %(id)s"
    if row.get("process_executable"):
        params.update(exe=row["process_executable"], parent=row.get("parent_executable"))
        return (base + " AND a.process_executable = %(exe)s"
                       " AND a.parent_executable IS NOT DISTINCT FROM %(parent)s"), params
    who = account(row.get("user_name"))
    if not who:
        return None
    computer = who == "<computer account>"
    params.update(user=row.get("user_name").strip().lower())
    where = (base + " AND a.process_executable IS NULL AND "
             + ("lower(a.user_name) LIKE '%%$'" if computer else "lower(a.user_name) = %(user)s"))
    if with_detail:
        if not row.get("detail_key"):
            return None
        params.update(detail=row["detail_key"])
        where += " AND a.detail_key = %(detail)s"
    return where, params


def window_hours() -> int:
    return _int("FLOOD_WINDOW_HOURS", 24, 1, 168)


def find(conn, row: dict, review_only: bool = False) -> dict | None:
    """{'verdict': .., 'samples': [...], 'base': result} to reuse for this alert, or None to investigate.
    review_only: reuse only 'Needs Human Review' (for alerts with a high-impact tactic)."""
    pattern = _pattern(row) if enabled() else None
    if pattern is None:
        return None
    where, params = pattern
    sample = _int("FLOOD_SAMPLE", 3, 2, 20)
    recheck = _int("FLOOD_RECHECK_EVERY", 25, 5, 500)
    rows = conn.execute(f"""
        SELECT a.alert_id, a.host_name, t.verdict, t.confidence, t.result, t.model, t.created_at,
               EXISTS (SELECT 1 FROM feedback f WHERE f.alert_id = a.alert_id AND NOT f.agrees) AS disputed,
               EXISTS (SELECT 1 FROM feedback f WHERE f.alert_id = a.alert_id AND f.correct_verdict = 'True Positive')
                   AS called_tp
        FROM alerts a JOIN triage_results t ON t.alert_id = a.alert_id
        WHERE {where} AND t.created_at > NOW() - %(window)s
        ORDER BY t.created_at DESC LIMIT 200""",
        {**params, "window": timedelta(hours=window_hours())}).fetchall()
    if not rows or any(r["verdict"] == "True Positive" or r["disputed"] or r["called_tp"] for r in rows):
        return None
    full = [r for r in rows if r["model"] and (r["result"] or {}).get("investigation", {}).get("stop_reason")
            not in ("flood_reused", "suppressed")]
    if len(full) < sample:
        return None
    full_ids = {r["alert_id"] for r in full}
    since_last_full = 0
    for r in rows:                                   # newest first: reused ones since the newest full one
        if r["alert_id"] in full_ids:
            break
        since_last_full += 1
    if since_last_full >= recheck:
        log.info("flood %s: %s reused since the last full investigation, investigating this one",
                 row.get("rule_name"), since_last_full)
        return None
    recent = full[:sample]
    verdicts = {r["verdict"] for r in recent}
    if len(verdicts) != 1:
        return None
    verdict = verdicts.pop()
    if verdict not in REUSABLE or (review_only and verdict != "Needs Human Review"):
        return None
    if verdict != "Needs Human Review" and min(r["confidence"] or 0 for r in recent) < config.MIN_CONFIDENCE_TO_CLOSE:
        return None
    return {"verdict": verdict, "samples": recent, "base": recent[0]["result"] or {}, "reused_before": since_last_full,
            "by_program": bool(row.get("process_executable"))}


def waiting_siblings(conn, row: dict, limit: int = 300) -> list[str]:
    """Alerts that may be of the same pattern and are waiting in the queue now, oldest first. Without a program,
    their detail_key is not known yet: the worker works it out for each one before reusing anything."""
    pattern = _pattern(row, with_detail=False) if enabled() and (row.get("process_executable")
                                                                 or row.get("detail_key")) else None
    if pattern is None:
        return []
    where, params = pattern
    if not row.get("process_executable"):            # skip the ones already found to be about something else
        where += " AND (a.detail_key IS NULL OR a.detail_key = %(detail)s)"
        params["detail"] = row["detail_key"]
    return [r["alert_id"] for r in conn.execute(f"""
        SELECT a.alert_id FROM alerts a
        WHERE {where} AND a.status IN ('new', 'retry')
          AND (a.next_attempt_at IS NULL OR a.next_attempt_at <= NOW())
        ORDER BY a.timestamp LIMIT %(limit)s""", {**params, "limit": limit}).fetchall()]


def verdict(found: dict) -> dict:
    base, samples = found["base"], found["samples"]
    ids = ", ".join(s["alert_id"].split(":")[-1][:12] for s in samples)
    hosts = sorted({s["host_name"] for s in samples if s["host_name"]})
    conf = min(int(s["confidence"] or 0) for s in samples)
    what = ("program and parent program" if found.get("by_program", True)
            else "account, about the same script, file or event (the alert has no program)")
    summary = (f"Part of a burst: {len(samples)} alerts with the same rule and {what} were investigated "
               f"recently{' (on ' + ', '.join(hosts[:4]) + ')' if hosts else ''} and every time the verdict "
               f"was {found['verdict']}, so it was reused without a new investigation (alerts {ids}). "
               f"Earlier finding: {base.get('summary') or ''}")
    return {
        "verdict": found["verdict"], "severity": base.get("severity") or "Low", "confidence": conf,
        "summary": summary[:2000], "malicious_hypothesis": base.get("malicious_hypothesis", ""),
        "benign_hypothesis": base.get("benign_hypothesis", ""), "key_findings": [],
        "information_gaps": ["This alert itself was not investigated; open an investigated alert of the burst "
                             "for the evidence."],
        "mitre_techniques": base.get("mitre_techniques") or [], "recommended_actions": base.get("recommended_actions") or [],
        "should_escalate": False, "prompt_injection_suspected": False,
        "investigation": {"stop_reason": "flood_reused", "reused_from": [s["alert_id"] for s in samples],
                          "guardrails_applied": [f"flood guard: same verdict on {len(samples)} investigated alerts "
                                                 "of this pattern"]},
    }
