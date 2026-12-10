#!/usr/bin/env python3
"""Ardea alert noise report: how many Elastic Security alerts you had, which rules make the most noise,
how much of it repeats, and roughly how much time it costs.

Read-only. It runs a few search requests against your alerts index and prints a report in the terminal.
Nothing is sent anywhere else and nothing is written to Elastic. Python 3.8+ only, no packages to install.

    python3 ardea-noise-report.py --url https://elastic.example.com:9200
    (it asks for an API key; or set ELASTIC_API_KEY)

The key only needs read access to the alerts index. Ardea's "key for collecting alerts" is enough:
https://github.com/GikaBites/Ardea#2-create-two-read-only-elastic-api-keys
"""
import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

ALERTS_INDEX = ".alerts-security.alerts-default*"
RULE = "kibana.alert.rule.name"
STATUS = "kibana.alert.workflow_status"
SEVERITY = "kibana.alert.severity"
HOST = "host.name"
PROGRAM = "process.executable"
USER = "user.name"
DEMO_URL = "https://codespaces.new/GikaBites/Ardea?quickstart=1"
SITE_URL = "https://ardeasecurity.com/?ref=noise-report"


class ElasticError(Exception):
    pass


def search(args, body):
    url = args.url.rstrip("/") + "/" + args.index + "/_search"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": args.auth})
    ctx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=args.timeout, context=ctx) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:300]
        if e.code in (401, 403):
            raise ElasticError(f"Elastic refused the key ({e.code}). It needs read access to {ALERTS_INDEX}. {detail}")
        raise ElasticError(f"Elastic answered {e.code}: {detail}")
    except ssl.SSLError as e:
        raise ElasticError(f"HTTPS certificate problem: {e}. Use --ca your-ca.crt, or --insecure for a test cluster.")
    except urllib.error.URLError as e:
        raise ElasticError(f"Could not reach {args.url}: {e.reason}")


def base_query(args):
    return {"bool": {
        "filter": [{"range": {"@timestamp": {"gte": f"now-{args.days}d"}}}],
        # building-block alerts are hidden in Kibana's alert list, so they are left out here too
        "must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}],
    }}


def collect(args):
    q = base_query(args)
    overview = search(args, {
        "size": 0, "track_total_hits": True, "query": q,
        "aggs": {
            "status": {"terms": {"field": STATUS, "size": 5}},
            "severity": {"terms": {"field": SEVERITY, "size": 5}},
            "hosts": {"cardinality": {"field": HOST}},
            "rules_count": {"cardinality": {"field": RULE}},
            "per_day": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day"}},
            "rules": {"terms": {"field": RULE, "size": args.top}, "aggs": {
                "hosts": {"cardinality": {"field": HOST}},
                "severity": {"terms": {"field": SEVERITY, "size": 1}},
                "status": {"terms": {"field": STATUS, "size": 5}},
            }},
        },
    })
    total = overview["hits"]["total"]["value"]
    rules = overview["aggregations"]["rules"]["buckets"]

    # Repeats: the same rule on the same host, with the same program (or user, when there is no program),
    # seen at least --repeat times in the period.
    repeats_by_rule = {}
    for b in rules:
        res = search(args, {
            "size": 0, "query": {"bool": {"filter": q["bool"]["filter"] + [{"term": {RULE: b["key"]}}],
                                          "must_not": q["bool"]["must_not"]}},
            "aggs": {"patterns": {"multi_terms": {
                "terms": [{"field": HOST, "missing": "-"}, {"field": PROGRAM, "missing": "-"},
                          {"field": USER, "missing": "-"}],
                "size": 1000, "min_doc_count": args.repeat}}},
        })
        buckets = res["aggregations"]["patterns"]["buckets"]
        top = buckets[0] if buckets else None
        repeats_by_rule[b["key"]] = {
            "repeats": sum(p["doc_count"] for p in buckets),
            "top_pattern": top["key"] if top else None,
            "top_pattern_count": top["doc_count"] if top else 0,
        }
    return overview, total, rules, repeats_by_rule


def pct(part, whole):
    return f"{(100.0 * part / whole):.0f}%" if whole else "0%"


def hours(n_alerts, minutes):
    return n_alerts * minutes / 60.0


def short(text, width):
    text = str(text)
    return text if len(text) <= width else text[: width - 1] + "…"


def report(args, overview, total, rules, repeats_by_rule):
    aggs = overview["aggregations"]
    days = args.days
    out = []
    w = out.append
    w("")
    w("ARDEA ALERT NOISE REPORT")
    w(f"Elastic: {args.url}   period: last {days} days   (read-only; nothing was sent anywhere)")
    w("=" * 78)
    if total == 0:
        w("No detection alerts in this period. Check --days, or that your detection rules are turned on.")
        return "\n".join(out)

    busiest = max(aggs["per_day"]["buckets"], key=lambda b: b["doc_count"])
    status = {b["key"]: b["doc_count"] for b in aggs["status"]["buckets"]}
    sev = {b["key"]: b["doc_count"] for b in aggs["severity"]["buckets"]}
    w(f"Alerts:          {total:,}  (about {total / max(days, 1):.0f} a day; busiest day "
      f"{busiest['key_as_string'][:10]} with {busiest['doc_count']:,})")
    w(f"Rules that fired: {aggs['rules_count']['value']:,}    hosts with alerts: {aggs['hosts']['value']:,}")
    w("Severity:        " + "   ".join(f"{k} {sev.get(k, 0):,}" for k in ("critical", "high", "medium", "low")))
    w(f"Status now:      open {status.get('open', 0):,}   acknowledged {status.get('acknowledged', 0):,}   "
      f"closed {status.get('closed', 0):,}")
    still_open = status.get("open", 0)
    w("")

    w(f"THE {len(rules)} NOISIEST RULES")
    w(f"{'Rule':44} {'Alerts':>7} {'Share':>6} {'Hosts':>6} {'Repeats':>8}")
    w("-" * 78)
    total_repeats = 0
    for b in rules:
        rep = repeats_by_rule[b["key"]]["repeats"]
        total_repeats += rep
        w(f"{short(b['key'], 44):44} {b['doc_count']:>7,} {pct(b['doc_count'], total):>6} "
          f"{b['hosts']['value']:>6,} {pct(rep, b['doc_count']):>8}")
    top_share = sum(b["doc_count"] for b in rules[:3])
    w("")
    w(f"The top 3 rules made {pct(top_share, total)} of all alerts.")
    w("")

    w("REPEATS")
    w(f"{total_repeats:,} alerts ({pct(total_repeats, total)}) were repeats: the same rule on the same host,")
    w(f"with the same program and user, seen {args.repeat} or more times in {days} days.")
    biggest = sorted(((r["top_pattern_count"], name, r["top_pattern"]) for name, r in repeats_by_rule.items()
                      if r["top_pattern"]), reverse=True)[:3]
    if biggest:
        w("Biggest repeating patterns (good candidates for a rule exception or automatic triage):")
        for count, name, (host, program, user) in biggest:
            w(f"  {count:>6,} x  {short(name, 40)}")
            def show(v):
                return "(none)" if v == "-" else v
            w(f"           host {short(show(host), 28)}  program {short(show(program), 40)}  user {short(show(user), 20)}")
    w("")

    w("TIME")
    w(f"At {args.minutes:g} minutes to look at each alert (change with --minutes), that is about "
      f"{hours(total, args.minutes):,.0f} hours")
    w(f"in {days} days, and {hours(total_repeats, args.minutes):,.0f} hours of it went on repeats. "
      f"{still_open:,} alerts are still open.")
    w("")

    w("WHAT YOU CAN DO")
    w("1. Tune the top repeating patterns: in Kibana, open the rule > Rule exceptions, and add the")
    w("   host and program above when you are sure they are harmless.")
    w("2. Let a local AI model check the rest. Ardea investigates each new alert with read-only")
    w("   queries, cites the log events it used, and closes only what its safety rules allow.")
    w("   Anything new or high-impact goes to a person. Free Community edition, runs on your own")
    w("   server, and no alert data leaves your network.")
    w(f"   Try it in your browser (2 minutes):  {DEMO_URL}")
    w(f"   More:                                {SITE_URL}")
    w("")
    w("The repeat numbers are a simple count, not a verdict: a repeating alert can still be an attack.")
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description="Read-only report on your Elastic Security alert noise.")
    p.add_argument("--url", default=os.environ.get("ELASTIC_URL"), help="Elasticsearch URL (or ELASTIC_URL)")
    p.add_argument("--days", type=int, default=30, help="how many days back (default 30)")
    p.add_argument("--top", type=int, default=10, help="how many rules to list (default 10)")
    p.add_argument("--repeat", type=int, default=5, help="seen this many times = a repeat (default 5)")
    p.add_argument("--minutes", type=float, default=5, help="minutes to look at one alert (default 5)")
    p.add_argument("--index", default=ALERTS_INDEX, help=f"alerts index (default {ALERTS_INDEX})")
    p.add_argument("--ca", help="CA certificate file for a self-signed Elastic")
    p.add_argument("--insecure", action="store_true", help="do not check the HTTPS certificate (test clusters)")
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--json", action="store_true", help="print the raw numbers as JSON instead")
    args = p.parse_args(argv)

    if not args.url:
        p.error("give --url https://your-elastic:9200 (or set ELASTIC_URL)")
    key = os.environ.get("ELASTIC_API_KEY")
    if key:
        args.auth = f"ApiKey {key}"
    elif os.environ.get("ELASTIC_USER"):
        pw = os.environ.get("ELASTIC_PASSWORD") or getpass.getpass("Elastic password: ")
        args.auth = "Basic " + base64.b64encode(f"{os.environ['ELASTIC_USER']}:{pw}".encode()).decode()
    else:
        key = getpass.getpass("Elastic API key (encoded, read access to the alerts index; not shown): ").strip()
        if not key:
            p.error("an API key is needed (or ELASTIC_USER and ELASTIC_PASSWORD)")
        args.auth = f"ApiKey {key}"

    try:
        overview, total, rules, repeats = collect(args)
    except ElasticError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"days": args.days, "alerts": total,
                          "rules": [{"name": b["key"], "alerts": b["doc_count"], "hosts": b["hosts"]["value"],
                                     "repeats": repeats[b["key"]]["repeats"]} for b in rules]}, indent=2))
    else:
        print(report(args, overview, total, rules, repeats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
