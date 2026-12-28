# Alert noise report

A free, read-only check of your Elastic Security alerts. In about a minute it tells you:

- how many alerts you had in the last 30 days, and how many are still open
- which rules make the most noise, and on how many hosts
- how many alerts were **repeats**: the same rule on the same host, with the same program and user
- roughly how many hours that cost, and which patterns are worth a rule exception

**No terminal? Use the web page:** [ardeasecurity.com/alert-noise-check](https://ardeasecurity.com/alert-noise-check).
You copy one query into Kibana's Dev Tools (or Wazuh's), paste the answer, and see the result. The page is not
allowed to connect to any server, so your data stays in your browser. It is one file,
[alert-noise-check.html](alert-noise-check.html): save it and it also works offline.

The script below gives a little more detail. It needs only Python 3.8 or newer. Nothing to install, and you
don't need Ardea or an AI model.

```bash
curl -fsSLO https://raw.githubusercontent.com/GikaBites/Ardea/main/noise-report/ardea-noise-report.py
python3 ardea-noise-report.py --url https://your-elastic:9200
```

It asks for an Elastic API key (or set `ELASTIC_API_KEY`). The key only needs **read** access to the alerts
index `.alerts-security.alerts-default*`. Ardea's [key for collecting alerts](../docs/install.md#2-create-two-read-only-elastic-api-keys)
is exactly that. Useful options: `--days 7`, `--minutes 3` (time to look at one alert), `--insecure` for a
test cluster with a self-signed certificate, `--ca ca.crt` for your own CA, `--json` for the raw numbers.

**What it does and doesn't do.** It runs a handful of count searches (`size: 0`, so no alert content is
read) and prints the result in your terminal. It writes nothing to Elastic and sends nothing anywhere else.
Building-block alerts are left out, as in Kibana's alert list. The repeat numbers are a simple count, not a
verdict: a repeating alert can still be an attack.

Example (from a test cluster with made-up alerts):

```
THE 5 NOISIEST RULES
Rule                                          Alerts  Share  Hosts  Repeats
------------------------------------------------------------------------------
Enumeration of Privileged Local Groups           534    45%      2     100%
Unusual Parent-Child Relationship                229    19%      5      24%
...
REPEATS
634 alerts (54%) were repeats: the same rule on the same host,
with the same program and user, seen 5 or more times in 30 days.
TIME
At 5 minutes to look at each alert (change with --minutes), that is about 98 hours
in 30 days, and 53 hours of it went on repeats. 594 alerts are still open.
```
