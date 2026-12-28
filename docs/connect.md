# Notifications, integrations and web search

Tell your team, sign in with your identity provider, add playbooks, and look things up safely.

[All documentation](README.md)

**On this page:** [True Positive notifications](#true-positive-notifications) · [Integrations](#integrations) · [Playbook pack](#playbook-pack) · [Single sign-on](#single-sign-on) · [Per-customer setup (MSP)](#per-customer-setup-msp) · [Own branding](#own-branding) · [Web search (optional)](#web-search-optional)

## True Positive notifications

*Pro and MSP editions.*

Notifications are off until `NOTIFY_CHANNELS` is set. Each one is saved together with the verdict and delivered
with retries (from 30 s up to 1 h apart, 8 attempts), so a mail outage delays a notification but cannot lose it.
Only verdicts stored after you turn notifications on are sent.

1. **Choose the channels**: `smtp` (plain-text email), `ntfy` (push notifications to your phone), or both. A
   self-hosted ntfy server keeps alert details on your network. With Microsoft 365, enable *Authenticated SMTP*
   for the sending mailbox (Exchange admin center → the mailbox → *Manage email apps*).
2. **Add the settings to `.env`:**
   ```ini
   NOTIFY_CHANNELS=smtp
   ARDEA_PUBLIC_URL=https://ardea.example.com
   SMTP_HOST=smtp.office365.com
   SMTP_PORT=587
   SMTP_SECURITY=starttls
   SMTP_USER=ardea@example.com
   SMTP_PASSWORD='the-password'
   SMTP_FROM=ardea@example.com
   SMTP_TO=soc@example.com,oncall@example.com
   ```
   For ntfy, add `ntfy` to `NOTIFY_CHANNELS` and set `NTFY_URL`, `NTFY_TOPIC` and, if your server uses access
   tokens, `NTFY_TOKEN`. On the public ntfy.sh, anyone who knows the topic name can read it, so make it long and
   random. High and Critical alerts are sent at the highest priority.
3. **Restart the worker and send a test message:**
   ```bash
   docker compose up -d worker
   docker compose exec worker python notifier.py          # prints "sent test via smtp"
   ```
4. **Check delivery** from time to time:
   ```sql
   SELECT status, count(*), max(last_error) FROM notifications GROUP BY 1;
   ```
   `pending` with an error is still being retried; `failed` has given up. After fixing the cause, resend them with
   `UPDATE notifications SET status='pending', attempts=0, next_attempt_at=NOW() WHERE status='failed';`

More options:

- `NOTIFY_VERDICTS=True Positive,Needs Human Review` together with `NOTIFY_MIN_SEVERITY=High` also reports serious
  alerts the model could not confirm. On CPU-only setups, many real attacks end up as *Needs Human Review*.
- `NOTIFY_DETAIL=minimal` sends only the verdict, severity, rule name and links, without hostnames, users or the
  summary. Use it when mail goes through a cloud provider.

## Integrations

*Pro and MSP editions.* Add the channels you use to `NOTIFY_CHANNELS` (comma list) and fill in their settings
in `.env`. They use the same rules as e-mail: `NOTIFY_VERDICTS`, `NOTIFY_MIN_SEVERITY` and `NOTIFY_DETAIL`, and
every message is queued and retried.

| Channel | Settings | What arrives |
|---|---|---|
| `slack` | `SLACK_WEBHOOK_URL` (incoming webhook) | Message with the verdict and buttons to Ardea and Kibana |
| `teams` | `TEAMS_WEBHOOK_URL` (Workflows: *when a webhook request is received*, post a card) | Adaptive card |
| `webhook` | `WEBHOOK_URL`, optional `WEBHOOK_SECRET` | JSON `{"event": "ardea.verdict", "payload": {...}}`, signed with `X-Ardea-Signature: sha256=<HMAC>` |
| `jira` | `JIRA_URL`, `JIRA_USER`, `JIRA_API_TOKEN`, `JIRA_PROJECT`, `JIRA_ISSUE_TYPE` | One issue per verdict, labelled `ardea` |
| `thehive` | `THEHIVE_URL`, `THEHIVE_API_KEY` | One TheHive 5 alert per verdict (never twice for the same alert) |

Test them with `docker compose exec worker python notifier.py` (all configured channels) or
`... python notifier.py slack`. Alert text is untrusted, so it is escaped for each channel: it cannot create
links or mentions in Slack or Teams. With the egress lockdown, set `NOTIFY_PROXY=http://egress-proxy:3128` and
add the hosts you use (for example `hooks.slack.com`) to `egress-proxy/squid.conf`.

## Playbook pack

*Pro and MSP editions.*

The playbook pack adds ready-made playbooks (pre-collected evidence plus guidance on what is benign and what
is not) for 30 common, noisy Elastic prebuilt rules, such as *Suspicious MS Office Child Process*,
*Startup or Run Key Registry Modification*, *Svchost spawning Cmd* and *Whoami Process Activity*, plus
guidance per MITRE tactic.

**Installing it.** As an admin, open **Settings → Playbook pack** and click **Install the latest pack**. The
worker asks the Ardea pack server (`packs.ardeasecurity.com`) for the newest pack, sending only your licence
key (or offline licence) and the installed version, checks the pack's signature and uses it from the next
alert. With **Install new packs automatically** on (the default), it checks once a day and installs each
monthly update itself. The same tab shows which rules and tactics the installed pack covers, and its history:
remove the newest version to go back to the one before.

**Without internet access**, download the `.ardpack` file from your customer portal on another computer and
upload it on the same tab, or put it in `packs/`. With the egress lockdown, allow `packs.ardeasecurity.com`
in `egress-proxy/squid.conf` and set the proxy on the Licence tab.

The pack is signed: a modified pack is refused, because playbook text is shown to the model as trusted
guidance. Your own `worker/playbooks.yaml` always wins over the pack for the same rule or tactic, so you can
copy any playbook from the pack there and adapt it. Rule policies such as *Credential Access is never
closed automatically* in your file cannot be relaxed by the pack.

## Single sign-on

*Pro and MSP editions.*

Analysts can sign in through your identity provider (Authentik, Authelia, Keycloak with oauth2-proxy, ...)
instead of an Ardea password. Caddy asks the identity provider (`forward_auth`) and passes the username to
Ardea, which signs in the Ardea user with **exactly that username**. Accounts are not created
automatically: create each user on the **Users** page first, so you still decide who gets in and with which
role.

1. Uncomment the `forward_auth` block in [`caddy/Caddyfile`](../caddy/Caddyfile) and point it at your identity
   provider. The header must arrive as `X-Ardea-User`; Caddy always removes that header from browser
   requests first, so it cannot be forged.
2. Set `ARDEA_SSO=true` in `.env` and run `docker compose up -d`.

Local passwords keep working as a fallback (for example while the identity provider is down). Signing out of
Ardea signs you straight back in while your identity provider session lasts; sign out there to end it.

## Per-customer setup (MSP)

*MSP edition.* Each SIEM in `siems/siems.json` can carry its own settings:

```json
{"id": "acme", "name": "Acme Ltd", "url": "...", "fetcher_api_key": "...", "worker_api_key": "...",
 "context": ["Acme backups run nightly as svc.acmebackup", "10.9.0.5 is Acme's vulnerability scanner"],
 "notify": {"smtp_to": ["soc@acme.example"], "slack_webhook_url": "https://hooks.slack.com/services/...",
            "teams_webhook_url": "", "webhook_url": "", "webhook_secret": ""},
 "report_to": ["it-manager@acme.example"]}
```

- **`context`**: environment facts the model uses only for this customer's alerts.
- **`siems/<id>.playbooks.yaml`**: playbooks for this customer only (same layout as `worker/playbooks.yaml`).
  They win over your general playbooks and the pack. A tactic you marked `never_auto_close` stays so.
- **`notify`**: this customer's verdicts also go to their own e-mail, Slack, Teams or webhook, in addition to
  your channels.
- **`report_to`**: with `ARDEA_REPORTS` set, this customer gets their own report e-mail, with only their
  alerts and under your brand name.
- **Customer portal**: create **viewer** accounts limited to the customer's SIEM (Users page). They see only
  their own alerts and their own Insights report.
- **Usage export**: Users page → `/admin/usage.csv?month=2026-11` gives alerts per customer per month, for
  your invoicing.
- **Settings templates**: *Settings → SIEMs → Settings templates*. Save the alerts index, event indices,
  facts, report recipients and alert e-mail that many customers share, then tick the SIEMs and **Apply**. Facts
  are added to each customer's own (or replace them, if the template says so); every other value set in the
  template replaces the customer's; empty fields are left alone. Mark one template to start every new SIEM from
  it. API keys and webhooks are never part of a template. Applying copies the values, so changing a template
  later changes nothing until you apply it again. (SIEMs from `siems/siems.json` are edited in that file.)

## Own branding

*MSP edition.* Set `ARDEA_BRAND_NAME` in `.env` and put your logo in `branding/` as `logo.png`, `logo.jpg`
or `logo.webp` (at most 512 KB; SVG is not accepted). Then run `docker compose up -d publisher`.

## Web search (optional)

Web search lets the model look up public indicators: IP and domain reputation, file hashes, CVEs, MITRE
techniques and well-known file names. It is the only feature that sends data to the internet, so it is off by
default and protected in several layers:

- the model cannot write free-text queries, only typed indicators, and every query is checked in code: hostnames,
  usernames, internal IPs and domains, paths, e-mail addresses and secrets are rejected
- results are reduced to titles and short snippets (pages are never opened) and are marked as untrusted data
- every query is logged in the `outbound_requests` table, with hourly and daily limits

### With SearXNG (free)

SearXNG is a self-hosted search engine that forwards queries to DuckDuckGo, Bing, Brave and Wikipedia
([`searxng/settings.yml`](../searxng/settings.yml)). It is included as the optional `search` profile and has no
published port, so only the worker can use it.

1. **List what must never leave your network** in `.env`. Any query containing one of these is rejected:
   ```ini
   INTERNAL_DOMAINS=example.com,example.local,corp
   SENSITIVE_TERMS=example,<AD NetBIOS name>,<Microsoft 365 tenant name>,<customer names>,<project names>
   ```
2. **Turn on SearXNG in dry-run mode.** Queries are checked and logged, but nothing is sent:
   ```ini
   COMPOSE_PROFILES=search
   WEB_SEARCH_PROVIDER=searxng
   SEARXNG_URL=http://searxng:8080
   SEARXNG_SECRET=<output of: openssl rand -hex 32>
   WEB_SEARCH_DRY_RUN=true
   WEB_SEARCH_KINDS=ip,domain,hash,cve,mitre,filename
   ```
   ```bash
   docker compose up -d
   docker compose exec worker python -c "import websearch; print(websearch.search('MITRE ATT&CK T1202', 3)['result_count'])"
   ```
   The second command sends one generic test query to check that SearXNG works. It should print a number above 0.
3. **Review the logged queries for about a week:**
   ```sql
   SELECT created_at, alert_id, query FROM outbound_requests WHERE status = 'dry_run' ORDER BY created_at DESC;
   ```
   Add anything that identifies your organisation to `SENSITIVE_TERMS`, then run `docker compose up -d worker`.
4. **Block direct internet access from the worker** (below), then set `WEB_SEARCH_DRY_RUN=false` and run
   `docker compose up -d worker`.

The free-text kinds `command_pattern` and `error_text` are off by default. Add them to `WEB_SEARCH_KINDS` only after
a dry run with them shows clean queries.

### With the Brave Search API

Brave has its own index and a single API host, which is simpler to firewall. Get a key at
https://api-dashboard.search.brave.com, then set `WEB_SEARCH_PROVIDER=brave`, `BRAVE_API_KEY=...` and
`EGRESS_PROXY=http://egress-proxy:3128`, and add `egress` to `COMPOSE_PROFILES`. The bundled squid proxy
([`egress-proxy/squid.conf`](../egress-proxy/squid.conf)) only allows HTTPS to `api.search.brave.com`.

### Blocking direct internet access

Docker containers can reach the internet by default. [`egress-proxy/firewall.sh`](../egress-proxy/firewall.sh)
restricts the `lan` network (worker and fetcher) to Elasticsearch, Ollama and your mail server, and rejects
everything else. Web search then only works through SearXNG or the squid proxy. Run it as root on the Docker host
with IP addresses, not host names:

```bash
sudo ELASTIC=10.0.0.5:9200 OLLAMA=10.0.0.11:11434 SMTP=10.0.0.25:587 ./egress-proxy/firewall.sh
docker compose exec worker python -c "import requests; requests.get('https://example.com', timeout=5)"   # must fail
```

Docker recreates its firewall chain when it restarts, so run the script from a systemd unit with
`After=docker.service`. `sudo ./egress-proxy/firewall.sh --remove` removes the rules.

The `lan` and `egress` networks use `172.30.10.0/24` and `172.30.20.0/24`. If these clash with your network, change
`ARDEA_LAN_SUBNET` and `ARDEA_EGRESS_SUBNET` before the first start.
