# Using Ardea

The console, users and roles, incidents, the queue, reports, and isolating machines.

[All documentation](README.md)

**On this page:** [The Alerts page](#the-alerts-page) · [Status bar](#status-bar) · [Ask about this alert](#ask-about-this-alert) · [Users and roles](#users-and-roles) · [Inspecting the database](#inspecting-the-database) · [Incidents](#incidents) · [Queue and response deadlines](#queue-and-response-deadlines) · [NIS2 report drafts and incident export](#nis2-report-drafts-and-incident-export) · [Monitoring and handover digest](#monitoring-and-handover-digest) · [Reports and insights](#reports-and-insights) · [Isolating machines](#isolating-machines)

## The Alerts page

The **Alerts** page has three parts:

- **Verdict tiles** with live counts: all alerts, True Positive, Needs Review, Benign Positive, False Positive and
  alerts to escalate. Click a tile to show only those alerts; click it again to show all.
- **Filters**: free-text search (press `/` to jump to it), time range (24 hours, 7 days, 30 days, all), verdict,
  severity and escalation chips (click to show only, Shift+click to hide), sorting (newest, highest severity,
  highest confidence), a **SIEM** selector (all SIEMs or one; shown when there is more than one) and, under
  *More filters*, a confidence range. The address bar keeps the filters, so a
  bookmark or shared link opens the same view.
- **The alert list**: one row per alert with verdict, severity, rule, host, confidence, merged duplicates, an
  escalation flag, the time and a one-line summary. New alerts appear at the top as they are triaged.

Click an alert to open it: summary, key findings with the evidence they rely on, the best malicious and benign
explanations, recommended actions, information gaps, MITRE ATT&CK techniques, safety checks that changed the
verdict, a link to Kibana and the alert ID (click to copy). **Investigation trail** shows every step: each query
with its arguments and result, and every model turn.

Analysts and admins can use the 👍 / 👎 buttons, and pick the correct verdict on 👎. Feedback is shown to the model when similar alerts
come in later. If an analyst marked a similar alert True Positive, the new one is never closed automatically.

## Status bar

The thin bar under the navigation shows, on every page and for every edition, what Ardea is doing now:

- **Worker**: the alert it is investigating (rule and host, link to the alert), the current step such as
  *reading the process tree*, the step count and how long it has been working; or that it is waiting for alerts,
  answering a question, running a settings test, or waiting for the AI model.
- **Fetcher**: how many new alerts the last collection brought, which SIEMs could not be reached, and when the
  next collection is.
- **Queue**: how many alerts wait to be investigated, with an estimate from the last 20 investigations. Hover for
  how many wait for a retry and how long the oldest has waited.

A part turns red when something looks stuck: an investigation running far past its time limit, a worker that
has not reported for 3 minutes, or a collection more than 5 minutes overdue. Users limited to some SIEMs see only
their SIEMs' queue, and no rule or host names from other SIEMs.

## Ask about this alert

*Pro.* Analysts and admins can ask a follow-up question in the alert's **Ask about this alert** box, such as
"Did this account log on anywhere else that day?" or "Why was this not closed?". The worker answers between
alerts, from the original investigation's evidence (E1, E2, …) and at most 4 new read-only queries in the same
SIEM, under the same scope rules as the triage (new evidence: Q1, Q2, …). Every statement cites its evidence;
citations that do not exist are removed and the answer says so. An answer never changes the verdict, never
closes anything and never searches the web; questions and answers are kept with the alert, apart from its
investigation trail. Viewers can read the answers. At most 10 questions per user per 10 minutes.

## Users and roles

| Role | Can |
|---|---|
| **Viewer** | See alerts, verdicts and investigation trails. |
| **Analyst** | Everything a viewer can, plus give feedback on verdicts (👍 / 👎). |
| **Admin** | Everything an analyst can, plus manage users. |

Admins manage accounts on the **Users** page: create a user (with a generated one-time password that is shown
once), change a role, reset a password, disable, enable or delete an account. Every new or reset account must
choose its own password at its next sign-in, and a role change, reset or disable signs that user out everywhere.
Ardea always keeps at least one active admin, and admins cannot change, disable or delete their own account.
The same page shows recent account activity: sign-ins, failed attempts, lockouts and changes.

**SIEM access** (with [several SIEMs](install.md#several-siems)): when you create a user, tick *All SIEMs* or only the SIEMs
they may see; change it later in the *SIEMs* column. A user sees only those SIEMs' alerts, counts, investigation
trails and SIEM filter, and can give feedback only on them. *All SIEMs* includes SIEMs added later; admins always
see every SIEM. Changing a user's SIEMs signs them out. Notifications (email / ntfy) are not filtered per user: they
go to the addresses in `.env`.

Sign-in protection:

- passwords are stored as scrypt hashes and must be at least 12 characters, without the username
- after 5 wrong passwords an account is locked for 15 minutes (`MAX_FAILED_LOGINS`, `LOCKOUT_MINUTES`)
- sessions end after 8 hours without activity and always after 24 hours (`SESSION_IDLE_MINUTES`,
  `SESSION_MAX_HOURS`); signing out ends the session on the server
- session cookies are HTTPS-only and not readable by scripts, and every change requires a per-session token

If nobody can sign in as an admin any more, reset a password from the server:

```bash
docker compose exec publisher python manage.py list-users
docker compose exec publisher python manage.py reset-password admin     # prints a new one-time password
```

## Inspecting the database

To inspect the queue and results:

```bash
docker exec -it Ardea_postgres psql -U <POSTGRES_USER> -d <POSTGRES_DB>
```
```sql
SELECT status, count(*) FROM alerts GROUP BY 1;            -- new / processing / retry / done / failed
SELECT verdict, count(*) FROM triage_results GROUP BY 1;
SELECT alert_id, last_error FROM alerts WHERE status = 'failed' ORDER BY timestamp DESC LIMIT 20;
```

An alert is never dropped. After 3 failed attempts it is published as *Needs Human Review* with the reason. If
Ollama is unreachable, alerts wait in the queue until it is back.

## Incidents

*Pro and MSP editions.*

**Incidents** groups alerts that belong together. Two alerts join the same incident when they come from the
same SIEM and share a host or a user account, the second within an hour of the previous one on that host or
account. Chains are followed: a phishing alert on a laptop, a credential dump on the same laptop and a remote
logon to a server with the same account become one incident across two hosts. Service and machine accounts
(SYSTEM, `HOST$`, `LOCAL SERVICE`…) never link alerts, or everything would join one incident.

The **Incidents** page lists incidents with two or more alerts, those that need a person first, with their
time span, hosts, accounts and verdicts. An incident's page shows one timeline with every alert's verdict
and summary, the rules involved and the MITRE techniques found. In the alert list, an alert that is part of
an incident links to it. Every alert keeps its own verdict and evidence: grouping changes nothing about
triage.

**Closing an incident.** Analysts and admins can close an incident on its page (**Close this incident**), or
several at once from the list (tick them, *Close, with the outcome and note*). Choose the outcome (resolved,
false positive, expected activity, duplicate, risk accepted) and add a note. A closed incident moves from
*Need a person* to *Closed by a person*, and its page shows who closed it, when and why. With the queue on,
its alerts that need a person are resolved in the queue with the same note. An incident whose alerts were all
resolved in the queue or reviewed by an analyst counts as handled too. If a new alert that needs a person
joins a closed incident, it goes back to *Need a person*, marked *New alerts since it was closed*. **Reopen**
undoes a closure. Every close and reopen is kept in the incident's history.

## Queue and response deadlines

*Pro and MSP editions.* Deadlines are set under **Settings → Response deadlines**.

Every alert that needs a person (True Positive, Needs Human Review) gets a deadline from its severity,
counted from the alert's time: by default 1 hour for Critical, 4 hours for High, 24 hours for Medium and 3
days for the rest. The **Queue** page lists those alerts, most urgent first, with *Mine*, *Unassigned* and
*Everything open* views. Analysts and admins take an alert, assign it to a colleague who can see that SIEM,
mark it in progress and resolve it with a note. For bulk work, tick several alerts (or **All**) in the queue,
or tick incidents on the **Incidents** page to act on every alert that needs a person in them; an incident's
own page does the same for that incident. An alert also counts as done once an analyst gives feedback on its
verdict.

Teams that track work elsewhere can switch the queue off (**Use the queue** on the same Settings tab): the
Queue page, assignments, deadlines and overdue messages disappear, and nothing is deleted.

When an alert passes its deadline without being resolved, one message goes to the notification channels
(switch it off on the same Settings tab). Who did what is kept with each alert, and the incident page shows
it.

## NIS2 report drafts and incident export

*Pro and MSP editions.*

**NIS2 drafts.** On an incident's page, **Draft a NIS2 report** fills in the early warning (24 hours), the
incident notification (72 hours) and the final report (one month after the notification) from what the
investigation found: times, affected hosts and accounts, MITRE techniques, indicators of compromise quoted in
the evidence, recommended measures and resolution notes. Everything only a person can know (service impact,
users affected, cross-border impact) is marked `[TO COMPLETE: …]`. No language model writes the draft: it
repeats the investigation's own findings. Copy it or download it as text. Your organisation's name, contact
and authority go under **Settings → NIS2 reports**. It is a draft, not legal advice: your national
authority's form decides what is sent.

**Export.** **Export (ZIP)** downloads the incident as `report.md`, `timeline.csv`, `incident.json` and every
alert's full investigation trail with analyst feedback, for a customer, an auditor or the authorities.
**Print or save as PDF** prints the incident page without the console around it. Exports are recorded in
the audit log.

## Monitoring and handover digest

*Pro and MSP editions; watched hosts: MSP.* Set up under **Settings → Monitoring and digest**.

**Silent sources.** A SIEM that stops receiving events raises no alerts, so nobody notices. Every 15 minutes
the worker asks each SIEM, read-only, for its newest event. No events for 2 hours (adjustable; 0 turns it
off), or a SIEM that cannot be reached twice in a row, sends one warning to the notification channels and
shows a banner in the console until it recovers. Recovery is announced too.

**Watched hosts (MSP).** List hosts that must never go quiet, such as `dc-*` or `srv-sql-01`. When one sends
no events for an hour (adjustable), you are told: an endpoint agent that stops reporting can be a crash, a
shutdown, or an attacker disabling it.

**Handover digest.** Once a day at the hour you choose, a summary of the last 24 hours goes to the
notification channels (e-mail, ntfy, Slack, Teams, webhook): alerts triaged and closed, the rules closed most
often, what still waits for a person with the most severe first, incidents with several alerts, and sources
that went quiet. **Send a digest now** shows what it looks like.

## Reports and insights

*Pro and MSP editions.* Open **Insights** in the top menu.

- **Report**: for the last 7, 30 or 90 days or any month: alerts triaged, closed automatically, sent to a
  person, true positives (listed), analyst time saved, analyst agreement and how often closures were right,
  and the noisiest rules. **Print or save as PDF** gives a clean one-page report for management.
- **Trends**: verdicts per week for the last 12 weeks, analyst agreement and median time per alert.
- **Scheduled e-mails**: set `ARDEA_REPORTS=weekly` or `monthly` (and optionally `ARDEA_REPORT_TO`). The
  worker e-mails the key figures and a link to the full report on Monday or on the 1st, through your SMTP
  settings. Each report is sent once.

"Time saved" is an estimate: alerts closed automatically × `ARDEA_MINUTES_PER_ALERT` (default 10). Set it to
what a first look at an alert takes your analysts. Users restricted to some SIEMs only see those SIEMs'
figures.

### Rule-tuning advisor

*Insights → Rule tuning*, for analysts and admins. It lists alert patterns from the last 30 days (same rule,
program, parent program and account) that Ardea closed every time, at least 5 times, and no analyst disputed.
For each one it writes the matching Elastic **rule exception** as a request ready to paste into Kibana
**Dev Tools** (Management → Dev Tools): click *Copy for Dev Tools*, paste it into the Console and press ▶. The
page explains the steps at the top. When the rule's Kibana id is known (alerts collected from this version on),
it is one request; for older alerts a first request looks the id up. Use a Kibana login that may edit rules.
You can also add the exception by hand in Kibana → Security → Rules → the rule → Rule exceptions, or filter the
list by host or program to make an exception for one host only. Patterns of credential access, lateral
movement, impact and exfiltration rules, and any pattern that ever had a true positive or a review verdict,
are never suggested. Check each suggestion before adding it: an exception stops the rule from alerting on
that pattern.

Only alerts collected by this version have the process details the advisor needs.

### Suppressions

*Insights → Suppressions*, Pro, for analysts and admins. Rule tuning needs a change in Kibana; a suppression
stays inside Ardea. Suggestions come from your analysts' feedback, not from the model: a pattern (same rule,
program, parent program and account in one SIEM) that analysts called Benign or False Positive at least 3 times in
30 days, never a True Positive, with no unreviewed True Positive verdict and no high-impact tactic. Patterns the
model keeps sending for review come first, because they cost a person the most time.

Create one with a reason (shown on every alert it closes), the verdict, optionally only for the one host, and an
expiry (90 days by default, at most a year). A matching alert is closed at once without the model, with the
summary *Closed by suppression #n … (created by …, expires …)*, and sends no notification. Alerts with
credential access, lateral movement, impact or exfiltration tactics, or with text that tries to instruct the
model, are always investigated. The page shows how many alerts each suppression closed and when it last did;
**Revoke** ends one immediately. Creating and revoking are recorded in the audit log.

## Isolating machines

Ardea can cut a machine off the network with Elastic Defend's host isolation. Isolated machines can still talk
to Elastic, so you can investigate and release them. This is the only thing Ardea can change, and only if you
add a key for it: without one, Ardea stays read-only.

**Set it up** under **Settings → SIEMs → Isolate machines**:

1. **Where your machines are managed.** Add the Kibana where Fleet and the Elastic Defend integration run. It
   can be one of your SIEMs, or a cluster that is not a SIEM in Ardea at all: for example agents enrolled in an
   Elastic Cloud cluster whose logs go to a self-hosted SIEM. Tick the SIEMs whose machines it manages. The page
   shows how to create the key: a Kibana role with **Endpoint List: Read**, **Host Isolation: All** and
   **Response Actions History: Read** (plus the cluster privilege `manage_own_api_key`, so the user can make its
   own key), a user with that role, and an API key made by that user. Click **Test**.
2. **Isolation rules** (Pro and MSP). Each rule says when a machine is isolated: as soon as an alert arrives
   (for example ransomware alerts), or after Ardea's verdict (for example True Positive, at least 80% sure). It
   can be limited by Elastic rule name, the rule's severity, machine names and SIEMs.

Safety, in code: rules start in **practice mode** (they only write down which machines they would isolate);
machines on the **never isolate** list (domain controllers, important servers) are skipped; at most **3 machines
per hour** are isolated by rules (adjustable), the rest are skipped and the team is told; a rule only looks at
alerts collected after it was saved, and never at an alert older than 24 hours.

**The Isolated machines page** (every edition) lists every isolated machine, including ones isolated directly
in Elastic, who isolated it and why, with a **Release** button (analysts and admins) and the history. You can
also isolate a machine by hand there, or with **Isolate this machine…** on an alert (analysts and admins, with a
reason; the machine is found by the alert's agent ID or host name). When that machine is already isolated, the
alert shows **Release this machine…** instead, and while a request is on its way it says so. The list is read from Elastic every 5 minutes, or at once with
**Refresh from Elastic**. Every isolate and release is written to the comment of the Elastic response action and
to Ardea's audit log.
