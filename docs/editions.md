# Editions: Community, Pro and MSP

[All documentation](README.md)

**On this page:** [What each edition has](#what-each-edition-has) · [The first 30 days](#the-first-30-days) · [Prices](#prices) · [Activating a licence](#activating-a-licence)

## What each edition has

Ardea is free to use for one Elastic cluster. Pro adds what a team needs around the verdicts, and MSP is for running
Ardea for your customers. They never change how alerts are triaged.

| | Community (free) | Pro | MSP |
|---|:---:|:---:|:---:|
| LLM investigation, all guardrails, closure review, prompt-injection defences | ✓ | ✓ | ✓ |
| Web UI with users, roles, audit trail and analyst feedback | ✓ | ✓ | ✓ |
| Web search with the outbound sanitiser | ✓ | ✓ | ✓ |
| Collect from one Elastic cluster | ✓ | ✓ | ✓ |
| [Incidents](using.md#incidents): related alerts grouped into one incident with one timeline, followed across hosts | | ✓ | ✓ |
| [Queue and response deadlines](using.md#queue-and-response-deadlines): assign alerts, deadlines per severity, overdue warnings | | ✓ | ✓ |
| [NIS2 report drafts and incident export](using.md#nis2-report-drafts-and-incident-export): 24-hour, 72-hour and final report drafted from the evidence; ZIP or PDF of an incident | | ✓ | ✓ |
| [Silent-source alarm and handover digest](using.md#monitoring-and-handover-digest): warning when a SIEM stops sending events; a daily summary of what needs a person | | ✓ | ✓ |
| [Reports and insights](using.md#reports-and-insights): management report (print / PDF), weekly trends, scheduled report e-mails | | ✓ | ✓ |
| [Ask about this alert](using.md#ask-about-this-alert): follow-up questions answered from the evidence, with new read-only queries and citations | | ✓ | ✓ |
| [Rule-tuning advisor](using.md#rule-tuning-advisor): ready-to-paste Elastic exceptions for patterns that are always harmless | | ✓ | ✓ |
| [Isolated machines](using.md#isolating-machines) page: machines isolated with Elastic Defend (also outside Ardea), release or isolate one by hand | ✓ | ✓ | ✓ |
| [Isolation rules](using.md#isolating-machines): isolate a machine by itself when chosen alerts arrive, by rule, severity, verdict and machine name | | ✓ | ✓ |
| [Suppressions](using.md#suppressions): patterns your analysts keep closing are closed without an investigation, with a reason and an expiry | | ✓ | ✓ |
| [Integrations](connect.md#integrations): Slack, Microsoft Teams, webhook, Jira, TheHive, plus e-mail and ntfy | | ✓ | ✓ |
| [Playbook pack](connect.md#playbook-pack): ready-made playbooks for 30 noisy Elastic prebuilt rules, updated monthly | | ✓ | ✓ |
| [Single sign-on](connect.md#single-sign-on) through your identity provider | | ✓ | ✓ |
| "Investigate again" button, CSV export, eval-case export | | ✓ | ✓ |
| [Several Elastic clusters](install.md#several-siems) with per-user SIEM access | | | ✓ |
| [Watched hosts](using.md#monitoring-and-handover-digest): warning when a domain controller or server stops reporting | | | ✓ |
| [Per-customer setup](connect.md#per-customer-setup-msp): own alert routing, monthly reports, facts and playbooks per customer; settings templates applied to many customers at once | | | ✓ |
| Customer portal (read-only logins per customer), usage export for billing | | | ✓ |
| Run Ardea for your customers, [your own branding](connect.md#own-branding) | | | ✓ |

## The first 30 days

Every new installation has the Pro features switched on for its first 30 days. You need no key, no card and no
account, and nobody is told that you are trying it.

- **The clock starts with Ardea's first verdict**, so setting up Elastic and the AI model costs you no days.
- **The Licence page shows** how many days are left, which Pro features you use, and what happens afterwards.
- **Your team gets a message** 7 days and 1 day before the end that lists what stops (if you switched messages on).
- **After 30 days Ardea becomes the free Community edition by itself.** There is nothing to cancel. No data is
  deleted: what you made with Pro (queue notes, rules, suppressions, summaries) comes back with a licence.

The [playbook pack](connect.md#playbook-pack) is the one Pro feature that is not in the free 30 days, because its
server asks for a licence key. An existing installation gets its 30 days with the update that brought them. To
start with the Community edition at once, choose Off under **Settings → Licence → Advanced settings**, or put
`ARDEA_TRIAL=off` in `.env`. To try the MSP edition, write to support@ardeasecurity.com.

## Prices

| | Pro | MSP |
|---|---|---|
| Per month | €49 | €199 |
| Per year | €490 | €1,990 |

One price for the whole team: no limit on alerts, users or endpoints. Buy at
[ardeasecurity.com](https://ardeasecurity.com/#pricing). The Community edition stays free and complete for one
cluster. The [licence](../LICENSE) does not allow changing, disabling or bypassing the licence check.

## Safety is the same in every edition

A missing, expired or unreachable licence never stops triage and never weakens a guardrail: Ardea falls back to
Community, keeps every per-user restriction, and alerts already queued are still triaged. If the licence server
cannot be reached, the paid features stay on for 30 days.

## Activating a licence

As an admin, paste the key from your purchase e-mail under **Settings → Licence** and click **Check the licence
now**. (Or put it in `.env` as `ARDEA_LICENSE_KEY` and run `docker compose up -d worker`.) Check it with
`docker compose exec worker python licensing.py`; admins also see the edition on the **Users** page. The worker
contacts the Ardea store's licence server (`api.polar.sh`) once a day with only the key and an installation name,
never alert data. With the egress lockdown, start the `egress` profile and set
`ARDEA_LICENSE_PROXY=http://egress-proxy:3128`.

For a network without internet access, buy a 12-month offline licence at https://ardeasecurity.com/#offline and
put the file you receive in `license/ardea.license` (or paste it under **Settings → Licence → Offline licence
file**). The first 30 days work without internet access too.
