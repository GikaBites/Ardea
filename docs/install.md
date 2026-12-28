# Install Ardea

What you need, the one-line installer, and every step by hand.

[All documentation](README.md)

**On this page:** [Requirements](#requirements) · [Quick install](#quick-install) · [1. Install Ollama and pull the model](#1-install-ollama-and-pull-the-model) · [2. Create two read-only Elastic API keys](#2-create-two-read-only-elastic-api-keys) · [3. Get the code and configure it](#3-get-the-code-and-configure-it) · [Several SIEMs](#several-siems) · [4. Set up HTTPS for the web UI](#4-set-up-https-for-the-web-ui) · [5. Start Ardea and sign in](#5-start-ardea-and-sign-in) · [6. Configure Ardea on the Settings page](#6-configure-ardea-on-the-settings-page) · [7. Tune it for your environment](#7-tune-it-for-your-environment) · [Run the demo on your own computer](#run-the-demo-on-your-own-computer)

## Requirements

| Component | Notes |
|---|---|
| Docker host | Linux with Docker Engine and Docker Compose v2. 2 CPU cores, 4 GB RAM and 10 GB of disk are enough for Ardea itself. |
| Elastic Security | Detection rules writing alerts to `.alerts-security.alerts-default`, and endpoint/Windows events in `logs-*` (Elastic Defend, or Sysmon via Elastic Agent). |
| Ollama | On the Docker host or another machine on the LAN, with a model that supports tool calling. |

**Choosing a model.** `qwen3:30b-a3b-instruct-2507-q4_K_M` is the recommended default. It is a mixture-of-experts
model with only 3B active parameters, so it runs acceptably even without a GPU: on 2× Xeon Gold 6126 it reads
about 85 tokens/s and writes about 9 tokens/s, which is roughly 3 minutes per alert. It needs about 20 GB of RAM
or VRAM. With a 12–16 GB GPU, `qwen3:14b` is faster. Avoid models below 8B parameters or below Q4 quantisation.

## Quick install

On the Linux server that will run Ardea (Docker installed, and Ollama running there or on another machine):

```bash
curl -fsSL https://raw.githubusercontent.com/GikaBites/Ardea/main/install.sh | bash
```

It checks Docker, memory and disk, downloads Ardea into `./ardea`, asks four questions (the address people
type in the browser, where Ollama runs, the model, the time zone), writes `.env` with a random database
password, starts everything and prints the address and the first admin password. Then open **Settings → Start
here** and add your SIEM. Running it again keeps your `.env` and only updates and restarts Ardea. Without
questions: `ARDEA_ADDRESS=ardea.example.com LLM_URL=http://10.0.0.5:11434 LLM_MODEL=qwen3:14b ./install.sh --yes`.

**Anonymous install count (optional).** On a first install, the installer also asks: "Can Ardea send one
anonymous count, so we know someone installed it?" The answer is **No** unless you type yes. If you say yes,
it sends one request with three things: a random number made only for this request, the Ardea version and the
edition (`community`, or `paid` if a licence was already in place). Nothing about you, your server or your
alerts. It is sent once, when the install finishes, and never again; Ardea itself never sends it. Without
internet access it fails quietly and the install carries on. With `--yes` the answer is No; add
`ARDEA_COUNT=yes` to say yes. The code of the count server is in [`count/`](../count/), so you can see what it
keeps.

[![Watch Ardea being installed and set up in 3 steps (1 min 13 s)](../img/install-video.jpg)](https://ardeasecurity.com/ardea-install-wide.mp4)

_Click the picture to watch the video: one command, connect Elastic, pick your AI model. It is sped up and uses
sample data._

The steps below do the same by hand, and explain the Elastic API keys and HTTPS in detail.

## 1. Install Ollama and pull the model

On the machine that will run the model:

```bash
curl -fsSL https://ollama.com/install.sh | sh
# Arch Linux: sudo pacman -S ollama   (or ollama-cuda / ollama-rocm for your GPU)
ollama pull qwen3:30b-a3b-instruct-2507-q4_K_M
```

Ollama listens only on `127.0.0.1` by default, which Ardea's containers cannot reach, even on the same
machine. Make it listen on the network and keep the model loaded. Run `sudo systemctl edit ollama` and add:

```ini
[Service]
Environment="OLLAMA_HOST=0.0.0.0:11434"
Environment="OLLAMA_KEEP_ALIVE=-1"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
```

Restart it with `sudo systemctl restart ollama`. If Ollama runs on another machine, check from the Ardea host:

```bash
curl http://<ollama-host>:11434/api/tags
```

Ollama has no authentication, so allow only the Ardea host to reach port 11434.

## 2. Create two read-only Elastic API keys

Ardea needs two keys. Neither can write anything:

- **Key for collecting alerts**: reads the alerts only
- **Key for investigating**: reads the alerts and the logs (`logs-*`)

You can do this now or later: the Settings page (step 6) shows the same requests, with a Copy button.

1. In Kibana, open the menu and click **Dev Tools** (under Management).
2. Paste a request below into the console on the left and click the ▶ button next to it.
3. In the answer on the right, copy the long value after `"encoded":` (without the quotes). You paste it into
   Ardea's Settings page in step 6.

**Key for collecting alerts**

```
POST /_security/api_key
{
  "name": "ardea-fetcher",
  "expiration": "180d",
  "role_descriptors": {
    "ardea_fetcher": {
      "cluster": [],
      "indices": [
        {
          "names": [".alerts-security.alerts-default*", ".internal.alerts-security.alerts-default-*"],
          "privileges": ["read", "view_index_metadata"]
        }
      ]
    }
  }
}
```

**Key for investigating.** Which request you use depends on your Elastic licence (Kibana → **Stack Management →
License management**).

With the free (Basic) licence:

```
POST /_security/api_key
{
  "name": "ardea-worker",
  "expiration": "180d",
  "role_descriptors": {
    "ardea_worker": {
      "cluster": [],
      "indices": [
        {
          "names": [".alerts-security.alerts-default*", ".internal.alerts-security.alerts-default-*", "logs-*"],
          "privileges": ["read"]
        }
      ]
    }
  }
}
```

With Platinum, Enterprise or a trial, use this one instead. It also hides password and token fields from Ardea
(the free licence cannot hide fields, so with it those fields can reach the AI model, which runs on your own
Ollama, and can appear in the investigation trail):

```
POST /_security/api_key
{
  "name": "ardea-worker",
  "expiration": "180d",
  "role_descriptors": {
    "ardea_worker": {
      "cluster": [],
      "indices": [
        {
          "names": [".alerts-security.alerts-default*", ".internal.alerts-security.alerts-default-*"],
          "privileges": ["read"]
        },
        {
          "names": ["logs-*"],
          "privileges": ["read"],
          "field_security": {
            "grant": ["*"],
            "except": ["*.password", "*.token", "http.request.body.content"]
          }
        }
      ]
    }
  }
}
```

If you use the paid-licence request on the free licence, every search fails with *current license is
non-compliant for [field and document level security]*. The **Test** button on the Settings page tells you when
this happens.

The keys expire after 180 days, so set a reminder to renew them. The same requests are in
[`elastic/roles.json`](../elastic/roles.json).

## 3. Get the code and configure it

```bash
git clone https://github.com/GikaBites/ardea.git
cd ardea
cp .env.example .env
chmod 600 .env
```

In `.env` you only need **`POSTGRES_PASSWORD`** (a long random password) and the HTTPS address of step 4.
Everything else (the AI model, your SIEMs, notifications, the licence) can be set after the first sign-in on
the **Settings** page of the web UI (step 6).

If you prefer to keep everything in files, every setting is documented in [`.env.example`](../.env.example) and
still works: a value in `.env` always wins and is shown read-only on the Settings page. The ones that matter most:

| Setting | Value |
|---|---|
| `LLM_URL` | `http://<ollama-host>:11434`, or `http://host.docker.internal:11434` if Ollama runs on the Docker host |
| `LLM_MODEL` | The model you pulled, exactly as `ollama list` shows it |
| `LLM_NUM_CTX` | `16384` without a GPU, `24576` with one |
| `ELASTIC_URL` | e.g. `https://elastic.example.com:9200` |
| `ELASTIC_FETCHER_API_KEY`, `ELASTIC_WORKER_API_KEY` | The two `encoded` values from step 2 |
| `ELASTIC_CA_CERT` | Only if Elasticsearch uses a private CA: the path to the CA file inside the containers |
| `KIBANA_BASE_URL` | e.g. `https://kibana.example.com`. The UI only links to this host. |
| `INTERNAL_DOMAINS` | Your internal DNS suffixes and AD domain |

Put comments in `.env` on their own line, never after a value: Docker Compose would read the comment as part of
the value.

With more than one Elastic cluster, add them on the Settings page, or leave the `ELASTIC_*` settings empty and use
`siems/siems.json` (see [Several SIEMs](#several-siems)).

## Several SIEMs

*MSP edition. Other editions collect only from the first SIEM in `siems.json`.*

Ardea can collect alerts from several Elastic clusters (for example one per site or per customer). Each alert is
investigated only in the cluster it came from, and the UI can show one SIEM or all of them.

1. Create the two read-only API keys of step 2 **in every cluster**.
2. Copy the example and fill in one entry per cluster:

   ```bash
   cp siems/siems.example.json siems/siems.json
   sudo chown 10001 siems/siems.json && sudo chmod 600 siems/siems.json   # the containers run as uid 10001
   ```

   | Field | Value |
   |---|---|
   | `id` | Short, stable id: lowercase letters, digits, `-`, `_`. It is stored with every alert, so don't rename it. |
   | `name` | Shown in the UI and in notifications |
   | `url` | Elasticsearch URL, e.g. `https://elastic-hq.example.com:9200` |
   | `fetcher_api_key`, `worker_api_key` | The two `encoded` keys of that cluster |
   | `kibana_url` | That cluster's Kibana. Links in the UI and notifications only go to this host. |
   | `ca_cert` | Optional. A private CA: put the file in `siems/` and write `/app/siems/<file>` |
   | `alerts_index`, `events_indices` | Optional. Defaults: `.alerts-security.alerts-default` and `logs-*` |
   | `enabled` | Optional. `false` stops collecting from that cluster |

3. `docker compose up -d --build`. The fetcher log lists the SIEMs it polls.

The Settings page does the same without a file (**Settings → SIEMs → Add a SIEM**). When `siems/siems.json`
exists, it wins: the SIEM list on the Settings page becomes read-only, and the `ELASTIC_*`, `KIBANA_BASE_URL` and
`SIEM_NAME` settings in `.env` are ignored.
Alerts collected before this file existed belong to the **first** SIEM in it, so put the cluster you used until now
first. `siems/siems.json` and certificates in `siems/` are git-ignored: they contain secrets.

Same host names in two SIEMs are treated as different machines: duplicates are only merged, and "same host" analyst
feedback is only reused, within one SIEM.

**Removing a SIEM.** *Settings → SIEMs → Change → Remove this SIEM* stops collecting from it; its alerts and
verdicts stay. Tick *Also delete everything stored for it* and type its ID to delete its alerts, verdicts,
investigation steps, feedback, queue history, questions, suppressions and health status as well. A SIEM that is
no longer configured (removed earlier, or taken out of `siems/siems.json`) and still has data is listed under
*Data from SIEMs that are no longer configured*, with a **Delete its data** button. Users limited to that SIEM keep
their other SIEMs. Deleting cannot be undone and is recorded in the change log. Alerts stored before multi-SIEM
support (no SIEM ID) are never deleted this way.

## 4. Set up HTTPS for the web UI

The UI is served over HTTPS by a Caddy container; plain HTTP on port 80 only redirects to HTTPS. In `.env`, list
every name and address users will type in the browser:

```ini
ARDEA_SITE_ADDRESS=ardea.example.com, 192.168.1.20
ARDEA_DEFAULT_SNI=192.168.1.20
```

`ARDEA_DEFAULT_SNI` is needed when users open Ardea by IP address: browsers do not send a host name for an
IP, so Caddy uses this entry to pick the certificate.

**Certificate.** By default (`ARDEA_TLS=internal`) Caddy creates its own certificate authority and a
certificate for those names. Browsers trust it once its root certificate is installed on the analysts' machines
(Windows: *Trusted Root Certification Authorities*, or deploy it by Group Policy). After the first start:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./ardea-root-ca.crt
```

To use a certificate from your own CA instead, put `ardea.crt` (with the chain) and `ardea.key` in
`caddy/certs/` and set `ARDEA_TLS=/certs/ardea.crt /certs/ardea.key`. With a certificate that browsers
already trust, you can also set `ARDEA_HSTS_SECONDS=31536000`.

If ports 80 or 443 are already used on the host, change `ARDEA_HTTP_BIND` / `ARDEA_HTTPS_BIND`.

## 5. Start Ardea and sign in

```bash
docker compose up -d
docker compose ps                      # all containers should become "healthy"
docker compose logs -f worker          # look for "worker ... running, model=..."
```

The database is created on the first start. The fetcher first picks up the alerts of the last 12 hours, then
polls every 3 minutes (`FETCH_INTERVAL_SECONDS`).

On its first start the UI creates the user **admin** with a random one-time password, written once to the
publisher's log:

```bash
docker compose logs publisher | grep -A1 "Temporary password"
```

Open `https://<host>/`, sign in as `admin` with that password, and choose your own password (at least 12
characters). Then open **Settings** (step 6) and create accounts for the other analysts under **Users** (see [Users and roles](using.md#users-and-roles)).

## 6. Configure Ardea on the Settings page

Signed in as an admin, open **Settings**. It opens on **Start here**: a checklist of what is set up, what is
missing and what needs attention, with a button to each part. The menu on the left has the four parts every
installation needs, in order, then the optional ones. Each page says what it is for and whether you need it;
settings most people never change are under **Advanced settings**, closed by default, and fields only appear when
they apply (the SearXNG address only when you pick SearXNG, the mail server only when you switch on e-mail).
Changes apply within about 30 seconds, without a restart.

| Section | What you set there |
|---|---|
| 1 Licence | Your Pro or MSP licence key, or an offline licence file. Skip it for the free edition |
| 2 SIEMs (Elastic) | Each Elastic cluster in three steps: name, address, the two read-only API keys of step 2. MSP: per-customer facts, alert copies, reports and settings templates. Optional: [isolating machines](using.md#isolating-machines) |
| 3 AI model | Where Ollama runs and the model name. **Test the connection** lists the installed models |
| 4 Alerts to your team | What to tell the team, and how: switch on e-mail, phone push (ntfy), Slack, Teams, webhook, Jira or TheHive, each with its own test button (Pro) |
| How alerts are handled | When Ardea may close an alert by itself, the double check, rules to ignore |
| Web search | Provider and key, internal domains and words that must never be searched |
| Playbook pack, Queue and deadlines, Monitoring and daily digest, Reports and branding, NIS2 details | The Pro and MSP extras |
| Change log | Who changed which setting and when. Values are never recorded |

How the Settings page keeps secrets safe:

- **Write-only.** A saved key or password is shown only as "Saved (ends in 7f3a)". Nobody can read it back,
  admins included.
- **The web UI cannot open them.** Secrets are encrypted with a key pair that the worker creates on its first
  start. Only the worker and fetcher hold the private half (Docker volume `settings_keys`); the web UI has only the
  public half. Someone who took over the web UI could still not read your Elastic keys or SMTP password.
- **Bound to their host.** An Elastic API key only opens for the cluster URL it was saved with, and the SMTP
  password only for its SMTP server. Changing the address clears the secret, so it can never be sent somewhere new
  without being typed in again.
- **Tests run in the worker.** The test buttons queue a check that the worker carries out with the saved values;
  results never contain the secret or a full URL. They can take a minute while the worker investigates an alert.
- **Your password again.** Saving a key, password, the licence or a SIEM opens a pop-up that asks for your own
  sign-in password (not with single sign-on). It is checked before anything is sent, so a typo never loses what you
  filled in. Wrong answers count towards the normal lockout. If a save fails for any reason, the form keeps what
  you typed (except keys and passwords, which are never sent back to the browser).

What stays in `.env`: database credentials, the HTTPS address and certificate, single sign-on, the egress proxy,
web UI session limits and demo mode. A value set in `.env` always wins and appears read-only on the Settings page;
remove it from `.env` to manage it there.

**Backups** include the `settings_keys` volume automatically (see [Backups and system health](running.md#backups-and-system-health)).
Without that key, the worker creates a new one and the Settings page asks you to enter the saved keys and
passwords again (nothing else is lost).

## 7. Tune it for your environment

- **Playbooks**: [`worker/playbooks.yaml`](../worker/playbooks.yaml) holds rule-specific guidance and the SIEM queries
  that run before the LLM starts. Write playbooks for your noisiest rules first. Changes are picked up
  automatically.
- **Environment facts**: the `context:` list at the end of `playbooks.yaml`, e.g. where backup scripts live, how
  service accounts are named, which subnet the vulnerability scanner uses. The model relies on these, so add only
  verified facts.
- **Ignored rules**: [`fetcher/ignored_rules.json`](../fetcher/ignored_rules.json) lists rules that are never sent to
  triage (`ignored` = exact rule names, `match` = parts of names). Apply changes with
  `docker compose up -d --build fetcher`.

## Run the demo on your own computer

The [live demo](https://ardeasecurity.com/demo/?tour=1) on the website needs nothing. To run the same console with
sample alerts yourself, for example without internet access:

```bash
git clone https://github.com/GikaBites/ardea.git && cd ardea
docker compose -f docker-compose.demo.yml up -d
```

This works on Linux and with Docker Desktop on Windows and Mac (Intel or Apple silicon). It downloads a
ready-made image, so it starts in about a minute; if the download is not possible, it builds the image on your
computer instead (a few minutes). Open https://localhost:8443, accept the browser warning (a certificate made on
your computer) and sign in as `demo` / `demo`. The demo holds about eight weeks of sample alerts and example
investigations (written by hand to show the console), with all paid features switched on. It needs no Elastic and
no Ollama, and it is reachable only from your computer. Remove it with
`docker compose -f docker-compose.demo.yml down -v`.

**No Docker?** Open it in GitHub Codespaces:
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/GikaBites/Ardea?quickstart=1).
It runs on a GitHub-hosted machine in your own GitHub account, within GitHub's free monthly Codespaces hours, and
opens in a new browser tab after about two minutes (sign in as `demo` / `demo`). Stop or delete the codespace at
https://github.com/codespaces when you are done.
