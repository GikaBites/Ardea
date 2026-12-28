# Keep Ardea running

Speed, updates, backups, tests and troubleshooting.

[All documentation](README.md)

**On this page:** [Performance without a GPU](#performance-without-a-gpu) · [Updating Ardea](#updating-ardea) · [Backups and system health](#backups-and-system-health) · [Testing and evaluation](#testing-and-evaluation) · [Troubleshooting](#troubleshooting)

## Performance without a GPU

- Writing the verdict is the slowest part (600–900 tokens). Keep the ignore list and playbooks focused, so the
  model spends its time on alerts that matter.
- Keep `LLM_NUM_CTX` at `16384`. A larger context makes every prompt slower, and changing it reloads the model.
- On a server with two CPU sockets, compare `LLM_NUM_THREAD=12` and `24` (physical cores of one socket vs. both)
  with the evaluation below and keep the faster setting.
- On the Ollama server, `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0` may help. Measure before
  keeping them.
- `VERIFY_CLOSURES=true` adds a short second check (10–20 s) before an alert is closed as False or Benign
  Positive. It catches wrong closures; turn it off only if Ardea cannot keep up with your alert volume.

### Which alert comes first, and bursts

**Most urgent first.** The worker does not take alerts in arrival order. Each alert gets a priority from its
rule's risk score in Elastic (Low 21, Medium 47, High 73, Critical 99), plus 20 for credential access, lateral
movement, impact or exfiltration. The highest goes first. An alert gains a point for every 5 minutes it waits
(at most 40), so a low alert is never forgotten behind a stream of high ones.

**Bursts.** When one rule fires on many computers with the same program and parent program (an RMM agent, a
software rollout, a scanner), Ardea investigates the first three. If all three got the same verdict, the rest of
the burst reuses it within seconds, with the investigated alerts named in the summary, instead of waiting hours
for the model. As soon as a verdict can be reused, the alerts of that burst already waiting in the queue get it
straight away, so the queue empties at once. Alerts without a program (PowerShell script logs, some Windows
events) count as one burst when they have the same rule, the same account and are about the same script, file,
registry key or group; every computer account (`NAME$`) counts as one account. When the program is a shell or
script host (cmd, PowerShell, wscript, rundll32), the command line must match too. A True Positive is never
reused, and neither are alerts with text that tries to instruct the model, alerts whose command looks like an
attacker's (whoami and other discovery commands, output sent to a temp file, download-and-run) or failed
investigations. For alerts with a high-impact tactic
(credential access, lateral movement, impact, exfiltration) only "Needs Human Review" is reused: they still go
to a person, they just don't wait for the model to say so again. Nothing is reused once an analyst disagreed
with a verdict of the burst, and every 25th reused alert is investigated in full again. Verdicts are reused
for 24 hours; on a slow server, make that longer than your queue's waiting time.
*Settings → How alerts are handled → Handle bursts quickly* switches it off; the numbers are under Advanced.

### Web shells: marked as attacks by code

When a web or database server process (IIS `w3wp.exe`, Tomcat, Apache, nginx, PHP, SQL Server) runs discovery
commands (`whoami`, `hostname`, `ipconfig`, `net user`, `set /a`), writes command output to a temp folder,
prints marker strings around its commands, starts a hidden PowerShell, downloads and runs a script, or creates
a scheduled task, Ardea marks the alert True Positive with severity High, whatever the model wrote. Such
alerts are never given a burst's or a suppression's verdict. Business software that starts PowerShell from
Tomcat for its own work (for example to read a share path) is not affected: it still goes to a person, and an
Elastic rule exception for its exact command lines takes it out of the queue.

### A second worker for questions and tests

`docker compose up -d` also starts **worker-tasks**, a second copy of the worker that only runs the Settings
page tests and answers analysts' questions (*Ask about this alert*). They no longer wait until the current
investigation is finished. It never investigates alerts. If it is not running, the main worker does these
tasks between alerts as before. Both use the same Ollama: start Ollama with `OLLAMA_NUM_PARALLEL=2` (it needs
more memory) to answer a question while an alert is being investigated; otherwise the question waits only for
the investigation's current model step.

## Updating Ardea

**With the button.** When a new version is ready, admins see **Update available** in the top menu, on every page.
It opens *Settings → Updates*, which lists what is new. Click **Update now** and enter your password. Ardea makes
a backup, downloads and builds the new version, restarts and checks that everything runs. If a step fails, the
version from before is put back, and the page says what went wrong. Your settings, data and own changes to files
stay. If you changed the same lines as the new version, nothing is updated and the page names the files.

The installer asks if you want the button. To turn it on later, or on an older installation, run this once in
Ardea's folder on the server:

```bash
git pull && sudo docker compose up -d --build
sudo ./updater.sh install          # turn it off again: sudo ./updater.sh uninstall
```

**Why it needs a helper.** Replacing containers takes full control of the server, and a web page should never
have that. So the web console only writes "an admin asked for an update" in the database. The helper
([`updater.sh`](../updater.sh), a system service that runs as root) sees that and does one fixed thing: get the
newest version from where this copy was downloaded, and restart. Every 6 hours it asks GitHub if there is a new version;
nothing about you or your alerts is sent. Its log: `sudo journalctl -u ardea-updater`. The button needs a server
with systemd (Ubuntu, Debian, Red Hat and most others).

**By hand**, for example on a server without internet access to GitHub:

```bash
git pull && sudo docker compose up -d --build
```

## Backups and system health

**Backups.** The `backup` service saves the whole database and the key that opens saved passwords every night
at 02:00 into the `backups` folder next to `docker-compose.yml`, and deletes backups older than 14 days. Change
the time and the number of days, or press **Back up now**, under *Settings → Backups*, which also lists every
backup and whether it worked. A backup on the same disk does not survive a broken disk: copy the `backups`
folder to another machine or a NAS now and then (for example with a nightly `rsync`). The backup files belong
to root and only root can read them, because they hold your saved passwords and keys: copy them with `sudo`,
and keep the copies just as safe.

Backups stay on your server. Ardea never sends them anywhere, and we never receive a copy. Anyone who has the
`backups` folder can read all of Ardea's data and the passwords saved on the Settings page, so keep it as safe
as the server itself.

To go back to a backup (everything stored after it is lost):

```bash
sudo ./backup/restore.sh backups/ardea-2026-11-20_0200.dump
```

It asks for confirmation, stops Ardea, replaces the database (and the settings key, from the `.keys.tgz` file
next to the dump), and starts Ardea again.

**System health** (*Settings → System health*, admins) shows on one page whether the worker, the fetcher and the
second worker are running, whether Ollama answers and which model it has loaded (and how much of it is on the
graphics card), how many alerts are waiting and how many hours of work that is, free disk space, the database
size and the last backup. The worker updates it every 5 minutes and warns your team through *Alerts to your
team*, at most once a day per problem, when the disk is nearly full (under 10% or 5 GB free), the last backup
failed or is more than 36 hours old, or more than 8 hours of work is waiting. The same problems appear on
*Settings → Start here*.

### Support bundle

When you ask for help, a support bundle saves a lot of back and forth. On the Docker host, in the Ardea folder:

```bash
./support-bundle.sh          # last 72 hours of logs; ./support-bundle.sh 24 for the last 24 hours
```

It saves one file, `ardea-support-<date>.tar.gz`, with the logs of every container, the versions of Ardea,
Docker and the database, the server's memory and disk, *System health*, the last backups, the licence state
and the queue size. Settings are listed by name: plain values are shown, secrets only as "set" or "empty".

Passwords, API keys, tokens, webhook addresses, the secrets saved on the Settings page and the secrets in `.env`
and `siems/siems.json` are replaced with `[REDACTED]` before the file is saved. If a known secret were still
in it, no file is saved at all. The logs can still contain names of your computers, users and alerts, so look
inside (`tar -xzf ardea-support-*.tar.gz`) before you send it. Nothing is sent anywhere by the command itself.

## Testing and evaluation

The worker tests need no model, database or SIEM:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r worker/requirements.txt pytest
pytest eval/ -q
```

The web UI tests (sign-in, roles, sessions, user management) run against a real, empty Postgres database whose
name ends in `_test`, after loading `db/init.sql` into it:

```bash
pip install -r publisher/requirements.txt pytest
POSTGRES_HOST=... POSTGRES_USER=... POSTGRES_PASSWORD=... POSTGRES_DB=ardea_test pytest publisher/tests -q
POSTGRES_HOST=... POSTGRES_USER=... POSTGRES_PASSWORD=... POSTGRES_DB=ardea_test pytest eval/test_licensing_db.py -q
```

The evaluation runs labelled alerts through the real model, with recorded SIEM results, and reports accuracy,
missed true positives, auto-close precision and prompt-injection failures:

```bash
python eval/run_eval.py --cases eval/samples/cases --llm http://<ollama-host>:11434 --model <model>
```

Once analysts have given feedback in the UI, build an evaluation set from your own alerts (Pro and MSP):

```bash
docker compose exec worker python export_eval_cases.py --out /tmp/cases
docker cp Ardea_worker:/tmp/cases/. eval/cases/          # git-ignored: contains real alert data
python eval/run_eval.py --llm http://<ollama-host>:11434 --model <model> --out eval/results/baseline.json
```

To measure what the playbook pack changes, add `--packs packs/`. After changing the model, prompts, playbooks or settings, run it again with
`--compare eval/results/baseline.json`. It fails if a true positive is missed or a metric gets worse.

For development with live code changes:
`docker compose -f docker-compose.yml -f docker-compose.dev.yml up`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Worker log: `LLM not reachable ... waiting` | Ollama is down or unreachable. Alerts wait in the queue. Check `curl http://<ollama-host>:11434/api/tags` from the Docker host. |
| Worker log: `model ... is not installed` | `LLM_MODEL` must match `ollama list` exactly. |
| Alerts fail with `SiemError ... permission denied` | The API key expired or lacks index privileges. Create it again with the request in step 2 (also shown on Settings → SIEMs → Change). |
| Settings test or worker: *license is non-compliant for [field and document level security]* | The cluster has the free Elastic licence, which cannot hide fields. Create the key for investigating again with the free-licence request ([step 2 of the installation](install.md#2-create-two-read-only-elastic-api-keys), or Settings → SIEMs → Change). |
| Alerts fail with `SSLError` | Elasticsearch uses a private CA: mount the CA file into the containers and set `ELASTIC_CA_CERT` (one SIEM), or put it in `siems/` and set `ca_cert` (several SIEMs). |
| Fetcher or worker exits with `siems.json ...` | The file is invalid; the message names the entry. `PermissionError`: run `sudo chown 10001 siems/siems.json`. |
| Fetcher log: `[<id>] fetch failed` | That cluster is unreachable or its key is wrong. The other SIEMs keep being collected. |
| Verdict *SIEM '<id>' is no longer configured* | The alert's SIEM was removed from `siems.json` (or disabled) before it was triaged. |
| Each alert takes far longer than a few minutes | Check that Ollama keeps the model loaded (`ollama ps`) and that nothing else uses it at the same time. |
| Verdict *Automated triage failed: ReadTimeout after 3 attempts* | The model needed longer than **Give up on one model answer after** (Settings → AI model, 900 seconds). On a server without a GPU, first set **Reasoning** to Off, then raise that limit if needed. Click **Investigate again** on the alert afterwards. |
| Settings → Updates: *The update helper is not running* | Run `sudo ./updater.sh install` again. The log is in `sudo journalctl -u ardea-updater`. |
| Browser warns about the certificate | Install Caddy's root certificate on that machine (step 4), or use your own certificate. Check that the address you typed is in `ARDEA_SITE_ADDRESS`. |
| Anything else, or you are not sure | Make a support bundle (`./support-bundle.sh`, see [Support bundle](#support-bundle)) and send it to support@ardeasecurity.com with a short description. |
| Lost admin password | `docker compose exec publisher python manage.py reset-password admin` |
| "Wrong username or password, or the account is locked" for a correct password | The account is locked after failed attempts (15 minutes) or was disabled; an admin can see it on the Users page and reset it. |
| Worker restarts with `NOTIFY_CHANNELS has unknown channel(s)` | Only `smtp` and `ntfy` are valid. |
| Many *Needs Human Review* verdicts for one rule | Add a playbook and `context:` facts for that rule, and give feedback in the UI. |
| Users page shows *Licence check: licence server not reachable* | The worker cannot reach `api.polar.sh`. Paid features stay on for 30 days. Set `ARDEA_LICENSE_PROXY` (egress lockdown) or allow the host. |
| *licence key not accepted: ... activation limit* | The key is active on another installation. Deactivate the old one in the customer portal (link in your purchase e-mail), then click **Check the licence now**. |
| Worker log: `playbook pack ... rejected: signature is not valid` | The pack file was changed or damaged. Download it again from your customer portal, or click **Install the latest pack**. |
| *Install the latest pack*: "The pack server is not reachable" | The worker cannot reach `packs.ardeasecurity.com`. Set the proxy on the Licence tab (egress lockdown), or upload the pack file instead. |
| SSO: *has no active Ardea account* | Create an Ardea user with exactly the username your identity provider sends, or enable the disabled account. |
