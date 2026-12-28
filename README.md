# Ardea

**An AI SOC analyst for Elastic Security that runs on your own server.**

Ardea investigates every alert the way you would: it opens the process tree, checks the last 30 days, looks for
related alerts. Then it writes a verdict and shows the log events behind it. Harmless alerts are closed. The few
that need a person wait for you on top. The AI model runs on your hardware too, so your alerts never go to a cloud AI.

[![Live demo: opens in your browser, no login](https://img.shields.io/badge/%E2%96%B6%20Live%20demo-opens%20in%20your%20browser%2C%20no%20login-4757d6?style=for-the-badge)](https://ardeasecurity.com/demo/?tour=1)
[![Install: free, one command](https://img.shields.io/badge/Install-free%2C%20one%20command-1f7a4d?style=for-the-badge)](#installation)

[![The Ardea console: 173 alerts, 27 need a person. One is open and shows what happened, the evidence and what to do](img/console.png)](https://ardeasecurity.com/demo/?tour=1)

_The live demo, with sample alerts. The verdicts shown are examples, not real results._

[![Licence: Elastic License 2.0](https://img.shields.io/badge/licence-Elastic%20License%202.0-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/GikaBites/Ardea)](https://github.com/GikaBites/Ardea/releases)
![Works with the free Elastic licence](https://img.shields.io/badge/Elastic-free%20(Basic)%20licence%20works-005571)

## Start where you like

| I want to... | Do this |
|---|---|
| **Look around** (1 minute) | Open the [live demo](https://ardeasecurity.com/demo/?tour=1). It is the real console with sample alerts: no login, nothing to install |
| **See what my own alerts cost me** (2 minutes) | Use the [alert noise check](https://ardeasecurity.com/alert-noise-check) for Elastic Security or Wazuh. You run one read-only query and paste the result; the page works in your browser and uploads nothing |
| **Run it on my alerts** (Linux server with Docker) | `curl -fsSL https://raw.githubusercontent.com/GikaBites/Ardea/main/install.sh \| bash`, then **Settings → Start here**. See [Installation](#installation) |
| **Watch it catch attacks on my own computer** (home lab, about 12 GB of free memory) | `git clone https://github.com/GikaBites/ardea.git && cd ardea/lab && ./start.sh` gives you Elastic, a local AI model, five simulated attacks and look-alikes, and Ardea. See the [lab guide](lab/) |

## What you get

- **A verdict for every alert, also at 3 a.m.** True Positive, Benign Positive, False Positive or Needs Human Review.
- **Proof you can check.** Every finding points to the log event it comes from. Every query, answer and step of the
  investigation is kept.
- **Limits the AI cannot talk its way past.** Rules in code, not in the prompt, decide what may be closed. Credential
  access, thin evidence and text that tries to steer the model always go to a person.
- **Your data stays with you.** The model runs in [Ollama](https://ollama.com) on your hardware, the two Elastic keys
  can only read, and nothing about your alerts is sent to us.
- **No new bills to start.** It works with the free (Basic) Elastic licence, and on a server without a graphics card
  (about 3 minutes per alert).

## Free, and what Pro adds

| | Community | Pro |
|---|:---:|:---:|
| Every alert of one Elastic cluster investigated, with every safety rule | ✓ | ✓ |
| Console with users, roles, audit trail and analyst feedback; isolated machines page | ✓ | ✓ |
| Messages to your team about real attacks: e-mail, phone, Slack, Teams, Jira, TheHive | | ✓ |
| One incident with one timeline instead of fifteen alerts | | ✓ |
| A queue with owners and deadlines; questions to Ardea about any alert | | ✓ |
| Harmless patterns closed for good, and ready-made Elastic exceptions for noisy rules | | ✓ |
| Attacked machines cut off the network automatically, by your rules | | ✓ |
| Daily summary, management report, NIS2 report drafts | | ✓ |
| **Price for the whole team** | **€0, and it stays free** | **€49 a month or €490 a year** |

**Every new installation starts with the Pro features on, free for 30 days.** No key, no card, no sign-up. The clock
starts with the first verdict. After 30 days Ardea becomes the free Community edition by itself, and no data is
deleted. Do you run security for other companies? See the MSP edition in the [full comparison](docs/editions.md).

## How it works

<img src="img/diagram.png" width="500" height="400" alt="Elastic Security to Ardea to a local AI model, and verdicts to your team">

1. **Collect.** Every few minutes Ardea picks up new alerts and folds duplicates into one.
2. **Investigate.** Fixed queries run first (process tree, 30-day history, related alerts). The model can ask for up to
   ten more, all read-only.
3. **Decide.** The model writes a verdict that cites its evidence. Before anything is closed, a second pass looks for
   facts the harmless story cannot explain, and code checks the limits.
4. **Learn.** Your team's corrections are shown to the model when a similar alert comes in.

[REVIEW.md](REVIEW.md) describes the design and the security model in detail.

<a name="2-create-two-read-only-elastic-api-keys"></a>
## Installation

You need a Linux server with Docker that can reach your Elastic Security (2 CPU cores and 4 GB of memory are enough for
Ardea), and [Ollama](https://ollama.com) on it or on another machine for the AI model: a graphics card with 12 to 16 GB,
or about 20 GB of normal memory. Then:

```bash
curl -fsSL https://raw.githubusercontent.com/GikaBites/Ardea/main/install.sh | bash
```

It checks your server, asks four questions, starts Ardea and prints the address and your first password. Then open
**Settings → Start here**: it leads you through the two read-only Elastic keys and the AI model.

[![Watch Ardea being installed and set up in 3 steps (1 min 13 s)](img/install-video.jpg)](https://ardeasecurity.com/ardea-install-wide.mp4)

_The video is sped up and uses sample data._

- [Every step by hand](docs/install.md), with the model, the
  [two Elastic keys](docs/install.md#2-create-two-read-only-elastic-api-keys) and HTTPS
- [Run the demo on your own computer](docs/install.md#run-the-demo-on-your-own-computer) or in GitHub Codespaces

## Is it for you?

**Yes, if** you use Elastic Security, at work or in a home lab, and more alerts come in than you can look at.

**Not yet, if** you use another SIEM. Wazuh is the most likely next one:
[tell us which one you use](https://github.com/GikaBites/Ardea/issues/new?template=another-siem.yml), because these
requests decide the order. It is also not for you if you need every answer within seconds: a model on your own hardware
takes from under a minute (with a graphics card) to about three minutes (without one) per alert.

**Comparing tools?** AiSOC, Vigil, Argus and ASP are bigger platforms that connect many sources. Ardea does one job, the
first look at every Elastic Security alert, next to the Elastic you already have. Here are
[five free AI SOC tools compared](https://ardeasecurity.com/self-hosted-ai-soc-tools), including when Ardea is the wrong
choice.

## Documentation

[Install](docs/install.md) · [Use the console](docs/using.md) ·
[Notifications, integrations and web search](docs/connect.md) · [Updates, backups and troubleshooting](docs/running.md) ·
[Editions](docs/editions.md) · [How it works inside](REVIEW.md) · [Home lab](lab/) · [Alert noise report](noise-report/) ·
[Poisoned alert test](injection-test/) for your own AI model

## Help

Ask in [Discussions](https://github.com/GikaBites/Ardea/discussions) or write to support@ardeasecurity.com. Security
reports: see [SECURITY.md](SECURITY.md).

If Ardea is useful to you, a star helps other security teams find it.

## Licence

Ardea is source-available under the [Elastic License 2.0](LICENSE): free to use and modify, including in your company;
not to be offered as a hosted or managed service to others, and the licence checks must not be removed or bypassed. The
Pro and MSP editions and the playbook pack are covered by [EULA.md](EULA.md), which also allows MSPs to run Ardea for
their customers. See [NOTICE](NOTICE) for third-party components.
