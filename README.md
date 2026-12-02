# DugganUSA Threat Intel Scanner for VS Code
<!-- dugganusa:unified-message -->
> **DugganUSA** turns scattered public threat reporting into feeds and pre-install checks a small team can use in minutes. It cites its sources, says what it does not know, and corrects itself in public.
>
> **Free API key:** <https://analytics.dugganusa.com/stix/register>. One key covers the feed, the API, the MCP servers, Edge Shield and the Checks Action. Questions: <https://docs.dugganusa.com/faq/>
<!-- /dugganusa:unified-message -->

**Docs:** https://docs.dugganusa.com/quickstart/

**You do you. I do me. We share contexts.**

Your editor keeps your code; the extension shares only the indicators it finds and brings back the DugganUSA Feed's context on each.

**Scan your code for threat indicators. Cross-platform. Works with a free registered key.** Corpus on 2026-12-02: 2.3M+ indicator records within 44M+ documents ([live counts](https://analytics.dugganusa.com/api/v1/search/stats)).

[![VS Code Marketplace](https://img.shields.io/badge/VS%20Code-Marketplace-blue?logo=visual-studio-code)](https://marketplace.visualstudio.com/items?itemName=DugganUSALLC.dugganusa-threat-intel)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## What It Does

Every IP address, domain, SHA256 hash, and CVE ID in your code is a potential indicator of compromise. This extension finds them automatically and checks each one against the [DugganUSA threat intelligence index](https://analytics.dugganusa.com) — the same STIX 2.1 feed published at analytics.dugganusa.com/api/v1/stix-feed.

**Open a file. Save a file. The scanner runs** (automatically with a Pro or Enterprise key; on request with a free key, see below). Listed indicators appear as inline warnings with enrichment details: malware family, actor, confidence, source, and why we hold it. No context switching. No browser tabs. No copy-paste into VirusTotal. The intelligence is in your editor where the code already is.

### Example

You open a config file. Line 42 has a hardcoded IP: `101.36.104.239`. The extension highlights it (live answer, 2026-12-02):

> **DugganUSA: 101.36.104.239 - listed by DugganUSA (config_probe, confidence 95, source: edge-honeypot; attribution: first-party; basis: observed; held in: iocs, indicator_graph, blocked; strength: multi-lane)**

Hover the squiggle for the detail. Every answer is one of four:

| Answer | Shown as | Meaning |
|--------|----------|---------|
| **Listed** | Warning | We hold this exact indicator |
| **Reference, not a detection** | Information | A record exists but it is not a listing: named only in proof-of-concept code or cited research, a subdomain of a listed host, inside a range our feed carries, or a historical record |
| **No record** | nothing | We hold no record. That is not proof of safety |
| **NOT verified** | status bar | The lookup failed, timed out, was rate limited, hit the per-scan cap, or the answer was incomplete. Never shown as clean |

---

## Who It's For

- **Security engineers** reviewing infrastructure code, Terraform configs, Ansible playbooks — catch hardcoded C2 IPs before they ship
- **SOC analysts** triaging incident reports — paste an indicator, get instant enrichment without leaving the editor
- **DevSecOps teams** building CI/CD pipelines — scan PRs for known-bad indicators as part of code review
- **Threat researchers** writing reports — validate IOCs inline while documenting
- **Anyone** who touches config files, log snippets, or threat intelligence data in VS Code

---

## Features

| Feature | Description |
|---------|-------------|
| **Auto-scan on save and open** | On by default for Pro and Enterprise keys; off by default for free keys so one file cannot use up the daily allowance (`dugganusa.autoScan`) |
| **Right-click lookup** | Select any text, right-click, "DugganUSA: Look Up Selected Text" |
| **Workspace scan** | Scan up to 50 files across your project in one command |
| **Inline diagnostics** | Yellow squiggly warnings with enrichment in the Problems panel |
| **Exact lookups** | IPs and domains are checked for exact presence in our IOC records, published blocklist and indicator graph; hashes against our IOC records; CVE IDs against CISA KEV |
| **Smart filtering** | Never looks up private, loopback, link-local, documentation or multicast addresses, public DNS resolvers, or common platform domains |
| **5-minute cache** | Successful answers cached in memory and repeated lookups deduplicated; failures are never cached |
| **First-run setup** | Welcome walkthrough guides you through API key configuration |
| **Prerequisite checks** | Validates API connectivity and key format on activation |
| **Privacy-first** | Only IOC values are sent to the API — never source code, file paths, or file contents |
| **AIPM Audit** | Audit any domain's AI presence right inside VS Code — 5 models, 7 signals, 15 seconds |
| **STIX Feed access** | Browse STIX feed pricing and registration without leaving your editor |

---

## Why This Intel Is Worth Trusting — Now Provable Live

The IOC and CVE enrichment you see inline is only as good as the corpus behind it. As of this release, the DugganUSA platform exposes **four live, no-auth, durable validation endpoints** that let you (and your auditors) check feed quality for yourself — they survive deploys, so the numbers are real:

- **Novelty** — [/api/v1/feed-uniqueness](https://analytics.dugganusa.com/api/v1/feed-uniqueness): how much of our independently sourced data is not already in ThreatFox, so you can see what this feed adds beside the feeds you already run.
- **Timeliness** — [/api/v1/kev-lead](https://analytics.dugganusa.com/api/v1/kev-lead): a live ledger of when each exploited CVE entered our corpus next to its CISA KEV listing date, with receipts, including the ones we had no record of.
- **Accuracy** — [/api/v1/spamhaus-validation](https://analytics.dugganusa.com/api/v1/spamhaus-validation): Spamhaus **independently corroborates** our first-hand contributions, an external accuracy signal on the calls we make.
- **Liveness** — [/api/v1/feed-efficacy](https://analytics.dugganusa.com/api/v1/feed-efficacy): opt-in consumer reports of when our indicators actually fire on real traffic — proof the feed is operationally live, not just large.

In short: you can check the corpus behind your editor's warnings yourself, on novelty, timing, corroboration, and liveness. We cap our own claims at 95% honest confidence — there is always some noise, and we'd rather say so.

---

## Getting Started

### 1. Install the Extension

**From VS Code:**
1. Open Extensions (Ctrl+Shift+X / Cmd+Shift+X)
2. Search for "DugganUSA Threat Intel"
3. Click Install

**From the command line:**
```bash
code --install-extension DugganUSALLC.dugganusa-threat-intel
```

For more on installing extensions, see the [VS Code Extension Marketplace docs](https://code.visualstudio.com/docs/editor/extension-marketplace).

### 2. Get Your Free API Key (Required)

Visit **[analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register)**. No credit card. No login. Takes 30 seconds.

The DugganUSA API is **API-key-enforced**. An unregistered key gets `401`; a key past its daily limit gets `429`. The extension shows both as NOT verified, never clean, and tells you what to do (register, or see [pricing](https://analytics.dugganusa.com/pricing)). The free tier is a **free registered key** (run **DugganUSA: Set API Key**), not anonymous access, and it has a **daily allowance**; it does not cover unlimited query volume.

How the extension spends it:

- **Free key:** automatic scanning on open and save is **off by default**. Use right-click **DugganUSA: Look Up Selected Text** or **Scan Current File** when you want an answer. Each scan checks at most 5 indicators against your allowance (a workspace scan, 10 in total); the rest are reported as *not checked*, never as clean. Set `dugganusa.autoScan` to `on` to scan automatically anyway.
- **Pro / Enterprise key:** automatic scanning is on, up to 20 lookups per file (200 per workspace scan).
- **CVE IDs** are checked against the public CISA KEV search and do not use your allowance. Cached answers do not either.

### 3. Configure

**Set your key:** open the Command Palette (Ctrl+Shift+P / Cmd+Shift+P) and run **DugganUSA: Set API Key**. The key is kept in VS Code's secret storage, not in `settings.json`. A key already in your settings from an earlier version is moved there once and removed from settings.

Other settings (VS Code Settings, search for "DugganUSA"):

| Setting | Description | Default |
|---------|-------------|---------|
| `dugganusa.autoScan` | `auto`: scan on open/save only with a Pro or Enterprise key. `on`: with any key. `off`: never | `auto` |
| `dugganusa.scanOnSave` | Scan when saved (when `autoScan` allows) | `true` |
| `dugganusa.scanOnOpen` | Scan when opened (when `autoScan` allows) | `true` |
| `dugganusa.maxLookupsPerScan` | Lookups one scan may spend, at most 25; `0` = automatic (20 Pro, 5 free) | `0` |
| `dugganusa.apiUrl` | API base URL. Only `https://analytics.dugganusa.com` is accepted; anything else is refused and nothing is sent | `https://analytics.dugganusa.com/api/v1` |

`autoScan`, `maxLookupsPerScan`, `apiUrl` and the key are **user settings only**. A repository's `.vscode/settings.json` cannot change them, so a cloned repo cannot redirect your key or spend your allowance. One exception to know about: a repository's `.devcontainer/devcontainer.json` can set machine-scoped settings inside a dev container it builds. Even then the extension talks only to `https://analytics.dugganusa.com`, and every scan stays under the per-scan cap (at most 25 lookups).

See [VS Code User and Workspace Settings](https://code.visualstudio.com/docs/getstarted/settings).

### 4. Start Coding

Open a file with IPs, domains, hashes, or CVEs. Check the **Problems panel** (Ctrl+Shift+M / Cmd+Shift+M).

---

## Commands

Open the **Command Palette** (Ctrl+Shift+P / Cmd+Shift+P):

| Command | Description |
|---------|-------------|
| `DugganUSA: Scan Current File` | Scan the active file now |
| `DugganUSA: Scan Entire Workspace` | Scan up to 50 project files |
| `DugganUSA: Look Up Selected Text` | Right-click or palette lookup (IP, domain, SHA256/SHA1/MD5, CVE) |
| `DugganUSA: Check Tor Relay` | Is the selected IPv4 address a known Tor relay? Usually reports NOT verified for addresses that are not relays, until our server gets an exact-address filter |
| `DugganUSA: Set API Key` | Store your key in VS Code secret storage |
| `DugganUSA: AIPM Audit` | Audit any domain's AI presence — opens inside VS Code |
| `DugganUSA: Open STIX Feed & Pricing` | Browse STIX feed tiers in-editor |

---

## What It Detects

| Pattern | Example | Detection |
|---------|---------|-----------|
| **IPv4** | `185.39.19.176` | Exact presence in our IOC records, published blocklist and indicator graph |
| **Domains** | `welcome.supp0v3.com` | Exact presence; a subdomain of a listed host is shown as a reference |
| **SHA256** | `52862b538459c8...` | Exact presence in our IOC records |
| **CVE IDs** | `CVE-2026-21643` | Listed in CISA KEV (known exploited) |

---

## Pricing

The extension is **free and open source** (MIT). The API has tiered rate limits:

| Tier | Price |
|------|-------|
| **Free** | $0, daily allowance (evaluation tier) |
| **Pro** | $99/mo or $948/yr |
| **Enterprise** | $995/mo or $9,950/yr |

Current limits and prices: [analytics.dugganusa.com/pricing](https://analytics.dugganusa.com/pricing).

Register at [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register).

---

## Prerequisites

- [VS Code](https://code.visualstudio.com/) 1.85+
- Internet connectivity (degrades gracefully offline)
- A DugganUSA API key (free to register)

**Fully cross-platform** — no native dependencies. Works on:
Windows, macOS, Linux, [WSL](https://code.visualstudio.com/docs/remote/wsl), [Remote SSH](https://code.visualstudio.com/docs/remote/ssh), [GitHub Codespaces](https://code.visualstudio.com/docs/remote/codespaces), [vscode.dev](https://code.visualstudio.com/docs/editor/vscode-web).

---

## What's In The Index

Indicators ([live counts](https://analytics.dugganusa.com/api/v1/search/stats)) from:

- [abuse.ch SSLBL](https://sslbl.abuse.ch/) + [URLhaus](https://urlhaus.abuse.ch/)
- [Spamhaus DROP/EDROP](https://www.spamhaus.org/drop/)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- DugganUSA original research (supply chain Pattern 38-48)
- Exploit harvester (84 rules, GitHub scanning every 6h)
- Edge honeypots (30 canary paths on Cloudflare Workers)


Also available as [STIX 2.1 JSON](https://analytics.dugganusa.com/api/v1/stix-feed), [IP blocklist CSV](https://analytics.dugganusa.com/api/v1/stix-feed/ips.csv), [Domain CSV](https://analytics.dugganusa.com/api/v1/stix-feed/domains.csv), [Hash CSV](https://analytics.dugganusa.com/api/v1/stix-feed/hashes.csv).

---

## Privacy

- **Only IOC values** sent to the API — never source code, file paths, or workspace metadata
- **No telemetry** beyond API lookups
- **HTTPS only** (TLS 1.2+)
- **Local cache only** — never persisted to disk
- **Open source** — inspect the code

---

## Compatibility

This extension works out of the box on VS Code and VS Code forks:

| Editor | Status | Notes |
|--------|--------|-------|
| **[VS Code](https://code.visualstudio.com/)** | ✅ Supported | Primary target |
| **[Cursor](https://cursor.sh/)** | ✅ Compatible | Uses VS Code extension API natively |
| **[Windsurf](https://codeium.com/windsurf)** | ✅ Compatible | VS Code fork, extensions work directly |
| **[VS Code for the Web](https://vscode.dev)** | ✅ Compatible | Runs in browser |
| **[GitHub Codespaces](https://github.com/features/codespaces)** | ✅ Compatible | Cloud VS Code |

---

## Planned Integrations — Same Engine, More Surfaces

The DugganUSA threat intel scanning engine is designed to run anywhere developers and security teams work. The same IOC detection + API correlation pattern ports to every platform below. Contributions welcome.

### IDEs & Editors

| Platform | Marketplace | Status | Notes |
|----------|-------------|--------|-------|
| **[JetBrains](https://plugins.jetbrains.com/)** (IntelliJ, PyCharm, WebStorm, GoLand, Rider) | [JetBrains Marketplace](https://plugins.jetbrains.com/) | Planned | Java/Kotlin plugin, same regex + API pattern. Huge enterprise developer base. |
| **[Neovim](https://neovim.io/) / Vim** | Native Lua plugin or [coc.nvim](https://github.com/neoclide/coc.nvim) | Planned | Terminal-first users. |
| **[Sublime Text](https://www.sublimetext.com/)** | [Package Control](https://packagecontrol.io/) | Planned | Same regex + API pattern. |
| **[Eclipse](https://www.eclipse.org/)** | [Eclipse Marketplace](https://marketplace.eclipse.org/) | Planned | Enterprise Java shops, government contractors. |
| **[Zed](https://zed.dev/)** | Zed Extensions | Planned | Fast-growing editor with extension API. |
| **[JupyterLab](https://jupyter.org/)** | [PyPI](https://pypi.org/) | Planned | Threat researchers live in notebooks. |

### Browsers

| Platform | Marketplace | Status | Notes |
|----------|-------------|--------|-------|
| **Chrome** | [Chrome Web Store](https://chromewebstore.google.com/) | Planned | Every webpage becomes an IOC scanner. Highlights indicators on any page you read, including other researchers' blogs. |
| **Firefox** | [Firefox Add-ons](https://addons.mozilla.org/) | Planned | Same extension, WebExtension API compatible. |
| **Safari** | [Safari Extensions](https://developer.apple.com/safari/extensions/) | Planned | macOS/iOS coverage. |

### Collaboration & Workflow

| Platform | Marketplace | Status | Notes |
|----------|-------------|--------|-------|
| **[Slack](https://api.slack.com/apps)** | Slack App Directory | Planned | Paste an IP in any channel, bot responds with enrichment. Enterprise-viral. |
| **[Microsoft Teams](https://appsource.microsoft.com/)** | AppSource | Planned | We already see 23 Teams referrer sessions — people WANT this. |
| **[Jira](https://marketplace.atlassian.com/)** | Atlassian Marketplace | Planned | Enrich security tickets with IOC context automatically. |
| **[ServiceNow](https://store.servicenow.com/)** | ServiceNow Store | Planned | Enterprise ITSM integration. |
| **[Obsidian](https://obsidian.md/)** | [Community Plugins](https://obsidian.md/plugins) | Planned | OSINT researchers write notes in Obsidian. Paste an IP, get enrichment inline. |
| **[Notion](https://www.notion.so/)** | API integration | Planned | Research documentation with inline IOC validation. |

### SIEM & Security Platforms

| Platform | Marketplace | Status | Notes |
|----------|-------------|--------|-------|
| **[Splunk](https://www.splunk.com/)** | [Splunkbase](https://splunkbase.splunk.com/) | Planned | Technology Add-on pulling STIX feed, CIM field mappings. |
| **[Microsoft Sentinel](https://azure.microsoft.com/en-us/products/microsoft-sentinel)** | [Content Hub](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-solutions-catalog) | Planned | Data Connector via TAXII 2.1 endpoint. |
| **[Elastic / OpenSearch](https://www.elastic.co/)** | [Elastic Integrations](https://www.elastic.co/integrations) | Planned | Filebeat module + Kibana dashboard. |
| **[TheHive / Cortex](https://thehive-project.org/)** | Cortex Analyzers | Planned | Auto-enrich observables in incident response. |
| **[Maltego](https://www.maltego.com/)** | Maltego Transform Hub | Planned | Drag an IP onto the canvas, get DugganUSA enrichment. |

### Data & Productivity

| Platform | Marketplace | Status | Notes |
|----------|-------------|--------|-------|
| **[Google Sheets](https://workspace.google.com/marketplace)** | Workspace Marketplace | Planned | Add-on that enriches columns of IOCs in bulk. SOC analysts export to spreadsheets constantly. |
| **[Excel](https://appsource.microsoft.com/)** | AppSource | Planned | Same bulk enrichment for Microsoft shops. |
| **[n8n](https://n8n.io/) / [Zapier](https://zapier.com/) / [Make](https://www.make.com/)** | Native integrations | Planned | Trigger workflows on new IOCs, auto-block in firewall, alert on critical. |

### CLI & DevOps

| Platform | Distribution | Status | Notes |
|----------|-------------|--------|-------|
| **CLI tool** | [npm](https://www.npmjs.com/) | Available | `npx dugganusa-cli 185.39.19.176` — works in any terminal, any OS, any CI pipeline. |
| **GitHub Action** | [GitHub Marketplace](https://github.com/marketplace?type=actions) | Planned | PR checks that scan committed code for IOCs before merge. |
| **GitLab CI** | GitLab CI template | Planned | Same scanning in GitLab pipelines. |
| **Docker** | [Docker Hub](https://hub.docker.com/) | Planned | Containerized scanner for CI/CD integration. |

### Desktop Launchers

| Platform | Distribution | Status | Notes |
|----------|-------------|--------|-------|
| **[Raycast](https://www.raycast.com/)** | Raycast Store | Planned | macOS — type an IP, get enrichment instantly. |
| **[Alfred](https://www.alfredapp.com/)** | Alfred Gallery | Planned | macOS workflow for power users. |

---

## Want to Help Build One?

Every integration above uses the same core pattern: **extract IOC → call API → render result**. The DugganUSA correlation API is open and documented. If you want to build one of these integrations, open an issue or PR.

API docs: [analytics.dugganusa.com/api/v1/search/stats](https://analytics.dugganusa.com/api/v1/search/stats)

Free API key: [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register)

---

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, testing, and publishing.

```bash
git clone https://github.com/pduggusa/dugganusa-vscode.git
cd dugganusa-vscode
code .
# Press F5 to launch Extension Development Host
```

See [VS Code Extension API](https://code.visualstudio.com/api) and [Publishing Extensions](https://code.visualstudio.com/api/working-with-extensions/publishing-extension).

---

## Links

| Resource | URL |
|----------|-----|
| VS Code Marketplace | [marketplace.visualstudio.com](https://marketplace.visualstudio.com/items?itemName=DugganUSALLC.dugganusa-threat-intel) |
| GitHub | [github.com/pduggusa/dugganusa-vscode](https://github.com/pduggusa/dugganusa-vscode) |
| DugganUSA | [dugganusa.com](https://www.dugganusa.com) |
| AIPM Security | [aipmsec.com](https://aipmsec.com) |
| STIX Feed | [analytics.dugganusa.com/api/v1/stix-feed](https://analytics.dugganusa.com/api/v1/stix-feed) |
| API Registration | [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register) |
| Issues | [github.com/pduggusa/dugganusa-vscode/issues](https://github.com/pduggusa/dugganusa-vscode/issues) |

---

## License

[MIT](LICENSE) — DugganUSA LLC, Minneapolis, MN.

Built by two people, one AI partner, and $75/month in infrastructure.

---

<!-- DUGGANUSA-FAMILY-FOOTER-V1 -->
## DugganUSA Defender Family

Same DugganUSA Feed, surfaced wherever you live. Open source, MIT licensed, receipts on every repo.

| Plugin | Surface |
|---|---|
| [dugganusa-scanner-core](https://github.com/pduggusa/dugganusa-scanner-core) | Core IOC scanning engine |
| **dugganusa-vscode** _(this repo)_ | VS Code extension |
| [dugganusa-splunk](https://github.com/pduggusa/dugganusa-splunk) | Splunk Technology Add-on |
| [dugganusa-slack](https://github.com/pduggusa/dugganusa-slack) | Slack bot |
| [dugganusa-raycast](https://github.com/pduggusa/dugganusa-raycast) | Raycast extension |
| [dugganusa-sentinel](https://github.com/pduggusa/dugganusa-sentinel) | Microsoft Sentinel TAXII connector |
| [dugganusa-obsidian](https://github.com/pduggusa/dugganusa-obsidian) | Obsidian plugin |
| [dugganusa-nvim](https://github.com/pduggusa/dugganusa-nvim) | Neovim plugin |
| [dugganusa-elastic](https://github.com/pduggusa/dugganusa-elastic) | Elastic / OpenSearch integration |
| [dugganusa-edge-shield](https://github.com/pduggusa/dugganusa-edge-shield) | Cloudflare Worker |
| [dugganusa-cli](https://github.com/pduggusa/dugganusa-cli) | CLI scanner |
| [dugganusa-chrome](https://github.com/pduggusa/dugganusa-chrome) | Chrome extension |
| [dugganusa-action](https://github.com/pduggusa/dugganusa-action) | GitHub Action |
| [dredd-mcp](https://github.com/pduggusa/dredd-mcp) | Dredd: pre-flight MCP security |

Backed by the [DugganUSA Feed](https://analytics.dugganusa.com/stix). Numbers are live: [/api/v1/search/stats](https://analytics.dugganusa.com/api/v1/search/stats). Pricing: [analytics.dugganusa.com/pricing](https://analytics.dugganusa.com/pricing). Contact: help@dugganusa.com.

_Threat intelligence you can check._
