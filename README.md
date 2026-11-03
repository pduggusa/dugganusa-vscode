# DugganUSA Threat Intel Scanner for VS Code
<!-- dugganusa:unified-message -->
> **DugganUSA** turns scattered public threat reporting into feeds and pre-install checks a small team can use in minutes. It cites its sources, says what it does not know, and corrects itself in public.
>
> **Free API key:** <https://analytics.dugganusa.com/stix/register>. One key covers the feed, the API, the MCP servers, Edge Shield and the Checks Action. Questions: <https://docs.dugganusa.com/faq/>
<!-- /dugganusa:unified-message -->

**Docs:** https://docs.dugganusa.com/quickstart/

**You do you. I do me. We share contexts.**

Your editor keeps your code; the extension shares only the indicators it finds and brings back the DugganUSA Feed's context on each.

**Scan your code for threat indicators in real-time. Cross-platform. Free registered key.** Corpus size: [live counts](https://analytics.dugganusa.com/api/v1/search/stats).

[![VS Code Marketplace](https://img.shields.io/badge/VS%20Code-Marketplace-blue?logo=visual-studio-code)](https://marketplace.visualstudio.com/items?itemName=DugganUSALLC.dugganusa-threat-intel)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## What It Does

Every IP address, domain, SHA256 hash, and CVE ID in your code is a potential indicator of compromise. This extension finds them automatically and checks each one against the [DugganUSA threat intelligence index](https://analytics.dugganusa.com) — the same STIX 2.1 feed published at analytics.dugganusa.com/api/v1/stix-feed.

**Open a file. Save a file. The scanner runs.** Known-bad indicators appear as inline warnings with enrichment details — malware family, threat type, source, and cross-index hit count. No context switching. No browser tabs. No copy-paste into VirusTotal. The intelligence is in your editor where the code already is.

### Example

You open a config file. Line 42 has a hardcoded IP: `185.39.19.176`. The extension highlights it:

> **DugganUSA: 185.39.19.176 — IOC: Cobalt Strike C2 (via SSLBL) | Blocked 47x (12 cross-index hits)**

Right-click, "View in DugganUSA" opens the full correlation in your browser.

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
| **Auto-scan on save** | Every saved file is scanned for IOC patterns |
| **Auto-scan on open** | Files are checked when you open them |
| **Right-click lookup** | Select any text, right-click, "DugganUSA: Look Up Selected Text" |
| **Workspace scan** | Scan up to 50 files across your project in one command |
| **Inline diagnostics** | Yellow squiggly warnings with enrichment in the Problems panel |
| **Cross-index correlation** | Each indicator checked against IOCs, block events, adversary profiles, CISA KEV, and more |
| **Smart filtering** | Skips known-safe IPs (localhost, DNS resolvers) and common domains |
| **5-minute cache** | Results cached locally to minimize API calls |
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

The DugganUSA feed is **API-key-enforced**. Anonymous requests and unregistered keys return `401`; a key past its daily limit returns `429`. The extension shows both as unknown, never clean. The free tier is a **free registered key** — not anonymous access — so register first, then drop the key into your settings. The free key allows **10 lookups a day**. With `scanOnOpen` and `scanOnSave` on (the defaults), one file can use up to 20, so on the free tier turn those off and use **DugganUSA: Look Up Selection** on demand, or see [pricing](https://analytics.dugganusa.com/pricing).

### 3. Configure

Open VS Code Settings (Ctrl+, / Cmd+,) and search for "DugganUSA":

| Setting | Description | Default |
|---------|-------------|---------|
| `dugganusa.apiKey` | Your API key (`dugusa_...` format) | *(empty)* |
| `dugganusa.scanOnSave` | Auto-scan files when saved | `true` |
| `dugganusa.scanOnOpen` | Auto-scan files when opened | `true` |
| `dugganusa.apiUrl` | API base URL (change only for on-prem) | `https://analytics.dugganusa.com/api/v1` |

Or edit `settings.json`:

```json
{
  "dugganusa.apiKey": "dugusa_YOUR_KEY_HERE",
  "dugganusa.scanOnSave": true,
  "dugganusa.scanOnOpen": true
}
```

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
| `DugganUSA: Look Up Selected Text` | Right-click or palette lookup |
| `DugganUSA: AIPM Audit` | Audit any domain's AI presence — opens inside VS Code |
| `DugganUSA: Open STIX Feed & Pricing` | Browse STIX feed tiers in-editor |

---

## What It Detects

| Pattern | Example | Detection |
|---------|---------|-----------|
| **IPv4** | `185.39.19.176` | Cobalt Strike C2, 12 hits |
| **Domains** | `welcome.supp0v3.com` | STX RAT C2, CPUID supply chain |
| **SHA256** | `52862b538459c8...` | STX RAT payload, 3 hits |
| **CVE IDs** | `CVE-2026-21643` | Fortinet EMS SQLi, CISA KEV |

---

## Pricing

The extension is **free and open source** (MIT). The API has tiered rate limits:

| Tier | Price |
|------|-------|
| **Free** | $0, 10 queries/day |
| **Shield** | $24/mo |
| **Pro** | $99/mo or $948/yr |
| **Enterprise** | $995/mo or $9,950/yr |

Current limits and prices: [analytics.dugganusa.com/pricing](https://analytics.dugganusa.com/pricing).

Register at [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register).

---

## Prerequisites

- [VS Code](https://code.visualstudio.com/) 1.85+
- Internet connectivity (degrades gracefully offline)
- Free API key recommended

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

Cross-correlated across the whole corpus.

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
