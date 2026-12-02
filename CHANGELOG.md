# Changelog

## [1.1.0] - 2026-12-02

### Fixed
- **Free keys got "NOT verified" on every indicator.** Lookups called `/api/v1/search/correlate`, which requires a Pro or Enterprise key and answers a free key with `403`. The extension now checks the key's tier once (`/api-keys/verify`, which does not use the daily allowance) and picks a lookup that key may call:
  - Pro / Enterprise: `GET /search/correlate` (unchanged).
  - Free: the DugganUSA MCP endpoint (`POST /api/v1/mcp`), tool `correlate` for IPs and domains and `enrich-ioc` for hashes and `.onion` addresses. Same exact-presence lookup, Bearer header.
  - CVE IDs: the public CISA KEV search (`/threat-intel/kev/search`), exact CVE ID match only. Uses no allowance.
- Reads the current response fields: `held`, `held_in`, `held_basis`, `incomplete`, `parent`, `block_coverage`, `neighbors`. **Reference-only** records, **subdomains of a listed host** and **range (block) coverage** are shown as Information ("a reference, not a detection"), never as a detection. `incomplete: true` on an indicator we do not hold is NOT verified, never clean.
- **Check Tor Relay always answered "NOT a known Tor relay".** `/tor/relays` returns `data.hits`, never an array at `data`, and its search is fuzzy (`q=1.1.1.1` returns relay `89.247.27.1`). It now reads `data.hits`, requires an exact address match, and treats a missing `hits` array, a non-2xx or a timeout as NOT verified.
- The first-run welcome never showed: it referenced `context` outside `activate` and threw.
- Hover and lookup links no longer open a keyed API URL (which answered `401` in the browser). Details are in the diagnostic hover; the lookup offers "Copy Details".

### Security
- **A cloned repository could redirect your API key.** A workspace `.vscode/settings.json` could set `dugganusa.apiUrl` to another host, and every lookup sent `Authorization: Bearer <key>` there. Now:
  - `apiUrl`, `apiKey`, `autoScan` and `maxLookupsPerScan` are `machine`-scoped, read from user settings only (workspace values ignored), and listed as restricted configurations for untrusted workspaces.
  - The extension talks only to `https://analytics.dugganusa.com` (exact host, https, default port). Any other `apiUrl` is refused before any request is made, so neither the key nor your indicators leave, and you get a warning.
- **A cloned repository could spend your daily allowance** by setting `autoScan` or a huge `maxLookupsPerScan`. Workspace values are now ignored and `maxLookupsPerScan` is clamped to 25.
- **Scanning a large dotted run could freeze the editor.** The domain pattern was quadratic on input like `1.1.1.1...` (320K characters blocked the extension host for over a minute). Files are now split into host-like tokens in linear time and each whole token is classified; only the first 1 MB of a file is scanned, and a larger file says so instead of reading clean.
- Token handling is linear: edges are trimmed with an index loop (a trim regex was itself quadratic), and a token over 4,096 characters is never treated as one indicator. IPv4 addresses and SHA256 hashes are also found inside any token, however long, in one linear pass over its parts (`<sha256>.exe`, `<sha256>-dropper`, `a.b.c.d-e.f.g.h` ranges); domains only ever come from the whole token.
- A workspace scan that included a file over 1 MB showed a clean summary. It now warns that the file was only partly scanned.
- During a workspace scan, only the on-open scans of the files that scan itself opens are suppressed; other files and saves are auto-scanned as usual.
- **A host could be truncated to a different, shorter domain.** `login.microsoftonline.com.evil-c2.top` was checked as `login.microsoftonline.com`. A token is now checked whole or not at all.
- API text shown in notifications is stripped of link syntax (`[ ] ( )`, backticks, angle brackets), so a response cannot plant a clickable `command:` link.
- A correlate answer that is not strictly consistent (`incomplete` not exactly `false`/absent, `held_in` non-empty with `held:false`, an unavailable lane, an unknown `strength`) is NOT verified, never clean.
- The Tor check answers "NOT a known Tor relay" only when the whole result fits in one page; otherwise it is NOT verified (the relay search is fuzzy and has no exact-address filter).
- A workspace scan no longer triggers a second automatic scan, with its own budget, for each file it opens.
- **The API key moved to VS Code secret storage.** New command **DugganUSA: Set API Key**. A key in `dugganusa.apiKey` (user settings) is migrated once and the setting is cleared.

### Changed
- **Automatic scanning is off by default for free keys** (new `dugganusa.autoScan`: `auto` | `on` | `off`, default `auto` = automatic only with a Pro or Enterprise key). Right-click lookup and "Scan Current File" always work. Each scan spends at most `dugganusa.maxLookupsPerScan` lookups (automatic: 20 Pro, 5 free; a workspace scan 200 / 10 in total); indicators over the cap are reported as *not checked*, never clean.
- Clear messages: `401` / no key -> "Get Free API Key"; `429` or the daily limit -> "See Pricing" (https://analytics.dugganusa.com/pricing). After a daily limit, scans stop calling the API until 00:00 UTC.
- Concurrent lookups of the same indicator share one request; successful answers are cached in memory for 5 minutes; failures are never cached.
- Never looks up private, loopback, link-local, CGNAT, documentation, benchmarking or multicast addresses or public DNS resolvers.
- No corpus figures are hard-coded in the extension any more. README figures refreshed from the live `/api/v1/search/stats` (2.3M+ indicator records, 44M+ documents).
- README: the free key has a daily allowance and does not cover unlimited query volume; the withdrawn Shield tier is removed from the pricing table.
- Added a hermetic unit test suite (`npm test`; stubs `vscode` and `https`, no network).

## [1.0.1] - 2026-09-29

### Security
- First tagged release carrying the 1.0.0 fail-closed fix (keyless installs were reporting every indicator clean). 1.0.0 was committed but never released; the last tag was 0.5.2. **Upgrade.**

### Changed
- Refreshed corpus figures from the live `/api/v1/search/stats` (1.9M+ IOCs, ~68M documents across 70 indexes).
- Removed the retired "275+ consumers in 46 countries" line. It counted blocked, User-Agent-less scrapers as consumers, so we stopped quoting it on 2026-05-30.

## [1.0.0] - 2026-07-19

### Security - please read if you installed without an API key

Lookups that did not succeed were reported as clean.

Anonymous access to the DugganUSA API returns HTTP 401 (anonymous access was
disabled after abuse), and the API key is optional in this extension. This
extension never checked HTTP status: a 401, 429, 5xx, or timeout all parsed to
an empty result and rendered as "no threats found".

If you installed this extension without configuring an API key, every scan it
performed returned clean regardless of what you scanned. Published versions up
to and including 0.3.0 are affected. Treat any prior clean result from a
keyless install as unverified, not as evidence of safety.

### Changed

- Lookups now return one of three states: found, not-found, or unknown.
  Unknown is surfaced in the status bar, in workspace summaries, and on
  interactive lookups. It is never rendered as clean.
- HTTP status is checked before parsing a response.
- Failed lookups are no longer cached, so a transient error cannot pin a wrong
  verdict for the life of the cache.
- Lookup timeout raised from 5s to 15s. Measured API latency is 0.5-4.0s, so a
  5s ceiling tripped on healthy responses. Now that a timeout correctly reads
  as unverified rather than clean, a too-tight timeout would produce constant
  false warnings and train users to ignore them.

### Why 1.0.0

The output contract changed: a result that previously read as clean may now
read as unverified. That is a breaking change for anyone acting on this
extension's output, and it is the first release where the control does what it
claims.

## [0.6.0] - 2026-07-19

### Security
- **Fixed a fail-open defect: a failed lookup was reported as "clean".** `lookupIOC` resolved a bare `{ found: false }` on all four failure paths — JSON parse error, request error, the 5s timeout, and (implicitly) any HTTP error status. That is byte-identical to a verified-clean result, so an expired API key, a 429, or an API outage rendered as "clean" in the status bar and "not found in 1.5M+ IOC index. Clean." on an interactive lookup. Absence of evidence is not evidence of safety.
- Lookups are now tri-state (`ok`, `status: 'found' | 'not-found' | 'unknown'`), matching `dugganusa-scanner-core` v1.3.0. `found` is retained for backwards compatibility.
- **HTTP status is now checked.** A non-2xx response carries a parseable JSON error body whose absent `correlations` was counted as "no hits". Applied to both the IOC lookup and the Tor relay check.
- Failed lookups are no longer written to `iocCache` — caching an "unknown" would pin a wrong verdict for the full 5-minute TTL after the API recovered.
- The status bar, the interactive lookup, and the workspace-scan summary now report unverified indicators separately and never describe them as clean. The Tor relay check no longer claims an IP "is NOT a known Tor relay" on a failed or timed-out lookup (the timeout previously resolved silently).

### Changed
- Lookup timeout raised from 5s to 15s. Measured `/search/correlate` latency is ~0.5-4s, so the old bound tripped on healthy responses; harmless when a timeout silently read as "clean", but noisy now that it correctly surfaces as unverified.

## [0.5.2] - 2026-06-30

### Fixed
- Aligned in-tool/runtime IOC-count strings to 1.5M+ (the v0.5.1 docs refresh updated the README but missed the strings the tool prints at runtime).

## 0.5.1 (2026-06-30)

### Added

- Documented the fourth live validation axis — Liveness ([/api/v1/feed-efficacy](https://analytics.dugganusa.com/api/v1/feed-efficacy)) — alongside novelty, timeliness, and accuracy.

### Changed

- Refreshed IOC corpus copy to 1.5M+ IOCs (~1.57M live) and ~38M documents across 65 indexes.
- Reworded the Timeliness validation bullet to point at the live kev-lead ledger instead of a fixed "~31 days ahead" average.

## 0.5.0 (2026-06-27)

### Documentation & Feed-Awareness

- **Feed-quality validation, now provable live.** README now surfaces the three live, no-auth, durable validation endpoints behind the corpus your editor queries: novelty ([feed-uniqueness](https://analytics.dugganusa.com/api/v1/feed-uniqueness), ~75%+ not in ThreatFox), timeliness ([kev-lead](https://analytics.dugganusa.com/api/v1/kev-lead), ~31 days ahead of CISA KEV), and accuracy ([spamhaus-validation](https://analytics.dugganusa.com/api/v1/spamhaus-validation), independently corroborated).
- **API-key enforcement corrected.** The STIX feed is now API-key-enforced (anonymous → 401, unregistered Bearer → 429). Docs no longer imply the extension works without a key; the free tier is a free *registered* key. Register at [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register).
- **IOC count aligned to 1.10M+** across README and changelog.
- **CLI reference fixed** — `npx dugganusa-cli` (the `dugganusa-lookup` package is retired).

## 0.2.0 (2026-04-17)

### New Features

- **AIPM Audit command** — `DugganUSA: AIPM Audit — How Does AI See This Domain?` opens an AIPM audit directly inside VS Code. Enter any domain, get a 5-model AI perception score with 7-signal structure analysis. No browser needed — the audit runs in a VS Code tab via Simple Browser. Falls back to external browser if Simple Browser is unavailable.
- **STIX Feed command** — `DugganUSA: Open STIX Feed & Pricing` opens the STIX feed pricing and registration page inside VS Code. Browse tiers and sign up without leaving your editor.

### Improvements

- Updated publisher ID to `DugganUSALLC` to match VS Code Marketplace account
- Updated all marketplace links and install commands to use correct publisher ID
- Marketplace icon updated to 128x128 PNG

## 0.1.0 (2026-04-17)

### Initial Release

- Auto-scan on save and open for IPs, domains, SHA256 hashes, CVE IDs
- Right-click context menu: "DugganUSA: Look Up Selected Text"
- Workspace-wide scan command (up to 50 files)
- Cross-index correlation against 1.10M+ IOC database (44 indexes)
- 5-minute result cache to minimize API calls
- Smart false-positive filtering (skips localhost, DNS resolvers, common platform domains)
- First-run welcome with API key setup guidance and registration link
- Prerequisite checks on activation (API reachability, key format validation)
- Cross-platform: Windows, macOS, Linux, WSL, Remote SSH, GitHub Codespaces, vscode.dev
- Privacy-first: only IOC values transmitted, never source code or file paths
- MIT license, fully open source
